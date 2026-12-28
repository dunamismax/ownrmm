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
    let (security_center_available, registered_antivirus, security_center_partial_read_error) =
        match query_wsc_antivirus_products(DEFAULT_WMI_TIMEOUT) {
            Ok(wsc) => (Some(true), wsc.products, wsc.partial_read_error),
            Err(_) => (Some(false), Vec::new(), false),
        };
    let registry = collect_defender_registry();

    DefenderObservationSnapshot {
        defender_modern_available: wmi_bundle.defender_modern_available,
        defender_modern_detail: wmi_bundle.defender_modern_detail,
        security_center_available,
        security_center_partial_read_error,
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

/// Phase executed by [`verify_offline_policy_lab`] (`P2.4b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflinePolicyVerifyMode {
    /// Store compiled policy into DPAPI + `SYSTEM`-only DACL cache, verify non-admin denial, verify corrupt
    /// incoming `policy.set` leaves good cache intact, and run one real offline `AgentLoop` enforcement cycle.
    StoreAndCycle,
    /// Reopen existing protected state directory (e.g. after agent restart or real OS reboot), verify cache
    /// load and `DF-55` state recovery, and run one real offline `AgentLoop` enforcement cycle.
    CycleOnly,
    /// Flip one byte inside `keys\policy.cache.dpapi`, reopen `AgentLoop`, run one offline tick, and verify
    /// the tampered cache was rejected (`policy_corrupt = true`), discarded (erased), reported with
    /// `policy_sha256: null, settings: {}`, and NEVER applied.
    TamperCache,
}

/// Structured output of [`verify_offline_policy_lab`] (`P2.4b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflinePolicyVerifyOutput {
    /// Whether the process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Windows session ID (`0` for Session 0 services/tasks).
    pub session_id: u32,
    /// Whether a verified compiled policy was loaded in `AgentStore` after opening/storing.
    pub policy_loaded: bool,
    /// Whether the protected DPAPI policy cache was detected as corrupt on open.
    pub policy_corrupt: bool,
    /// Verified cached policy SHA-256 hex (empty when no verified policy is held).
    pub policy_sha256: Option<String>,
    /// Whether `keys\policy.cache.dpapi` exists on disk at the end of this phase.
    pub dpapi_file_exists: bool,
    /// Whether a restricted non-administrator token is denied read/write access to `keys\policy.cache.dpapi`.
    pub non_admin_denied: bool,
    /// Whether a corrupt incoming `policy.set` was refused while leaving the good cached policy intact.
    pub corrupt_incoming_refused: bool,
    /// Total enforcement cycles run in this process.
    pub enforced_count: u64,
    /// Total queued unacknowledged `policy.report` entries persisted in `policy_reports.spool`.
    pub queued_reports: usize,
    /// Whether dynamic `wscapi.dll` `WscRegisterForChanges` registration succeeded (`DF-47`, `DF-48`).
    pub wsc_watcher_active: bool,
    /// Stable antivirus ownership classification label observed on the cycle (`P2.3a`, `P2.3`).
    pub antivirus_ownership: Option<String>,
    /// Canonical JSON of the latest `policy.report` persisted in `DF-55` state, if any.
    pub last_report_json: Option<String>,
}

/// Runs one `P2.4b` offline policy enforcement verification phase as `NT AUTHORITY\SYSTEM` in Session 0 on a
/// disposable Windows lab VM using real `WindowsStorage`, real `WindowsDpapiKeyCustody` (`SDDL_SYSTEM_ONLY_KEY`
/// + `CryptProtectData`), real `WindowsAgentDriver`, and real `AgentLoop`.
///
/// Requires `OWNRMM_LAB_DEFENDER_WRITE=1` and `--i-am-a-disposable-lab-vm`.
pub fn verify_offline_policy_lab(
    state_dir: &Path,
    mode: OfflinePolicyVerifyMode,
    policy_json_path: Option<&Path>,
) -> Result<OfflinePolicyVerifyOutput, String> {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use ownrmm_agent_core::agent::{AgentLoop, AgentLoopConfig};
    use ownrmm_agent_core::clock::OsRandom;
    use ownrmm_agent_core::os::AgentDriver;
    use ownrmm_agent_core::store::{IdentityState, validate_policy_set};
    use ownrmm_proto::channel::{PolicyRefusal, PolicySet};
    use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex, Version};
    use ownrmm_proto::limits::POLICY_BYTES;
    use ownrmm_proto::policy::{
        ASR_RULES, CLOUD_EXTENDED_TIMEOUT_BUILTIN_S, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily,
        CompiledPolicyDocument, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0,
        DRIFT_INTERVAL_BUILTIN_MINUTES, DefenderPolicyDocument, EnforcementMode, MergedScalar, MergedSet,
        POLICY_DOCUMENT_FORMAT_V1, PolicySource, PolicyValue, ProtectionMode, ProvenanceSource,
        SIGNATURE_MAX_AGE_BUILTIN_HOURS, SampleSubmission, ServerPrimaryAntivirus, Toggle,
    };
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};

    use super::acl::{AclPolicy, SDDL_STATE_DIR, ensure_protected_dir};
    use super::dpapi::WindowsDpapiKeyCustody;
    use super::driver::{ServiceSignal, WindowsAgentDriver};
    use super::inspect::verify_non_admin_denied;
    use super::storage::WindowsStorage;

    if std::env::var("OWNRMM_LAB_DEFENDER_WRITE").as_deref() != Ok("1") {
        return Err("refusing to run verify-offline-policy without OWNRMM_LAB_DEFENDER_WRITE=1 on a disposable lab VM"
            .to_owned());
    }

    let running_as_system = is_current_process_local_system().unwrap_or(false);
    let session_id = process_session_id(current_pid()).unwrap_or(u32::MAX);
    if !running_as_system || session_id != 0 {
        return Err(format!(
            "verify-offline-policy requires NT AUTHORITY\\SYSTEM in Session 0 (got system={running_as_system}, session={session_id})"
        ));
    }

    let storage = WindowsStorage::for_admin_dir(state_dir.to_path_buf())
        .map_err(|e| format!("WindowsStorage::for_service failed: {e}"))?;
    ensure_protected_dir(&state_dir.join("logs"), SDDL_STATE_DIR, AclPolicy::ProtectedState, true)
        .map_err(|e| format!("logs dir custody failed: {e}"))?;
    let keys = WindowsDpapiKeyCustody::for_service(state_dir.join("keys"))
        .map_err(|e| format!("WindowsDpapiKeyCustody::for_service failed: {e}"))?;
    let dpapi_path = keys.policy_cache_path();

    // Tamper phase flips one ciphertext byte in `keys\policy.cache.dpapi` BEFORE opening `AgentLoop`.
    if mode == OfflinePolicyVerifyMode::TamperCache {
        let mut raw = fs::read(&dpapi_path)
            .map_err(|e| format!("cannot read {} before tamper test: {e}", dpapi_path.display()))?;
        if raw.len() < 16 {
            return Err("DPAPI policy cache unexpectedly tiny before tamper test".to_owned());
        }
        let mid = raw.len() / 2;
        raw[mid] ^= 0xff;
        fs::write(&dpapi_path, &raw).map_err(|e| format!("cannot write tampered DPAPI policy cache: {e}"))?;
    }

    let signal = Arc::new(ServiceSignal::new().map_err(|e| format!("ServiceSignal::new failed: {e}"))?);
    let mut driver = WindowsAgentDriver::new(
        storage,
        keys,
        state_dir.join("logs").join("agent.log"),
        state_dir.join("enroll.token"),
        signal,
    );

    let mut cfg = AgentLoopConfig::new("offline-lab.invalid", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0; // Immediate offline cycle in lab verification.
    let mut agent = AgentLoop::open(cfg, &driver).map_err(|e| format!("AgentLoop::open failed: {e}"))?;
    let policy_corrupt_on_open = agent.policy_engine().is_corrupt_cache_report_pending();

    let lab_device_id = Id::parse("00000000-0000-0000-0000-0000000024bb").map_err(|e| format!("lab device id: {e}"))?;
    let mut non_admin_denied = false;
    let mut corrupt_incoming_refused = false;

    if mode == OfflinePolicyVerifyMode::StoreAndCycle {
        // Ensure synthetic enrolled identity matches the compiled policy's target device_id.
        if agent.store().identity().device_id() != Some(&lab_device_id) {
            agent
                .store_mut()
                .save_identity(
                    driver.storage(),
                    IdentityState::Enrolled {
                        device_id: lab_device_id.clone(),
                        public_key: [0x24; 32],
                        revoked: false,
                        pending_reenroll: None,
                    },
                    &OsRandom,
                )
                .map_err(|e| format!("save_identity failed: {e}"))?;
        }

        let doc = match policy_json_path {
            Some(p) => {
                let bytes = fs::read(p).map_err(|e| format!("read --policy-json: {e}"))?;
                DefenderPolicyDocument::decode(&bytes).map_err(|e| format!("decode --policy-json: {e}"))?
            }
            None => DefenderPolicyDocument::default(),
        };
        let builtin = ProvenanceSource::builtin(DEFENDER_BUILTIN_VERSION);
        let tenant = ProvenanceSource::tenant(&Id::from_bytes([0x24; 16]), Id::from_bytes([0x4b; 16]), 1);
        fn lab_scalar<T>(
            builtin_src: &ProvenanceSource,
            tenant_src: &ProvenanceSource,
            builtin_val: T,
            override_val: Option<T>,
        ) -> MergedScalar<PolicyValue<T>> {
            match override_val {
                Some(v) => MergedScalar {
                    value: PolicyValue::Known(v),
                    source: tenant_src.clone(),
                    lock: None,
                    refused: Vec::new(),
                },
                None => MergedScalar {
                    value: PolicyValue::Known(builtin_val),
                    source: builtin_src.clone(),
                    lock: None,
                    refused: Vec::new(),
                },
            }
        }
        let mut asr_rules = BTreeMap::new();
        for rule in ASR_RULES {
            let guid = Id::parse(rule.guid).map_err(|e| format!("builtin ASR GUID: {e}"))?;
            let override_mode = doc.asr_rules.get(&guid).map(|entry| entry.value);
            asr_rules.insert(guid, lab_scalar(&builtin, &tenant, rule.builtin_mode, override_mode));
        }
        let settings = CompiledDefenderSettings {
            realtime_protection: lab_scalar(
                &builtin,
                &tenant,
                Toggle::On,
                doc.realtime_protection.as_ref().map(|e| e.value),
            ),
            behavior_monitoring: lab_scalar(
                &builtin,
                &tenant,
                Toggle::On,
                doc.behavior_monitoring.as_ref().map(|e| e.value),
            ),
            ioav_protection: lab_scalar(&builtin, &tenant, Toggle::On, doc.ioav_protection.as_ref().map(|e| e.value)),
            script_scanning: lab_scalar(&builtin, &tenant, Toggle::On, doc.script_scanning.as_ref().map(|e| e.value)),
            network_protection: lab_scalar(
                &builtin,
                &tenant,
                ProtectionMode::Block,
                doc.network_protection.as_ref().map(|e| e.value),
            ),
            pua_protection: lab_scalar(
                &builtin,
                &tenant,
                ProtectionMode::Block,
                doc.pua_protection.as_ref().map(|e| e.value),
            ),
            cloud_protection: lab_scalar(&builtin, &tenant, Toggle::On, doc.cloud_protection.as_ref().map(|e| e.value)),
            block_at_first_sight: lab_scalar(
                &builtin,
                &tenant,
                Toggle::On,
                doc.block_at_first_sight.as_ref().map(|e| e.value),
            ),
            sample_submission: lab_scalar(
                &builtin,
                &tenant,
                SampleSubmission::Safe,
                doc.sample_submission.as_ref().map(|e| e.value),
            ),
            cloud_block_level: lab_scalar(
                &builtin,
                &tenant,
                CloudBlockLevel::High,
                doc.cloud_block_level.as_ref().map(|e| e.value),
            ),
            cloud_extended_timeout_s: lab_scalar(
                &builtin,
                &tenant,
                CLOUD_EXTENDED_TIMEOUT_BUILTIN_S,
                doc.cloud_extended_timeout_s.as_ref().map(|e| e.value),
            ),
            asr_rules,
            asr_exclusions: MergedSet::default(),
            asr_rule_exclusions: BTreeMap::new(),
            exclusion_paths: MergedSet::default(),
            exclusion_extensions: MergedSet::default(),
            exclusion_processes: MergedSet::default(),
            exclusion_ip_addresses: MergedSet::default(),
            remove_unlisted_exclusions: lab_scalar(
                &builtin,
                &tenant,
                Toggle::Off,
                doc.remove_unlisted_exclusions.as_ref().map(|e| e.value),
            ),
            server_primary_antivirus: lab_scalar(
                &builtin,
                &tenant,
                ServerPrimaryAntivirus::Undeclared,
                doc.server_primary_antivirus.as_ref().map(|e| e.value),
            ),
            enforcement_mode: lab_scalar(
                &builtin,
                &tenant,
                EnforcementMode::Enforce,
                doc.enforcement_mode.as_ref().map(|e| e.value),
            ),
            expect_tamper_protection: lab_scalar(
                &builtin,
                &tenant,
                Toggle::On,
                doc.expect_tamper_protection.as_ref().map(|e| e.value),
            ),
            signature_max_age_hours: lab_scalar(
                &builtin,
                &tenant,
                SIGNATURE_MAX_AGE_BUILTIN_HOURS,
                doc.signature_max_age_hours.as_ref().map(|e| e.value),
            ),
            drift_interval_minutes: lab_scalar(
                &builtin,
                &tenant,
                DRIFT_INTERVAL_BUILTIN_MINUTES,
                doc.drift_interval_minutes.as_ref().map(|e| e.value),
            ),
            unknown_settings: BTreeMap::new(),
        };
        let mut families = BTreeMap::new();
        families.insert(
            DEFENDER_FAMILY.to_owned(),
            CompiledFamily::Defender { schema_version: DEFENDER_SCHEMA_V1_0, settings: Box::new(settings) },
        );
        let compiled_doc = CompiledPolicyDocument {
            format_version: POLICY_DOCUMENT_FORMAT_V1,
            device_id: lab_device_id.clone(),
            sources: vec![
                PolicySource { family: DEFENDER_FAMILY.to_owned(), provenance: builtin },
                PolicySource { family: DEFENDER_FAMILY.to_owned(), provenance: tenant },
            ],
            families,
        };
        let policy_set = compiled_doc.to_policy_set(1).map_err(|e| format!("to_policy_set failed: {e}"))?;
        let canonical_bytes = policy_set.document.0.clone();
        let schemas = driver.policy_schemas();
        let verified = validate_policy_set(&policy_set, Some(&lab_device_id), &schemas, POLICY_BYTES)
            .map_err(|e| format!("validate_policy_set failed: {e:?}"))?;
        let good_sha = verified.sha256;

        let custody = driver.policy_cache().ok_or_else(|| "missing Windows policy_cache custody".to_owned())?;
        agent
            .store_mut()
            .save_policy_with_custody(custody, verified, &OsRandom)
            .map_err(|e| format!("save_policy_with_custody failed: {e}"))?;

        // Verify restricted non-admin token is denied BOTH read and write access to `keys\policy.cache.dpapi`!
        let read_denied = verify_non_admin_denied(&dpapi_path, GENERIC_READ)
            .map_err(|e| format!("verify_non_admin_denied(READ) failed: {e}"))?;
        let write_denied = verify_non_admin_denied(&dpapi_path, GENERIC_WRITE)
            .map_err(|e| format!("verify_non_admin_denied(WRITE) failed: {e}"))?;
        non_admin_denied = read_denied && write_denied;

        // Verify a corrupt incoming `policy.set` (hash mismatch AND invalid JSON) is refused and leaves the good
        // DPAPI-cached policy intact on disk and in memory (`PR-93`, `DF-55`)!
        let mut bad_bytes = canonical_bytes;
        bad_bytes[0] = b'X';
        let bad_hash_set =
            PolicySet { version: 2, sha256: good_sha, document: Bytes(bad_bytes.clone()), statement: None };
        let bad_json_set =
            PolicySet { version: 3, sha256: Sha256Hex::of(&bad_bytes), document: Bytes(bad_bytes), statement: None };
        let r1 = validate_policy_set(&bad_hash_set, Some(&lab_device_id), &schemas, POLICY_BYTES);
        let r2 = validate_policy_set(&bad_json_set, Some(&lab_device_id), &schemas, POLICY_BYTES);
        let still_good = agent.store().policy_sha256() == Some(good_sha)
            && custody.load_policy_record(1024 * 1024).ok().flatten().is_some();
        corrupt_incoming_refused =
            r1 == Err(PolicyRefusal::HashMismatch) && r2 == Err(PolicyRefusal::Invalid) && still_good;
    } else if dpapi_path.exists() {
        let read_denied = verify_non_admin_denied(&dpapi_path, GENERIC_READ).unwrap_or(false);
        let write_denied = verify_non_admin_denied(&dpapi_path, GENERIC_WRITE).unwrap_or(false);
        non_admin_denied = read_denied && write_denied;
    }

    // Run one real offline enforcement tick (zero network connection)!
    agent.tick_policy_offline(&mut driver);
    // A thread asks Windows (`RT-51`), and the answer is taken in by a later tick.
    while agent.policy_engine().is_asking() {
        std::thread::sleep(std::time::Duration::from_millis(50));
        agent.tick_policy_offline(&mut driver);
    }

    let last_report_json = agent.store().policy_store().last_report().map(encode_report_canonical_json).transpose()?;
    let wsc_watcher_active = driver.is_wsc_change_watcher_active();
    let antivirus_ownership = agent.policy_engine().last_antivirus_ownership().map(|o| o.label().to_owned());

    Ok(OfflinePolicyVerifyOutput {
        running_as_system,
        session_id,
        policy_loaded: agent.store().policy().is_some(),
        policy_corrupt: policy_corrupt_on_open,
        policy_sha256: agent.store().policy_sha256().map(|s| s.to_string()),
        dpapi_file_exists: dpapi_path.exists(),
        non_admin_denied,
        corrupt_incoming_refused,
        enforced_count: agent.enforced_count(),
        queued_reports: agent.store().policy_store().queued_len(),
        wsc_watcher_active,
        antivirus_ownership,
        last_report_json,
    })
}
