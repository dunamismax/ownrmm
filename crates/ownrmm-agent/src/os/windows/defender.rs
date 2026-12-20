//! Strictly read-only native Windows Microsoft Defender observation (`P2.2b`, `DF-1` to `DF-63`,
//! `PR-67`, `PR-96`, §11 items 1–13).
//!
//! Combines:
//! 1. Bounded-thread WMI reads of `MSFT_MpComputerStatus`, `MSFT_MpPreference`, and `MSFT_MpPreference`
//!    schema introspection (`GetObject` + `GetNames` + `GetMethod`) under `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`.
//! 2. Documented Windows Security Center COM enumeration (`IWSCProductList`) via `ole32.dll`
//!    `CoCreateInstance` (never statically importing `wscapi.dll`, §11 item 12).
//! 3. Read-only `HKLM` registry inspection of every `WindowsDefender.admx` (`DF-40`) GPO key/value,
//!    `Policy Manager` MDM governance values (`HideExclusionsFromLocalAdmins`, `DisableLocalAdminMerge`),
//!    `ManagedDefenderProductType`, `DisableAntiSpyware`, and `ForceDefenderPassiveMode`.
//!
//! Zero writes occur anywhere in this module (`DF-4`, `DF-13`).

use ownrmm_agent_core::defender::{DefenderObservationSnapshot, GpoRegistrySnapshot};
use ownrmm_proto::channel::Capability;

use super::registry::{enum_hklm_value_names, hklm_value_exists, open_hklm_readonly, read_hklm_u32, read_key_u32};
use super::wmi::{
    DEFAULT_WMI_TIMEOUT, DEFENDER_WMI_TIMEOUT, WmiError, probe_defender_modern_schema, query_defender_wmi_readonly,
    query_wsc_antivirus_products,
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
    }
    snap.gpo_asr_rule_guids =
        enum_hklm_value_names(DEFENDER_POLICY_ASR_RULES_KEY, MAX_GPO_LIST_ENTRIES).ok().flatten().unwrap_or_default();
    snap.gpo_asr_exclusions =
        enum_hklm_value_names(DEFENDER_POLICY_ASR_EXCL_KEY, MAX_GPO_LIST_ENTRIES).ok().flatten().unwrap_or_default();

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
