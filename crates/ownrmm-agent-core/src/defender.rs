//! Portable, read-only Microsoft Defender observation, decoding, diff evaluation, and `policy.report`
//! construction (`P2.2b`, `DF-1` to `DF-63`, `PR-92` to `PR-96`, `PR-173`, `MT-59`, `MT-96`, `TM-19` to
//! `TM-21`, `TM-52`).
//!
//! No Win32 calls, no I/O, and no system clock live here: the Windows backend under
//! `crates/ownrmm-agent/src/os/windows/` gathers raw WMI, COM, and registry facts into
//! [`DefenderObservationSnapshot`], and this module decodes them into [`DefenderActualState`], runs the
//! shared pure [`diff_defender`] engine, and constructs a strictly validated [`PolicyReport`].
//!
//! Observation is strictly read-only (`DF-4`, `DF-13`): nothing in this module ever mutates Tamper
//! Protection, Defender preferences, or registry state.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::{
    AgentAddedExclusion, ComplianceDetail, ComplianceState, DefenderActualState, DefenderCompileInput, DefenderDiff,
    DefenderLayer, DefenderRunningMode, ExclusionsByKind, ObservedAsrRuleMode, ObservedCloudBlockLevel, ObservedSet,
    ObservedSetting, PolicyOwner, PolicySettingStatus, ScalarDiff, SetDiff, SignatureAge, UnmetDependency, WindowsRole,
    classify_running_mode, compile_defender, compute_signature_age, diff_defender, diff_defender_in_mode,
    floor::{Floor, format_setting_names},
    is_hidden_exclusion_sentinel, normalize_exclusion_for_compare,
};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, OsInfo};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::intent::Clocks;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::limits::{EffectiveLimits, FRAME_BYTES_TO_SERVER};
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CLOUD_EXTENDED_TIMEOUT_MAX_S, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily,
    DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, DefenderPolicyDocument, EnforcementMode,
    ExclusionKind, MergedSet, PolicyValue, ProtectionMode, ProvenanceSource, SampleSubmission, SchemaVersion,
    ServerPrimaryAntivirus, Toggle, UnknownPolicyValue, asr_rule_by_guid,
};
use ownrmm_proto::policy_report::{
    AntivirusRegistrationState, DefenderReportObservation, MAX_REPORT_AV_NAME_BYTES, MAX_REPORT_META_TEXT_BYTES,
    MAX_REPORT_REGISTERED_AV, MAX_REPORT_UNLISTED_ENTRY_BYTES, MAX_REPORT_UNLISTED_PER_KIND,
    MAX_REPORT_UNMANAGED_ASR_RULES, PolicyReport, PolicySettingReport, RegisteredAntivirus, UnlistedExclusionBucket,
    UnlistedExclusionEntry, dependency_code, is_valid_defender_v1_0_setting_key,
};

pub use ownrmm_policy::DeviceProfile;

pub use crate::clock::MonotonicClock;
pub use crate::os::{
    DefenderAsrRuleWrite, DefenderBackend, DefenderExclusionWrite, DefenderScalarWrite, DefenderWriteError,
    WritableAsrRuleMode,
};

/// Well-known display names Microsoft Defender uses when registering with Windows Security Center (`DF-48`).
const DEFENDER_WSC_NAMES: [&str; 2] = ["Windows Defender", "Microsoft Defender Antivirus"];

/// Raw read-only state collected from `MSFT_MpComputerStatus` (`DF-12` to `DF-15`, `DF-57`, §3).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RawDefenderStatus {
    /// `AMServiceEnabled`.
    pub am_service_enabled: Option<bool>,
    /// `AntivirusEnabled`.
    pub antivirus_enabled: Option<bool>,
    /// Exact `AMRunningMode` string as read (`DF-12`, §11 items 5–6).
    pub am_running_mode: Option<String>,
    /// `RealTimeProtectionEnabled`.
    pub realtime_protection_enabled: Option<bool>,
    /// `IsTamperProtected` (`None` means absent/unknown, `DF-13`).
    pub is_tamper_protected: Option<bool>,
    /// `TamperProtectionSource` (`DF-13`).
    pub tamper_protection_source: Option<String>,
    /// Raw DMTF CIM_DATETIME string from `AntivirusSignatureLastUpdated` (`DF-14`).
    pub signature_last_updated_raw: Option<String>,
    /// `AntivirusSignatureAge` in whole days (`65535` means never updated, `DF-14`).
    pub signature_age_days: Option<u32>,
    /// `AntivirusSignatureVersion` (`DF-57`).
    pub signature_version: Option<String>,
    /// `AMProductVersion` (Defender platform version, `DF-23`, `DF-57`).
    pub product_version: Option<String>,
    /// `AMEngineVersion` (`DF-23`, `DF-57`).
    pub engine_version: Option<String>,
    /// `AMServiceVersion` (§3).
    pub service_version: Option<String>,
    /// `ControlledConfigurationState` (§3, `DF-39` check 2, `DF-57`).
    pub controlled_configuration_state: Option<String>,
}

/// Raw read-only preferences collected from `MSFT_MpPreference` (`DF-5` to `DF-7`, §4–§6).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RawDefenderPreferences {
    /// `DisableRealtimeMonitoring` (`false` = `on`, `true` = `off`).
    pub disable_realtime_monitoring: Option<bool>,
    /// `DisableBehaviorMonitoring` (`false` = `on`, `true` = `off`).
    pub disable_behavior_monitoring: Option<bool>,
    /// `DisableIOAVProtection` (`false` = `on`, `true` = `off`).
    pub disable_ioav_protection: Option<bool>,
    /// `DisableScriptScanning` (`false` = `on`, `true` = `off`).
    pub disable_script_scanning: Option<bool>,
    /// `EnableNetworkProtection` (`0` off, `1` block, `2` audit).
    pub enable_network_protection: Option<u64>,
    /// `AllowNetworkProtectionOnWinServer` (`DF-19`).
    pub allow_network_protection_on_win_server: Option<bool>,
    /// `PUAProtection` (`0` off, `1` block, `2` audit).
    pub pua_protection: Option<u64>,
    /// `MAPSReporting` (`0` off, `1` basic -> `on`, `2` advanced -> `on`, `DF-16`).
    pub maps_reporting: Option<u64>,
    /// `DisableBlockAtFirstSeen` (`false` = `on`, `true` = `off`).
    pub disable_block_at_first_seen: Option<bool>,
    /// `SubmitSamplesConsent` (`0` prompt, `1` safe, `2` never, `3` all).
    pub submit_samples_consent: Option<u64>,
    /// `CloudBlockLevel` (`0` default, `1` moderate, `2` high, `4` high_plus, `6` zero_tolerance, `DF-16`).
    pub cloud_block_level: Option<u64>,
    /// `CloudExtendedTimeout` in seconds (`0..=50`, `DF-16`).
    pub cloud_extended_timeout_s: Option<u64>,
    /// `AttackSurfaceReductionRules_Ids` (parallel with `asr_rule_actions`, `DF-25`).
    pub asr_rule_ids: Option<Vec<String>>,
    /// `AttackSurfaceReductionRules_Actions` (`0`, `1`, `2`, `5`, `6`, `DF-21`).
    pub asr_rule_actions: Option<Vec<u64>>,
    /// Verbatim `AttackSurfaceReductionOnlyExclusions` (`DF-28`, `DF-32`, `DF-36`).
    pub asr_exclusions: Option<Vec<String>>,
    /// Verbatim `ExclusionPath` (`DF-32`, `DF-36`).
    pub exclusion_paths: Option<Vec<String>>,
    /// Verbatim `ExclusionExtension` (`DF-32`, `DF-36`).
    pub exclusion_extensions: Option<Vec<String>>,
    /// Verbatim `ExclusionProcess` (`DF-32`, `DF-36`).
    pub exclusion_processes: Option<Vec<String>>,
    /// Verbatim `ExclusionIpAddress` (`DF-32`, `DF-36`).
    pub exclusion_ip_addresses: Option<Vec<String>>,
    /// `AttackSurfaceReductionRules_RuleSpecificExclusions_Id` (parallel with `asr_rule_exclusions`,
    /// `DF-29`, `Q-105`, §11 item 8).
    pub asr_rule_exclusion_ids: Option<Vec<String>>,
    /// `AttackSurfaceReductionRules_RuleSpecificExclusions` (`|`-delimited paths per rule GUID,
    /// `DF-29`, `Q-105`, §11 item 8).
    pub asr_rule_exclusions: Option<Vec<String>>,
}

/// Raw ADMX / MDM policy registry snapshot read directly from `HKLM` (`DF-12`, `DF-36`, `DF-37`, `DF-40`,
/// `DF-46`, `DF-59`, §11 items 3, 4, 6, 7).
///
/// Clean Windows 10/11 machines carry empty `Policies\Microsoft\Windows Defender` and `Policy Manager`
/// keys; every field below therefore represents an explicit named registry value or enumerated list entry,
/// never bare key existence (`DF-40`, §11 item 4).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GpoRegistrySnapshot {
    /// `HKLM\SOFTWARE\Microsoft\Windows Defender\ManagedDefenderProductType` (§3, `DF-22`, `DF-39` check 5).
    pub managed_defender_product_type: Option<u32>,
    /// `HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\ForceDefenderPassiveMode`
    /// (`DF-12`, §11 item 6).
    pub force_defender_passive_mode: Option<u32>,
    /// `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware` (`DF-46`).
    /// `Some(Some(v))` = value read cleanly, `Some(None)` = value absent, `None` = registry read error.
    pub disable_antispyware_gpo: Option<Option<u32>>,
    /// `Policies\Microsoft\Windows Defender\DisableLocalAdminMerge` (`DF-37`, §11 item 3).
    pub disable_local_admin_merge_gpo: Option<u32>,
    /// `Policies\Microsoft\Windows Defender\Policy Manager\DisableLocalAdminMerge` (§11 item 3).
    pub disable_local_admin_merge_mdm: Option<u32>,
    /// `Policies\Microsoft\Windows Defender\HideExclusionsFromLocalAdmins` (`DF-36`, §11 item 7).
    pub hide_exclusions_from_local_admins_gpo: Option<u32>,
    /// `Policies\Microsoft\Windows Defender\Policy Manager\HideExclusionsFromLocalAdmins` (`DF-36`, §11 item 7).
    pub hide_exclusions_from_local_admins_mdm: Option<u32>,
    /// Presence of `Real-Time Protection\DisableRealtimeMonitoring`.
    pub gpo_realtime_protection: bool,
    /// Presence of `Real-Time Protection\DisableBehaviorMonitoring`.
    pub gpo_behavior_monitoring: bool,
    /// Presence of `Real-Time Protection\DisableIOAVProtection`.
    pub gpo_ioav_protection: bool,
    /// Presence of `Real-Time Protection\DisableScriptScanning`.
    pub gpo_script_scanning: bool,
    /// Presence of `Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection`.
    pub gpo_network_protection: bool,
    /// Presence of `Windows Defender Exploit Guard\Network Protection\AllowNetworkProtectionOnWinServer`.
    pub gpo_allow_network_protection_on_win_server: bool,
    /// Presence of root `PUAProtection`.
    pub gpo_pua_protection: bool,
    /// Presence of `Spynet\SpynetReporting`.
    pub gpo_cloud_protection: bool,
    /// Presence of `Spynet\DisableBlockAtFirstSeen`.
    pub gpo_block_at_first_sight: bool,
    /// Presence of `Spynet\SubmitSamplesConsent`.
    pub gpo_sample_submission: bool,
    /// Presence of `MpEngine\MpCloudBlockLevel`.
    pub gpo_cloud_block_level: bool,
    /// Presence of `MpEngine\MpBafsExtendedTimeout`.
    pub gpo_cloud_extended_timeout_s: bool,
    /// `Windows Defender Exploit Guard\ASR\ExploitGuard_ASR_Rules` toggle (`DF-40`).
    pub gpo_asr_rules_toggle: Option<u32>,
    /// Named GUID values under `Windows Defender Exploit Guard\ASR\Rules` (`DF-40`).
    pub gpo_asr_rule_guids: Vec<String>,
    /// `Windows Defender Exploit Guard\ASR\ExploitGuard_ASR_ASROnlyExclusions` toggle (`DF-40`).
    pub gpo_asr_exclusions_toggle: Option<u32>,
    /// Named path values under `Windows Defender Exploit Guard\ASR\ASROnlyExclusions` (`DF-40`, `DF-59`).
    pub gpo_asr_exclusions: Vec<String>,
    /// `Windows Defender Exploit Guard\ASR\ExploitGuard_ASR_ASROnlyPerRuleExclusions` toggle (`DF-40`, `Q-105`).
    pub gpo_asr_rule_exclusions_toggle: Option<u32>,
    /// Named `(rule_guid -> ">"-delimited paths)` values under
    /// `Windows Defender Exploit Guard\ASR\ASROnlyPerRuleExclusions` (`DF-40`, `DF-59`, `Q-105`, §11 item 8).
    pub gpo_asr_rule_exclusions: BTreeMap<String, String>,
    /// `Exclusions\Exclusions_Paths` toggle (`DF-40`).
    pub gpo_exclusion_paths_toggle: Option<u32>,
    /// Named path values under `Exclusions\Paths` (`DF-40`, `DF-59`).
    pub gpo_exclusion_paths: Vec<String>,
    /// `Exclusions\Exclusions_Extensions` toggle (`DF-40`).
    pub gpo_exclusion_extensions_toggle: Option<u32>,
    /// Named extension values under `Exclusions\Extensions` (`DF-40`, `DF-59`).
    pub gpo_exclusion_extensions: Vec<String>,
    /// `Exclusions\Exclusions_Processes` toggle (`DF-40`).
    pub gpo_exclusion_processes_toggle: Option<u32>,
    /// Named process values under `Exclusions\Processes` (`DF-40`, `DF-59`).
    pub gpo_exclusion_processes: Vec<String>,
    /// `Exclusions\Exclusions_IpAddresses` toggle (`DF-40`).
    pub gpo_exclusion_ip_addresses_toggle: Option<u32>,
    /// Named IP values under `Exclusions\IpAddresses` (`DF-40`, `DF-59`).
    pub gpo_exclusion_ip_addresses: Vec<String>,
    /// Setting keys whose explicit named policy value exists under
    /// `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager` (`DF-39` check 5, `DF-40`).
    pub mdm_policy_manager_settings: BTreeSet<String>,
}

/// Interpreted registry facts derived from [`GpoRegistrySnapshot`] (`DF-12`, `DF-36`, `DF-37`, `DF-39`, `DF-40`,
/// `DF-46`, `DF-59`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedDefenderRegistry {
    /// `ManagedDefenderProductType` (`6` = Intune, `7` = Configuration Manager).
    pub managed_defender_product_type: Option<u32>,
    /// `ForceDefenderPassiveMode` (`DF-12`).
    pub force_defender_passive_mode: Option<u32>,
    /// Whether GPO `DisableAntiSpyware` is set (`Some(true)` if `== 1`, `Some(false)` if absent or `0`, `None`
    /// on read error, `DF-46`).
    pub disable_antispyware_gpo: Option<bool>,
    /// Whether `DisableLocalAdminMerge == 1` in either GPO or MDM Policy Manager (`DF-37`).
    pub disable_local_admin_merge: bool,
    /// Whether `HideExclusionsFromLocalAdmins == 1` in either GPO or MDM Policy Manager (`DF-36`).
    pub hide_exclusions_from_local_admins: bool,
    /// Setting keys owned by Group Policy (`DF-39` check 3, `DF-40`).
    pub group_policy_owned: BTreeSet<String>,
    /// Setting keys with explicit named values under `Policy Manager` (`DF-39` check 5, `DF-40`).
    pub mdm_policy_manager_settings: BTreeSet<String>,
    /// Exclusions present under Group Policy's exclusions registry keys (`DF-59`).
    pub group_policy_exclusions: ExclusionsByKind<String>,
    /// Per-rule ASR exclusions present under Group Policy's `ASR\ASROnlyPerRuleExclusions` key (`DF-59`, `Q-105`).
    pub group_policy_asr_rule_exclusions: BTreeMap<Id, Vec<String>>,
}

/// Interprets a raw [`GpoRegistrySnapshot`] into [`ParsedDefenderRegistry`] (`DF-36`, `DF-37`, `DF-40`,
/// `DF-46`, `DF-59`, §11 items 3, 4, 6, 7).
#[must_use]
pub fn parse_gpo_registry_snapshot(raw: &GpoRegistrySnapshot) -> ParsedDefenderRegistry {
    let mut group_policy_owned = BTreeSet::new();
    if raw.gpo_realtime_protection {
        group_policy_owned.insert("realtime_protection".to_owned());
    }
    if raw.gpo_behavior_monitoring {
        group_policy_owned.insert("behavior_monitoring".to_owned());
    }
    if raw.gpo_ioav_protection {
        group_policy_owned.insert("ioav_protection".to_owned());
    }
    if raw.gpo_script_scanning {
        group_policy_owned.insert("script_scanning".to_owned());
    }
    if raw.gpo_network_protection || raw.gpo_allow_network_protection_on_win_server {
        group_policy_owned.insert("network_protection".to_owned());
    }
    if raw.gpo_pua_protection {
        group_policy_owned.insert("pua_protection".to_owned());
    }
    if raw.gpo_cloud_protection {
        group_policy_owned.insert("cloud_protection".to_owned());
    }
    if raw.gpo_block_at_first_sight {
        group_policy_owned.insert("block_at_first_sight".to_owned());
    }
    if raw.gpo_sample_submission {
        group_policy_owned.insert("sample_submission".to_owned());
    }
    if raw.gpo_cloud_block_level {
        group_policy_owned.insert("cloud_block_level".to_owned());
    }
    if raw.gpo_cloud_extended_timeout_s {
        group_policy_owned.insert("cloud_extended_timeout_s".to_owned());
    }

    // `DF-40`, §11 item 3: GPO ASR rules merge per GUID with GPO winning conflicts.
    // A toggle explicitly set to `0` means the GPO policy is disabled; absent or `1` honors listed GUIDs.
    if raw.gpo_asr_rules_toggle != Some(0) {
        for guid in &raw.gpo_asr_rule_guids {
            let lower = guid.trim().to_ascii_lowercase();
            if let Ok(id) = Id::parse(&lower) {
                group_policy_owned.insert(format!("asr_rules.{id}"));
            }
        }
    }

    let filter_list = |toggle: Option<u32>, items: &[String]| -> Vec<String> {
        if toggle == Some(0) {
            return Vec::new();
        }
        items.iter().filter(|s| !s.is_empty()).cloned().collect()
    };

    let group_policy_exclusions = ExclusionsByKind {
        paths: filter_list(raw.gpo_exclusion_paths_toggle, &raw.gpo_exclusion_paths),
        extensions: filter_list(raw.gpo_exclusion_extensions_toggle, &raw.gpo_exclusion_extensions),
        processes: filter_list(raw.gpo_exclusion_processes_toggle, &raw.gpo_exclusion_processes),
        ip_addresses: filter_list(raw.gpo_exclusion_ip_addresses_toggle, &raw.gpo_exclusion_ip_addresses),
        asr_paths: filter_list(raw.gpo_asr_exclusions_toggle, &raw.gpo_asr_exclusions),
    };

    // `DF-40`, §11 item 8: GPO `ASROnlyPerRuleExclusions` overrides local per-rule exclusions per GUID
    // (value name = rule GUID, REG_SZ data = `>`-delimited paths).
    let mut group_policy_asr_rule_exclusions = BTreeMap::new();
    if raw.gpo_asr_rule_exclusions_toggle != Some(0) {
        for (raw_guid, raw_paths) in &raw.gpo_asr_rule_exclusions {
            let lower = raw_guid.trim().to_ascii_lowercase();
            let Ok(id) = Id::parse(&lower) else {
                continue;
            };
            group_policy_owned.insert(format!("asr_rule_exclusions.{id}"));
            let paths: Vec<String> = raw_paths.split('>').filter(|s| !s.is_empty()).map(str::to_owned).collect();
            group_policy_asr_rule_exclusions.insert(id, paths);
        }
    }

    let disable_antispyware_gpo = raw.disable_antispyware_gpo.map(|opt_val| opt_val.is_some_and(|v| v != 0));
    let disable_local_admin_merge =
        raw.disable_local_admin_merge_gpo == Some(1) || raw.disable_local_admin_merge_mdm == Some(1);
    let hide_exclusions_from_local_admins =
        raw.hide_exclusions_from_local_admins_gpo == Some(1) || raw.hide_exclusions_from_local_admins_mdm == Some(1);

    ParsedDefenderRegistry {
        managed_defender_product_type: raw.managed_defender_product_type,
        force_defender_passive_mode: raw.force_defender_passive_mode,
        disable_antispyware_gpo,
        disable_local_admin_merge,
        hide_exclusions_from_local_admins,
        group_policy_owned,
        mdm_policy_manager_settings: raw.mdm_policy_manager_settings.clone(),
        group_policy_exclusions,
        group_policy_asr_rule_exclusions,
    }
}

/// Complete read-only Defender observation snapshot gathered from one endpoint (`P2.2b`, `DF-5` to `DF-57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderObservationSnapshot {
    /// Whether `defender_modern` (`root\Microsoft\Windows\Defender` + both class definitions via `GetObject`)
    /// is available (`DF-11`, §11 item 5).
    pub defender_modern_available: bool,
    /// Optional detail when `defender_modern_available == false` (`DF-11`).
    pub defender_modern_detail: Option<String>,
    /// Whether Windows Security Center (`IWSCProductList`) could be queried (`DF-48`, §11 item 12).
    pub security_center_available: Option<bool>,
    /// `true` when Windows Security Center enumeration succeeded partially but omitted one or more non-Defender
    /// entries or truncated above `MAX_REPORT_REGISTERED_AV` (`DF-48`, `H03-04`).
    pub security_center_partial_read_error: bool,
    /// Registered antivirus products returned by Windows Security Center (`DF-48`).
    pub registered_antivirus: Vec<RegisteredAntivirus>,
    /// `MSFT_MpPreference` WMI schema properties / method `[in]` parameter names discovered via `GetObject`
    /// (`DF-7`, §11 item 1). `None` if schema introspection was not available.
    pub available_wmi_parameters: Option<BTreeSet<String>>,
    /// Read-only `MSFT_MpComputerStatus` row, or error reason if querying status failed (`DF-10`).
    pub status: Result<RawDefenderStatus, String>,
    /// Read-only `MSFT_MpPreference` row, or error reason if querying preferences failed (`DF-10`, `DF-11`).
    pub preferences: Result<RawDefenderPreferences, String>,
    /// Raw registry values read from `HKLM` (`DF-12`, `DF-36`, `DF-37`, `DF-40`, `DF-46`, `DF-59`).
    pub registry: GpoRegistrySnapshot,
}

impl DefenderObservationSnapshot {
    /// Constructs an unavailable snapshot (e.g. non-Windows host or missing Defender WMI namespace, `DF-11`).
    #[must_use]
    pub fn unavailable(detail: impl Into<String>) -> Self {
        let msg = detail.into();
        Self {
            defender_modern_available: false,
            defender_modern_detail: Some(msg.clone()),
            security_center_available: Some(false),
            security_center_partial_read_error: false,
            registered_antivirus: Vec::new(),
            available_wmi_parameters: None,
            status: Err(msg.clone()),
            preferences: Err(msg),
            registry: GpoRegistrySnapshot::default(),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Pure decoders (`DF-12` to `DF-36`, §11 items 5–7)
// ---------------------------------------------------------------------------------------------------------

/// Returns `true` if `name` identifies Microsoft Defender itself in Windows Security Center (`DF-48`).
#[must_use]
pub fn is_defender_product_name(name: &str) -> bool {
    let trimmed = name.trim();
    DEFENDER_WSC_NAMES.iter().any(|candidate| trimmed.eq_ignore_ascii_case(candidate))
}

/// Returns `true` if any non-Defender antivirus registered with Windows Security Center is `on` (`DF-46`,
/// `DF-48`).
#[must_use]
pub fn is_other_antivirus_active(registered: &[RegisteredAntivirus]) -> bool {
    registered.iter().any(|av| av.state == AntivirusRegistrationState::On && !is_defender_product_name(&av.name))
}

/// Outcome of decoding one raw Windows Security Center `IWscProduct` entry (`DF-48`, `H03-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WscProductDecodeOutcome {
    /// Cleanly decoded antivirus product (`signatures_up_to_date` may be `None` without marking partial error).
    Decoded(RegisteredAntivirus),
    /// Defender's own WSC entry had an unreadable or unrecognized `WSC_SECURITY_PRODUCT_STATE`; omitted without
    /// setting `security_center_partial_read_error`.
    UnreadableDefenderState,
    /// Empty/control-only product name or non-Defender product with unreadable/unrecognized
    /// `WSC_SECURITY_PRODUCT_STATE`; omitted and marks `security_center_partial_read_error = true`.
    UnreadableProduct,
}

/// Pure decoder for raw Windows Security Center `IWscProduct` fields (`DF-48`, §11 item 12, `H03-04`).
///
/// Maps `WSC_SECURITY_PRODUCT_STATE` (`0=on`, `1=off`, `2=snoozed`, `3=expired`) and
/// `WSC_SECURITY_SIGNATURE_STATUS` (`0=out_of_date`, `1=up_to_date`, other/error=`None`). Never fabricates
/// `Off` on read errors or unknown state codes: returns [`WscProductDecodeOutcome::UnreadableDefenderState`]
/// for Defender's own entry and [`WscProductDecodeOutcome::UnreadableProduct`] for unreadable non-Defender
/// entries or empty/control-only product names.
#[must_use]
pub fn decode_wsc_product_fields(
    raw_name: &str,
    raw_state: Option<i32>,
    raw_signature_status: Option<i32>,
) -> WscProductDecodeOutcome {
    let Some(name) = sanitize_meta_text(Some(raw_name), MAX_REPORT_AV_NAME_BYTES) else {
        return WscProductDecodeOutcome::UnreadableProduct;
    };
    let state = match raw_state {
        Some(0) => AntivirusRegistrationState::On,
        Some(1) => AntivirusRegistrationState::Off,
        Some(2) => AntivirusRegistrationState::Snoozed,
        Some(3) => AntivirusRegistrationState::Expired,
        _ => {
            return if is_defender_product_name(&name) {
                WscProductDecodeOutcome::UnreadableDefenderState
            } else {
                WscProductDecodeOutcome::UnreadableProduct
            };
        }
    };
    let signatures_up_to_date = match raw_signature_status {
        Some(0) => Some(false),
        Some(1) => Some(true),
        _ => None,
    };
    WscProductDecodeOutcome::Decoded(RegisteredAntivirus { name, state, signatures_up_to_date })
}

/// Consecutive unprotected cycles required before `DF-49` raises a high-severity no-antivirus alert.
pub const DF49_CONSECUTIVE_UNPROTECTED_CYCLES: u32 = 2;

/// Why antivirus protection ownership is **unknown** rather than confirmed unprotected (`DF-48`, `DF-60`,
/// `P2.3a`, `H03-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AntivirusUnknownReason {
    /// `defender_modern` is available, no other AV is visibly `on` or declared `third_party`, and reading
    /// `MSFT_MpComputerStatus` failed (e.g., WMI timeout/access error). Reported as `error(status_read_error)`
    /// rather than `defender_off`.
    DefenderStatusUnreadable,
    /// `defender_modern` is available, Defender was cleanly read as `Passive` or `Off`, WSC is available, no
    /// readable non-Defender AV is `on`, and WSC suffered a partial product read error (`DF-46`, `DF-48`,
    /// `H03-04`). Reported as `error(security_center_read_error)` rather than `defender_off`.
    SecurityCenterReadError,
    /// Windows Server has `server_primary_antivirus = undeclared` while Defender is active, so OwnRMM cannot
    /// know whether a third-party AV is installed (`DF-60`). Reported as `not_enforced(server_antivirus_undeclared)`.
    ServerAntivirusUndeclared,
    /// Windows 10/11 client has Windows Security Center unavailable (`security_center_available == Some(false)`)
    /// and `server_primary_antivirus = undeclared` while Defender is active (`DF-48`, `DF-60`).
    SecurityCenterUnavailable,
}

impl AntivirusUnknownReason {
    /// Stable machine-readable code for diagnostics and CLI output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DefenderStatusUnreadable => "defender_status_unreadable",
            Self::SecurityCenterReadError => "security_center_read_error",
            Self::ServerAntivirusUndeclared => "server_antivirus_undeclared",
            Self::SecurityCenterUnavailable => "security_center_unavailable",
        }
    }
}

/// Why an endpoint is confirmed **unprotected** (Defender inactive with no active or declared replacement,
/// `DF-45`, `DF-46`, `DF-49`, `P2.3a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AntivirusUnprotectedReason {
    /// Defender was cleanly read as `Off` and no other AV accounts for protection.
    DefenderOffNoOtherAv,
    /// Defender was cleanly read as `Passive` (which provides no antivirus enforcement, `DF-45`) and no other
    /// AV accounts for protection.
    DefenderPassiveNoOtherAv,
}

impl AntivirusUnprotectedReason {
    /// Stable machine-readable code for diagnostics and CLI output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DefenderOffNoOtherAv => "defender_off_no_other_av",
            Self::DefenderPassiveNoOtherAv => "defender_passive_no_other_av",
        }
    }
}

/// Explicit antivirus ownership and protection classification for one Defender cycle (`DF-11`, `DF-12`,
/// `DF-45`–`DF-49`, `DF-60`, `P2.3a`).
///
/// Keeps **unknown** ([`Self::Unknown`]) strictly separate from confirmed **unprotected**
/// ([`Self::Unprotected`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AntivirusOwnership {
    /// Microsoft Defender is active and authorized on this device.
    DefenderActive,
    /// Another non-Defender antivirus registered in Windows Security Center is `on` while Defender is not active
    /// (`DF-46`, `DF-48`).
    OtherAntivirusActive,
    /// Windows Server (or a client whose Security Center is unavailable) explicitly declares
    /// `server_primary_antivirus = third_party` (`DF-60`).
    OtherAntivirusDeclared,
    /// Protection ownership cannot be determined (never misclassified as unprotected).
    Unknown(AntivirusUnknownReason),
    /// Confirmed no active antivirus protection (counts toward `DF-49`).
    Unprotected(AntivirusUnprotectedReason),
    /// `defender_modern` capability is unavailable (`DF-11`).
    DefenderUnavailable,
}

impl AntivirusOwnership {
    /// Returns `true` iff the endpoint is confirmed unprotected (`DF-46`, `DF-49`).
    #[must_use]
    pub const fn is_unprotected(self) -> bool {
        matches!(self, Self::Unprotected(_))
    }

    /// Returns `true` iff antivirus ownership/status is unknown (never conflated with unprotected).
    #[must_use]
    pub const fn is_unknown(self) -> bool {
        matches!(self, Self::Unknown(_))
    }

    /// Returns `true` iff this cycle counts as one consecutive unprotected cycle under `DF-49`.
    #[must_use]
    pub const fn counts_as_df49_unprotected_cycle(self) -> bool {
        self.is_unprotected()
    }

    /// Stable machine-readable label for CLI diagnostics and logs.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DefenderActive => "defender_active",
            Self::OtherAntivirusActive => "other_antivirus_active",
            Self::OtherAntivirusDeclared => "other_antivirus_declared",
            Self::Unknown(AntivirusUnknownReason::DefenderStatusUnreadable) => "unknown:defender_status_unreadable",
            Self::Unknown(AntivirusUnknownReason::SecurityCenterReadError) => "unknown:security_center_read_error",
            Self::Unknown(AntivirusUnknownReason::ServerAntivirusUndeclared) => "unknown:server_antivirus_undeclared",
            Self::Unknown(AntivirusUnknownReason::SecurityCenterUnavailable) => "unknown:security_center_unavailable",
            Self::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv) => {
                "unprotected:defender_off_no_other_av"
            }
            Self::Unprotected(AntivirusUnprotectedReason::DefenderPassiveNoOtherAv) => {
                "unprotected:defender_passive_no_other_av"
            }
            Self::DefenderUnavailable => "defender_unavailable",
        }
    }
}

/// Classifies antivirus ownership and separates **unknown** from **unprotected** (`DF-11`, `DF-12`,
/// `DF-45`–`DF-49`, `DF-60`, `P2.3a`).
#[must_use]
pub fn classify_antivirus_ownership(
    snapshot: &DefenderObservationSnapshot,
    actual: &DefenderActualState,
    desired: Option<&CompiledDefenderSettings>,
    effective_profile: &DeviceProfile,
) -> AntivirusOwnership {
    if !snapshot.defender_modern_available {
        return AntivirusOwnership::DefenderUnavailable;
    }

    let server_av = desired.map(|d| &d.server_primary_antivirus.value);

    if effective_profile.requires_server_primary_av_declaration() {
        if matches!(server_av, Some(PolicyValue::Known(ServerPrimaryAntivirus::ThirdParty))) {
            return AntivirusOwnership::OtherAntivirusDeclared;
        }
        if snapshot.status.is_err() {
            return AntivirusOwnership::Unknown(AntivirusUnknownReason::DefenderStatusUnreadable);
        }
        return match actual.running_mode {
            DefenderRunningMode::Active => match server_av {
                Some(PolicyValue::Known(ServerPrimaryAntivirus::Defender)) => AntivirusOwnership::DefenderActive,
                Some(PolicyValue::Known(ServerPrimaryAntivirus::ThirdParty)) => {
                    AntivirusOwnership::OtherAntivirusDeclared
                }
                None | Some(PolicyValue::Known(ServerPrimaryAntivirus::Undeclared)) | Some(PolicyValue::Unknown(_)) => {
                    if effective_profile.windows_role == Some(WindowsRole::Server) {
                        AntivirusOwnership::Unknown(AntivirusUnknownReason::ServerAntivirusUndeclared)
                    } else {
                        AntivirusOwnership::Unknown(AntivirusUnknownReason::SecurityCenterUnavailable)
                    }
                }
            },
            DefenderRunningMode::Passive => {
                AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderPassiveNoOtherAv)
            }
            DefenderRunningMode::Off => {
                AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv)
            }
        };
    }

    if actual.running_mode != DefenderRunningMode::Active && actual.other_antivirus_active {
        return AntivirusOwnership::OtherAntivirusActive;
    }

    if snapshot.status.is_err() {
        return AntivirusOwnership::Unknown(AntivirusUnknownReason::DefenderStatusUnreadable);
    }

    match actual.running_mode {
        DefenderRunningMode::Active => AntivirusOwnership::DefenderActive,
        DefenderRunningMode::Passive | DefenderRunningMode::Off if snapshot.security_center_partial_read_error => {
            AntivirusOwnership::Unknown(AntivirusUnknownReason::SecurityCenterReadError)
        }
        DefenderRunningMode::Passive => {
            AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderPassiveNoOtherAv)
        }
        DefenderRunningMode::Off => AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv),
    }
}

/// Pure `DF-49` consecutive-cycle evaluator tracking whether two cycles running found Defender not active and
/// no other antivirus accounting for protection (`DF-49`, `DF-60`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Df49NoAntivirusTracker {
    consecutive_unprotected_cycles: u32,
}

impl Df49NoAntivirusTracker {
    /// Creates a new tracker starting at zero consecutive unprotected cycles.
    #[must_use]
    pub const fn new() -> Self {
        Self { consecutive_unprotected_cycles: 0 }
    }

    /// Records one completed post-grace cycle's [`AntivirusOwnership`] and returns `true` iff `DF-49`'s
    /// high-severity no-antivirus alert condition is now satisfied (`>= 2` consecutive unprotected cycles).
    ///
    /// Any protected cycle (`DefenderActive`, `OtherAntivirusActive`, `OtherAntivirusDeclared`) or non-confirmed
    /// cycle (`Unknown`, `DefenderUnavailable`) resets the consecutive counter to `0`.
    pub const fn record_cycle(&mut self, ownership: AntivirusOwnership) -> bool {
        if ownership.counts_as_df49_unprotected_cycle() {
            self.consecutive_unprotected_cycles = self.consecutive_unprotected_cycles.saturating_add(1);
        } else {
            self.consecutive_unprotected_cycles = 0;
        }
        self.alert_due()
    }

    /// Number of consecutive completed cycles currently classified as confirmed unprotected.
    #[must_use]
    pub const fn consecutive_unprotected_cycles(&self) -> u32 {
        self.consecutive_unprotected_cycles
    }

    /// Whether `DF-49`'s two-consecutive-cycles-without-protection alert condition holds.
    #[must_use]
    pub const fn alert_due(&self) -> bool {
        self.consecutive_unprotected_cycles >= DF49_CONSECUTIVE_UNPROTECTED_CYCLES
    }

    /// Resets the consecutive unprotected counter (e.g. on device identity reset).
    pub const fn reset(&mut self) {
        self.consecutive_unprotected_cycles = 0;
    }
}

/// Evaluates from one wire `PR-173` [`PolicyReport`] whether the server counts that cycle as confirmed
/// unprotected under `DF-49` (`DF-49`, `DF-60`, `DF-62`).
///
/// Mirrors the exact facts the server inspects on each received `policy.report`:
/// - `false` if Defender observation is missing, if Defender is `Active`, if settings report `status_read_error`
///   (`Unknown` status rather than confirmed unprotected), or if `defender_modern` is unavailable.
/// - On a Windows Server or a client reporting `security_center_available == Some(false)` (`DF-48`, `DF-60`):
///   `false` if policy declares `server_primary_antivirus = third_party`, otherwise `true` when Defender is not
///   `Active` and status was read cleanly.
/// - On a Windows client with Security Center available: `false` if any non-Defender registered antivirus is `on`,
///   otherwise `true` when Defender is not `Active` and status was read cleanly.
#[must_use]
pub fn report_counts_as_df49_unprotected(
    report: &PolicyReport,
    profile: &DeviceProfile,
    desired: &CompiledDefenderSettings,
) -> bool {
    let Some(obs) = report.defender.as_ref() else {
        return false;
    };
    if obs.running_mode == DefenderRunningMode::Active {
        return false;
    }
    // `DF-11` (`not_applicable(defender_unavailable)`) and unreadable ownership (`error(status_read_error)` or
    // `error(security_center_read_error)`) are NOT confirmed unprotected (`P2.3a`, `H03-04`).
    if report.settings.values().any(|s| {
        s.state == ComplianceState::Error
            && matches!(s.reason.as_deref(), Some("status_read_error" | "security_center_read_error"))
    }) {
        return false;
    }
    if !report.settings.is_empty()
        && report
            .settings
            .values()
            .all(|s| s.state == ComplianceState::NotApplicable && s.reason.as_deref() == Some("defender_unavailable"))
    {
        return false;
    }

    let requires_server_decl =
        profile.requires_server_primary_av_declaration() || obs.security_center_available == Some(false);
    if requires_server_decl {
        return !matches!(
            desired.server_primary_antivirus.value,
            PolicyValue::Known(ServerPrimaryAntivirus::ThirdParty)
        );
    }

    !is_other_antivirus_active(&obs.registered_antivirus)
}

/// Specific reason why an endpoint failed post-removal Defender handover verification and must halt rollout
/// (`P2.3`, `DF-45`–`DF-49`, `DF-60`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoverBlockReason {
    /// No post-removal `policy.report` has been uploaded/collected for this device yet.
    MissingReport,
    /// Uploaded report's `policy_sha256` does not match the expected Defender policy hash.
    PolicySha256Mismatch {
        /// Expected compiled policy SHA-256.
        expected: Sha256Hex,
        /// Observed `policy_sha256` in the report (`None` if cache was empty/corrupt).
        observed: Option<Sha256Hex>,
    },
    /// Report omitted the `defender` observation section entirely.
    MissingDefenderObservation,
    /// Defender did not become active (`running_mode != Active`) after third-party AV removal.
    DefenderNotActive {
        /// Observed Defender running mode (`Off` or `Passive`).
        running_mode: DefenderRunningMode,
        /// Whether Group Policy `DisableAntiSpyware = 1` was reported.
        disable_antispyware_gpo: Option<bool>,
        /// Whether this report counts as confirmed unprotected under `DF-49`.
        df49_unprotected: bool,
    },
    /// Another non-Defender antivirus product is still registered as `on` in Windows Security Center.
    OtherAntivirusStillActive {
        /// Names of non-Defender registered antivirus products still reporting `on`.
        active_products: Vec<String>,
    },
    /// One or more managed settings failed to reach an active/enforced state (`defender_off`, `drift`, `error`,
    /// `not_auditable`, `managed_elsewhere(other_antivirus)`, or `not_enforced` due to undeclared server AV /
    /// observation-only mode).
    SettingsNotActive {
        /// Failing `(setting_key, state)` pairs in deterministic sorted order.
        failing_settings: Vec<(String, ComplianceState)>,
    },
}

/// Per-device Defender handover verification outcome (`P2.3`, `DF-45`–`DF-49`, `DF-60`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoverDeviceVerdict {
    /// Defender is confirmed `Active`, matches the expected policy hash, and all applicable managed settings
    /// reached active/enforced compliance (`Compliant` / `Repaired` / `NotApplicable`, or an explicit non-AV
    /// authority such as GPO/Tamper Protection/MDM).
    ActiveAndCompliant,
    /// Protection failed to become active or failed verification; rollout MUST stop.
    Halted(Vec<HandoverBlockReason>),
}

impl HandoverDeviceVerdict {
    /// Returns `true` iff this device passed handover verification cleanly.
    #[must_use]
    pub const fn is_active_and_compliant(&self) -> bool {
        matches!(self, Self::ActiveAndCompliant)
    }
}

/// Cohort-level handover rollout decision (`P2.3`, `P6.5a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoverCohortGate {
    /// Every device in the cohort proved Defender active and compliant; safe to proceed to the next cohort.
    Proceed,
    /// At least one device failed to activate Defender protection; rollout MUST stop immediately.
    Stop {
        /// Every device in the cohort that failed verification, with its block reasons.
        halted_devices: BTreeMap<Id, Vec<HandoverBlockReason>>,
    },
}

/// Evaluates whether one device's post-removal `policy.report` proves Defender became active and applied the
/// expected policy (`P2.3`, `DF-45`–`DF-49`, `DF-60`).
#[must_use]
pub fn evaluate_handover_device(
    report: Option<&PolicyReport>,
    expected_policy_sha256: Sha256Hex,
    profile: &DeviceProfile,
    desired: &CompiledDefenderSettings,
) -> HandoverDeviceVerdict {
    let Some(rep) = report else {
        return HandoverDeviceVerdict::Halted(vec![HandoverBlockReason::MissingReport]);
    };

    let mut reasons = Vec::new();
    if rep.policy_sha256 != Some(expected_policy_sha256) {
        reasons.push(HandoverBlockReason::PolicySha256Mismatch {
            expected: expected_policy_sha256,
            observed: rep.policy_sha256,
        });
    }

    let Some(obs) = rep.defender.as_ref() else {
        reasons.push(HandoverBlockReason::MissingDefenderObservation);
        return HandoverDeviceVerdict::Halted(reasons);
    };

    if obs.running_mode != DefenderRunningMode::Active {
        reasons.push(HandoverBlockReason::DefenderNotActive {
            running_mode: obs.running_mode,
            disable_antispyware_gpo: obs.disable_antispyware_gpo,
            df49_unprotected: report_counts_as_df49_unprotected(rep, profile, desired),
        });
    }

    let active_other: Vec<String> = obs
        .registered_antivirus
        .iter()
        .filter(|p| p.state == AntivirusRegistrationState::On && !is_defender_product_name(&p.name))
        .map(|p| p.name.clone())
        .collect();
    if !active_other.is_empty() {
        reasons.push(HandoverBlockReason::OtherAntivirusStillActive { active_products: active_other });
    }

    let mut failing_settings: Vec<(String, ComplianceState)> = Vec::new();
    if rep.settings.is_empty() {
        failing_settings.push(("*".to_owned(), ComplianceState::Error));
    } else {
        for (key, entry) in &rep.settings {
            let blocks_handover = match entry.state {
                ComplianceState::DefenderOff
                | ComplianceState::Drift
                | ComplianceState::Error
                | ComplianceState::NotAuditable => true,
                ComplianceState::ManagedElsewhere => entry.owner == Some(PolicyOwner::OtherAntivirus),
                ComplianceState::NotEnforced => {
                    matches!(entry.reason.as_deref(), Some("server_antivirus_undeclared" | "observation_only"))
                }
                ComplianceState::Compliant | ComplianceState::Repaired | ComplianceState::NotApplicable => false,
            };
            if blocks_handover {
                failing_settings.push((key.clone(), entry.state));
            }
        }
    }
    if !failing_settings.is_empty() {
        reasons.push(HandoverBlockReason::SettingsNotActive { failing_settings });
    }

    if reasons.is_empty() { HandoverDeviceVerdict::ActiveAndCompliant } else { HandoverDeviceVerdict::Halted(reasons) }
}

/// Evaluates an antivirus-removal handover cohort and halts rollout if any device failed to activate Defender
/// protection (`P2.3`, `P6.5a`).
#[must_use]
pub fn evaluate_handover_cohort(
    devices: &[(Id, Option<&PolicyReport>, &DeviceProfile, &CompiledDefenderSettings)],
    expected_policy_sha256: Sha256Hex,
) -> HandoverCohortGate {
    let mut halted_devices = BTreeMap::new();
    for (device_id, report, profile, desired) in devices {
        if let HandoverDeviceVerdict::Halted(reasons) =
            evaluate_handover_device(*report, expected_policy_sha256, profile, desired)
        {
            halted_devices.insert(device_id.clone(), reasons);
        }
    }
    if halted_devices.is_empty() { HandoverCohortGate::Proceed } else { HandoverCohortGate::Stop { halted_devices } }
}

/// Interprets `MSFT_MpComputerStatus.ControlledConfigurationState` (`DF-39` check 2, §3).
///
/// Only explicit enforcement values return `true`; absent, off, disabled, or audit states return `false`.
#[must_use]
pub fn is_controlled_configuration_enforced(raw: Option<&str>) -> bool {
    let Some(text) = raw.map(str::trim) else {
        return false;
    };
    matches!(text.to_ascii_lowercase().as_str(), "1" | "enforced" | "enabled" | "on" | "true" | "active")
}

/// Parses a DMTF CIM_DATETIME string (`YYYYMMDDHHMMSS.mmmmmm±OOO`) into UTC Unix milliseconds (`DF-14`).
///
/// WMI encodes `AntivirusSignatureLastUpdated` in local time with its signed UTC offset in minutes
/// (`local = UTC + offset_min`, so `UTC = local - offset_min`). If the offset field is wildcarded (`***`),
/// `fallback_tz_offset_min` is used when provided. Returns `None` on null, wildcarded date, or malformed text.
#[must_use]
pub fn parse_cim_datetime_utc_ms(raw: &str, fallback_tz_offset_min: Option<i32>) -> Option<i64> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 25 || bytes[14] != b'.' {
        return None;
    }

    let year: i32 = trimmed.get(0..4)?.parse().ok()?;
    let month: u32 = trimmed.get(4..6)?.parse().ok()?;
    let day: u32 = trimmed.get(6..8)?.parse().ok()?;
    let hour: u32 = trimmed.get(8..10)?.parse().ok()?;
    let minute: u32 = trimmed.get(10..12)?.parse().ok()?;
    let second: u32 = trimmed.get(12..14)?.parse().ok()?;
    let micros_str = trimmed.get(15..21)?;
    let millis: u32 = if micros_str == "******" { 0 } else { micros_str.parse::<u32>().ok()? / 1_000 };

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let sign = bytes[21];
    let offset_str = trimmed.get(22..25)?;
    let offset_min: i32 = if offset_str == "***" {
        fallback_tz_offset_min?
    } else {
        let mag: i32 = offset_str.parse().ok()?;
        if mag > 840 {
            return None;
        }
        match sign {
            b'+' => mag,
            b'-' => -mag,
            _ => return None,
        }
    };

    let days = days_from_civil(year, month, day);
    let local_sec = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))?;
    let utc_sec = local_sec.checked_sub(i64::from(offset_min) * 60)?;
    utc_sec.checked_mul(1_000)?.checked_add(i64::from(millis))
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub(crate) const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a Gregorian `(year, month, day)` date to days since `1970-01-01` (Howard Hinnant's algorithm).
pub(crate) const fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Decodes an inverted Defender `Disable*` boolean into [`ObservedSetting<Toggle>`] (§4).
#[must_use]
pub fn decode_disable_toggle(raw: Option<bool>, read_err: Option<&str>, prop: &str) -> ObservedSetting<Toggle> {
    if let Some(err) = read_err {
        return ObservedSetting::ReadError(err.to_owned());
    }
    match raw {
        Some(false) => ObservedSetting::Value(Toggle::On),
        Some(true) => ObservedSetting::Value(Toggle::Off),
        None => ObservedSetting::ReadError(format!("missing_{prop}")),
    }
}

/// Decodes `EnableNetworkProtection` / `PUAProtection` (`0` off, `1` block, `2` audit, `DF-16`).
#[must_use]
pub fn decode_protection_mode(raw: Option<u64>, read_err: Option<&str>, prop: &str) -> ObservedSetting<ProtectionMode> {
    if let Some(err) = read_err {
        return ObservedSetting::ReadError(err.to_owned());
    }
    match raw {
        Some(0) => ObservedSetting::Value(ProtectionMode::Off),
        Some(1) => ObservedSetting::Value(ProtectionMode::Block),
        Some(2) => ObservedSetting::Value(ProtectionMode::Audit),
        Some(other) => ObservedSetting::UnknownValue(other.to_string()),
        None => ObservedSetting::ReadError(format!("missing_{prop}")),
    }
}

/// Decodes `MAPSReporting` (`0` off, `1` basic -> `on`, `2` advanced -> `on`, `DF-16`).
#[must_use]
pub fn decode_maps_reporting(raw: Option<u64>, read_err: Option<&str>) -> ObservedSetting<Toggle> {
    if let Some(err) = read_err {
        return ObservedSetting::ReadError(err.to_owned());
    }
    match raw {
        Some(0) => ObservedSetting::Value(Toggle::Off),
        Some(1 | 2) => ObservedSetting::Value(Toggle::On),
        Some(other) => ObservedSetting::UnknownValue(other.to_string()),
        None => ObservedSetting::ReadError("missing_MAPSReporting".to_owned()),
    }
}

/// Decodes `SubmitSamplesConsent` (`0` prompt, `1` safe, `2` never, `3` all, `DF-16`).
#[must_use]
pub fn decode_sample_submission(raw: Option<u64>, read_err: Option<&str>) -> ObservedSetting<SampleSubmission> {
    if let Some(err) = read_err {
        return ObservedSetting::ReadError(err.to_owned());
    }
    match raw {
        Some(0) => ObservedSetting::Value(SampleSubmission::Prompt),
        Some(1) => ObservedSetting::Value(SampleSubmission::Safe),
        Some(2) => ObservedSetting::Value(SampleSubmission::Never),
        Some(3) => ObservedSetting::Value(SampleSubmission::All),
        Some(other) => ObservedSetting::UnknownValue(other.to_string()),
        None => ObservedSetting::ReadError("missing_SubmitSamplesConsent".to_owned()),
    }
}

/// Decodes `CloudBlockLevel` (`0` default, `1` moderate, `2` high, `4` high_plus, `6` zero_tolerance,
/// `DF-16`, §11 item 9).
#[must_use]
pub fn decode_cloud_block_level(raw: Option<u64>, read_err: Option<&str>) -> ObservedSetting<ObservedCloudBlockLevel> {
    if let Some(err) = read_err {
        return ObservedSetting::ReadError(err.to_owned());
    }
    match raw {
        Some(0) => ObservedSetting::Value(ObservedCloudBlockLevel::Default),
        Some(1) => ObservedSetting::Value(ObservedCloudBlockLevel::Moderate),
        Some(2) => ObservedSetting::Value(ObservedCloudBlockLevel::High),
        Some(4) => ObservedSetting::Value(ObservedCloudBlockLevel::HighPlus),
        Some(6) => ObservedSetting::Value(ObservedCloudBlockLevel::ZeroTolerance),
        Some(other) => ObservedSetting::UnknownValue(other.to_string()),
        None => ObservedSetting::ReadError("missing_CloudBlockLevel".to_owned()),
    }
}

/// Decodes `CloudExtendedTimeout` (`0..=50`, `DF-16`).
#[must_use]
pub fn decode_cloud_extended_timeout(raw: Option<u64>, read_err: Option<&str>) -> ObservedSetting<u64> {
    if let Some(err) = read_err {
        return ObservedSetting::ReadError(err.to_owned());
    }
    match raw {
        Some(v) if v <= CLOUD_EXTENDED_TIMEOUT_MAX_S => ObservedSetting::Value(v),
        Some(other) => ObservedSetting::UnknownValue(other.to_string()),
        None => ObservedSetting::ReadError("missing_CloudExtendedTimeout".to_owned()),
    }
}

/// Parses a Defender CSP `Policy Manager` ASR rules string (`guid=action|guid=action`) into canonical
/// `asr_rules.<guid>` setting keys (`DF-39` check 5, `DF-40`).
#[must_use]
pub fn parse_policy_manager_asr_keys(raw: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for entry in raw.split('|') {
        let trimmed = entry.trim();
        let Some((raw_guid, raw_action)) = trimmed.split_once('=') else {
            continue;
        };
        if raw_action.trim().is_empty() {
            continue;
        }
        let lower = raw_guid.trim().to_ascii_lowercase();
        if let Ok(id) = Id::parse(&lower) {
            keys.push(format!("asr_rules.{id}"));
        }
    }
    keys
}

/// Returns `true` when Defender's parallel `AttackSurfaceReductionRules_Ids` and `_Actions` arrays have
/// consistent lengths (both absent/empty, or equal length) (`DF-25`).
#[must_use]
pub fn asr_parallel_lists_aligned(ids: Option<&[String]>, actions: Option<&[u64]>) -> bool {
    match (ids, actions) {
        (None, None) | (Some([]), None) | (None, Some([])) => true,
        (Some(i), Some(a)) => i.len() == a.len(),
        _ => false,
    }
}

/// Decodes Defender's parallel `AttackSurfaceReductionRules_Ids` and `_Actions` arrays (`DF-21`, `DF-25`,
/// `DF-26`).
#[must_use]
pub fn decode_asr_rules(
    ids: Option<&[String]>,
    actions: Option<&[u64]>,
    read_err: Option<&str>,
) -> BTreeMap<Id, ObservedSetting<ObservedAsrRuleMode>> {
    let mut out = BTreeMap::new();
    if let Some(err) = read_err {
        for rule in ASR_RULES {
            if let Ok(id) = Id::parse(rule.guid) {
                out.insert(id, ObservedSetting::ReadError(err.to_owned()));
            }
        }
        return out;
    }

    let (ids_slice, actions_slice) = match (ids, actions) {
        (None, None) | (Some([]), None) | (None, Some([])) => return out,
        (Some(i), Some(a)) if i.len() == a.len() => (i, a),
        _ => {
            // Parallel array length mismatch: fail closed by reporting read_error on all catalog rules.
            for rule in ASR_RULES {
                if let Ok(id) = Id::parse(rule.guid) {
                    out.insert(id, ObservedSetting::ReadError("asr_parallel_list_mismatch".to_owned()));
                }
            }
            return out;
        }
    };

    for (raw_id, &action) in ids_slice.iter().zip(actions_slice.iter()) {
        let lower = raw_id.trim().to_ascii_lowercase();
        let Ok(id) = Id::parse(&lower) else {
            continue;
        };
        let obs = match action {
            0 => ObservedSetting::Value(ObservedAsrRuleMode::Off),
            1 => ObservedSetting::Value(ObservedAsrRuleMode::Block),
            2 => ObservedSetting::Value(ObservedAsrRuleMode::Audit),
            5 => ObservedSetting::Value(ObservedAsrRuleMode::NotConfigured),
            6 => ObservedSetting::Value(ObservedAsrRuleMode::Warn),
            other => ObservedSetting::UnknownValue(other.to_string()),
        };
        match out.get(&id) {
            Some(prev) if prev != &obs => {
                // Conflicting duplicate GUID in parallel arrays: fail closed for this rule (`DF-25`).
                out.insert(id, ObservedSetting::ReadError("asr_duplicate_conflicting_guid".to_owned()));
            }
            _ => {
                out.insert(id, obs);
            }
        }
    }
    out
}

/// Decodes one Defender exclusion list (`DF-32`, `DF-36`, §11 item 7).
///
/// If `hide_from_admins_registry` is `true` OR the WMI list contains [`HIDDEN_EXCLUSIONS_SENTINEL`],
/// returns [`ObservedSet::Hidden`] so unreadable exclusions can never prove compliance or report "none
/// unlisted" (`DF-36`). Otherwise preserves verbatim strings for `DF-32` / `DF-63`.
#[must_use]
pub fn decode_exclusion_set(
    raw: Option<&[String]>,
    hide_from_admins_registry: bool,
    read_err: Option<&str>,
) -> ObservedSet {
    if hide_from_admins_registry {
        return ObservedSet::Hidden;
    }
    if let Some(err) = read_err {
        return ObservedSet::ReadError(err.to_owned());
    }
    let Some(entries) = raw else {
        return ObservedSet::Values(Vec::new());
    };
    if is_hidden_exclusion_sentinel(entries) {
        return ObservedSet::Hidden;
    }
    ObservedSet::Values(entries.to_vec())
}

/// Returns `true` when Defender's parallel `AttackSurfaceReductionRules_RuleSpecificExclusions_Id` and
/// `AttackSurfaceReductionRules_RuleSpecificExclusions` arrays have consistent lengths (`DF-29`, `Q-105`).
#[must_use]
pub fn asr_rule_exclusion_lists_aligned(ids: Option<&[String]>, exclusions: Option<&[String]>) -> bool {
    match (ids, exclusions) {
        (None, None) | (Some([]), None) | (None, Some([])) => true,
        (Some(i), Some(e)) => i.len() == e.len(),
        _ => false,
    }
}

/// Decodes Defender's parallel `AttackSurfaceReductionRules_RuleSpecificExclusions_Id` and
/// `AttackSurfaceReductionRules_RuleSpecificExclusions` (`|`-delimited) arrays (`DF-29`, `DF-36`, `Q-105`,
/// §11 item 8).
#[must_use]
pub fn decode_asr_rule_exclusions(
    ids: Option<&[String]>,
    exclusions: Option<&[String]>,
    hide_from_admins_registry: bool,
    read_err: Option<&str>,
) -> BTreeMap<Id, ObservedSet> {
    let all_rules_with = |make: &dyn Fn() -> ObservedSet| -> BTreeMap<Id, ObservedSet> {
        let mut out = BTreeMap::new();
        for rule in ASR_RULES {
            if let Ok(id) = Id::parse(rule.guid) {
                out.insert(id, make());
            }
        }
        out
    };

    if hide_from_admins_registry
        || ids.is_some_and(is_hidden_exclusion_sentinel)
        || exclusions.is_some_and(is_hidden_exclusion_sentinel)
    {
        return all_rules_with(&|| ObservedSet::Hidden);
    }
    if let Some(err) = read_err {
        return all_rules_with(&|| ObservedSet::ReadError(err.to_owned()));
    }

    let (ids_slice, excl_slice) = match (ids, exclusions) {
        (None, None) | (Some([]), None) | (None, Some([])) => return BTreeMap::new(),
        (Some(i), Some(e)) if i.len() == e.len() => (i, e),
        _ => {
            return all_rules_with(&|| ObservedSet::ReadError("asr_rule_exclusions_parallel_list_mismatch".to_owned()));
        }
    };

    let mut grouped: BTreeMap<Id, Vec<String>> = BTreeMap::new();
    for (raw_id, raw_paths) in ids_slice.iter().zip(excl_slice.iter()) {
        let lower = raw_id.trim().to_ascii_lowercase();
        let Ok(id) = Id::parse(&lower) else {
            continue;
        };
        let bucket = grouped.entry(id).or_default();
        for part in raw_paths.split('|') {
            if part.is_empty() {
                continue;
            }
            if !bucket.iter().any(|existing| existing.eq_ignore_ascii_case(part)) {
                bucket.push(part.to_owned());
            }
        }
    }

    grouped.into_iter().map(|(id, paths)| (id, ObservedSet::Values(paths))).collect()
}

// ---------------------------------------------------------------------------------------------------------
// Actual state construction & evaluation (`DF-51`, `DF-52`, `DF-56`, `DF-57`, `DF-62`, `PR-173`)
// ---------------------------------------------------------------------------------------------------------

/// Caller-supplied runtime context passed into [`evaluate_defender_observation`] so observation remains
/// completely deterministic and clock-free (`DF-14`, `DF-52`, `DF-55`, `PR-173`).
#[derive(Debug, Clone)]
pub struct DefenderObservationContext {
    /// Current UTC timestamp in Unix milliseconds (`DF-14`, `PR-176`).
    pub now_utc_ms: i64,
    /// Clock source that produced `now_utc_ms` (`PR-53`, `PR-176`).
    pub time_source: InventoryTimeSource,
    /// Fallback local UTC offset in minutes used only if `AntivirusSignatureLastUpdated` omits its offset.
    pub fallback_tz_offset_min: Option<i32>,
    /// Elapsed milliseconds Defender has been active or passive since boot or leaving `Off` (`DF-14`).
    pub active_or_passive_duration_ms: u64,
    /// Exclusions OwnRMM itself added and cached (`DF-63`).
    pub agent_added_exclusions: ExclusionsByKind<AgentAddedExclusion>,
    /// Per-rule ASR exclusions OwnRMM itself added and cached (`DF-63`, `Q-105`).
    pub agent_added_asr_rule_exclusions: BTreeMap<Id, Vec<AgentAddedExclusion>>,
    /// Setting keys currently suppressed as flapping `managed_elsewhere(unknown)` (`DF-53`).
    pub flapping_managed_elsewhere: BTreeSet<String>,
    /// Unique identifier for the resulting `policy.report` (`PR-173`).
    pub report_id: Id,
    /// Monotonic sequence number for the resulting `policy.report` (`1..=2^53-1`, `PR-173`).
    pub sequence: u64,
    /// Maximum wire frame budget in bytes for `policy.report` (`<= 256 KiB`, `PR-140`, `PR-173`).
    pub max_frame_bytes: usize,
    /// Optional pre-repair values for settings that were repaired during an enforcement pass (`P2.2c`, `DF-53`).
    /// Always empty during read-only `P2.2b` observation.
    pub repaired_overrides: BTreeMap<String, Value>,
    /// Optional post-write or `DF-41`-suppressed `managed_elsewhere` owners discovered during enforcement
    /// (`P2.2c`, `DF-38`, `DF-39`, `DF-41`). Always empty during read-only `P2.2b` observation.
    pub managed_elsewhere_overrides: BTreeMap<String, PolicyOwner>,
    /// Optional post-write `DF-59` owner attributions for unlisted exclusion entries whose `Remove` did not hold,
    /// keyed by `(setting_key, normalized_entry)`. Always empty during read-only `P2.2b` observation.
    pub suppressed_unlisted_owners: BTreeMap<(String, String), PolicyOwner>,
    /// Setting keys skipped because `DF-50`'s half-drift-interval cycle deadline expired before writing them.
    pub cycle_timeout_keys: BTreeSet<String>,
    /// Setting keys whose write succeeded (`Ok(())`) but whose mandatory post-write preference read-back failed
    /// (`DF-10`, `DF-38`, `DF-56`, `DF-62`, `H02-05`).
    pub readback_error_keys: BTreeSet<String>,
}

impl DefenderObservationContext {
    /// Builds a read-only observation context with default 256 KiB frame budget and empty repair state.
    #[must_use]
    pub fn read_only(
        report_id: Id,
        sequence: u64,
        now_utc_ms: i64,
        time_source: InventoryTimeSource,
        active_or_passive_duration_ms: u64,
    ) -> Self {
        Self {
            now_utc_ms,
            time_source,
            fallback_tz_offset_min: None,
            active_or_passive_duration_ms,
            agent_added_exclusions: ExclusionsByKind::default(),
            agent_added_asr_rule_exclusions: BTreeMap::new(),
            flapping_managed_elsewhere: BTreeSet::new(),
            report_id,
            sequence,
            max_frame_bytes: FRAME_BYTES_TO_SERVER,
            repaired_overrides: BTreeMap::new(),
            managed_elsewhere_overrides: BTreeMap::new(),
            suppressed_unlisted_owners: BTreeMap::new(),
            cycle_timeout_keys: BTreeSet::new(),
            readback_error_keys: BTreeSet::new(),
        }
    }
}

/// Converts a [`DefenderObservationSnapshot`] + runtime context into [`DefenderActualState`] (`DF-52`).
#[must_use]
pub fn build_defender_actual_state(
    snapshot: &DefenderObservationSnapshot,
    now_utc_ms: i64,
    fallback_tz_offset_min: Option<i32>,
    active_or_passive_duration_ms: u64,
    agent_added_exclusions: ExclusionsByKind<AgentAddedExclusion>,
    agent_added_asr_rule_exclusions: BTreeMap<Id, Vec<AgentAddedExclusion>>,
    flapping_managed_elsewhere: BTreeSet<String>,
) -> DefenderActualState {
    let parsed_reg = parse_gpo_registry_snapshot(&snapshot.registry);
    let other_antivirus_active =
        snapshot.security_center_available != Some(false) && is_other_antivirus_active(&snapshot.registered_antivirus);

    let (
        running_mode,
        controlled_configuration_enforced,
        is_tamper_protected,
        platform_version,
        engine_version,
        signature_age,
    ) = match &snapshot.status {
        Ok(st) => {
            let mode = classify_running_mode(
                st.am_service_enabled.unwrap_or(false),
                st.am_running_mode.as_deref(),
                parsed_reg.force_defender_passive_mode,
            );
            let last_updated_utc_ms = st
                .signature_last_updated_raw
                .as_deref()
                .and_then(|raw| parse_cim_datetime_utc_ms(raw, fallback_tz_offset_min));
            let sig_age = compute_signature_age(last_updated_utc_ms, now_utc_ms, st.signature_age_days);
            (
                mode,
                is_controlled_configuration_enforced(st.controlled_configuration_state.as_deref()),
                st.is_tamper_protected,
                st.product_version.clone(),
                st.engine_version.clone(),
                Some(sig_age),
            )
        }
        Err(_) => (DefenderRunningMode::Off, false, None, None, None, None),
    };

    let (prefs_opt, prefs_err): (Option<&RawDefenderPreferences>, Option<&str>) = match &snapshot.preferences {
        Ok(p) => (Some(p), None),
        Err(err) => (None, Some(err.as_str())),
    };

    let hide_admins = parsed_reg.hide_exclusions_from_local_admins;
    let asr_rules = decode_asr_rules(
        prefs_opt.and_then(|p| p.asr_rule_ids.as_deref()),
        prefs_opt.and_then(|p| p.asr_rule_actions.as_deref()),
        prefs_err,
    );
    let asr_rule_exclusions = decode_asr_rule_exclusions(
        prefs_opt.and_then(|p| p.asr_rule_exclusion_ids.as_deref()),
        prefs_opt.and_then(|p| p.asr_rule_exclusions.as_deref()),
        hide_admins,
        prefs_err,
    );

    DefenderActualState {
        running_mode,
        other_antivirus_active,
        controlled_configuration_enforced,
        managed_defender_product_type: parsed_reg.managed_defender_product_type,
        disable_local_admin_merge: parsed_reg.disable_local_admin_merge,
        is_tamper_protected,
        platform_version,
        engine_version,
        signature_age,
        active_or_passive_duration_ms,
        group_policy_owned: parsed_reg.group_policy_owned,
        flapping_managed_elsewhere,
        realtime_protection: decode_disable_toggle(
            prefs_opt.and_then(|p| p.disable_realtime_monitoring),
            prefs_err,
            "DisableRealtimeMonitoring",
        ),
        behavior_monitoring: decode_disable_toggle(
            prefs_opt.and_then(|p| p.disable_behavior_monitoring),
            prefs_err,
            "DisableBehaviorMonitoring",
        ),
        ioav_protection: decode_disable_toggle(
            prefs_opt.and_then(|p| p.disable_ioav_protection),
            prefs_err,
            "DisableIOAVProtection",
        ),
        script_scanning: decode_disable_toggle(
            prefs_opt.and_then(|p| p.disable_script_scanning),
            prefs_err,
            "DisableScriptScanning",
        ),
        network_protection: decode_protection_mode(
            prefs_opt.and_then(|p| p.enable_network_protection),
            prefs_err,
            "EnableNetworkProtection",
        ),
        allow_network_protection_on_win_server: prefs_opt.and_then(|p| p.allow_network_protection_on_win_server),
        pua_protection: decode_protection_mode(prefs_opt.and_then(|p| p.pua_protection), prefs_err, "PUAProtection"),
        cloud_protection: decode_maps_reporting(prefs_opt.and_then(|p| p.maps_reporting), prefs_err),
        block_at_first_sight: decode_disable_toggle(
            prefs_opt.and_then(|p| p.disable_block_at_first_seen),
            prefs_err,
            "DisableBlockAtFirstSeen",
        ),
        sample_submission: decode_sample_submission(prefs_opt.and_then(|p| p.submit_samples_consent), prefs_err),
        cloud_block_level: decode_cloud_block_level(prefs_opt.and_then(|p| p.cloud_block_level), prefs_err),
        cloud_extended_timeout_s: decode_cloud_extended_timeout(
            prefs_opt.and_then(|p| p.cloud_extended_timeout_s),
            prefs_err,
        ),
        asr_rules,
        asr_exclusions: decode_exclusion_set(
            prefs_opt.and_then(|p| p.asr_exclusions.as_deref()),
            hide_admins,
            prefs_err,
        ),
        exclusion_paths: decode_exclusion_set(
            prefs_opt.and_then(|p| p.exclusion_paths.as_deref()),
            hide_admins,
            prefs_err,
        ),
        exclusion_extensions: decode_exclusion_set(
            prefs_opt.and_then(|p| p.exclusion_extensions.as_deref()),
            hide_admins,
            prefs_err,
        ),
        exclusion_processes: decode_exclusion_set(
            prefs_opt.and_then(|p| p.exclusion_processes.as_deref()),
            hide_admins,
            prefs_err,
        ),
        exclusion_ip_addresses: decode_exclusion_set(
            prefs_opt.and_then(|p| p.exclusion_ip_addresses.as_deref()),
            hide_admins,
            prefs_err,
        ),
        agent_added_exclusions,
        group_policy_exclusions: parsed_reg.group_policy_exclusions,
        asr_rule_exclusions,
        agent_added_asr_rule_exclusions,
        group_policy_asr_rule_exclusions: parsed_reg.group_policy_asr_rule_exclusions,
    }
}

/// Complete output of one Defender observation and diff cycle (`P2.2b`, `DF-52`, `DF-56`, `DF-57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderObservationEvaluation {
    /// Decoded machine state passed into [`diff_defender`].
    pub actual: DefenderActualState,
    /// Pure desired-against-actual diff (present iff a compiled policy was supplied).
    pub diff: Option<DefenderDiff>,
    /// Strictly validated `PR-173` `policy.report` payload ready for queuing/delivery (`P2.4b` / `P2.6`).
    pub report: PolicyReport,
    /// Explicit antivirus ownership and protection classification separating unknown from unprotected (`P2.3a`).
    pub antivirus_ownership: AntivirusOwnership,
    /// Convenience mirror of `DF-43` Tamper Protection alert flag (`false` if no policy was supplied).
    pub tamper_protection_alert: bool,
    /// Convenience mirror of `DF-14`/`DF-15` signature-age alert flag (`false` if no policy was supplied).
    pub signature_age_alert: bool,
}

/// Evaluates a read-only [`DefenderObservationSnapshot`] against an optional compiled Defender policy,
/// returning the decoded [`DefenderActualState`], [`DefenderDiff`], alert flags, and a strictly validated
/// `PR-173` [`PolicyReport`].
///
/// Never mutates any system state (`DF-4`, `DF-13`).
///
/// # Errors
///
/// Returns an error string if the assembled [`PolicyReport`] fails `PR-173` validation (for example, an
/// invalid `sequence == 0` in `ctx`).
pub fn evaluate_defender_observation(
    snapshot: &DefenderObservationSnapshot,
    desired: Option<&CompiledDefenderSettings>,
    policy_sha256: Option<Sha256Hex>,
    schema_version: SchemaVersion,
    profile: &DeviceProfile,
    ctx: &DefenderObservationContext,
) -> Result<DefenderObservationEvaluation, String> {
    evaluate_defender_observation_with_floor(snapshot, desired, policy_sha256, schema_version, profile, ctx, None, &[])
}

#[expect(clippy::too_many_arguments, reason = "explicit internal floor evaluation parameters")]
pub(crate) fn evaluate_defender_observation_with_floor(
    snapshot: &DefenderObservationSnapshot,
    desired: Option<&CompiledDefenderSettings>,
    policy_sha256: Option<Sha256Hex>,
    schema_version: SchemaVersion,
    profile: &DeviceProfile,
    ctx: &DefenderObservationContext,
    floor_ctx: Option<(&Floor, &Clocks)>,
    raised_settings: &[String],
) -> Result<DefenderObservationEvaluation, String> {
    let mut effective_profile = profile.clone();
    effective_profile.defender_modern_available = snapshot.defender_modern_available;
    effective_profile.defender_modern_detail = snapshot.defender_modern_detail.clone();
    if let Some(sc_avail) = snapshot.security_center_available {
        effective_profile.security_center2_available = sc_avail;
    }
    if let Some(params) = &snapshot.available_wmi_parameters {
        effective_profile = effective_profile.with_wmi_parameters(params.iter().cloned());
    }

    let actual = build_defender_actual_state(
        snapshot,
        ctx.now_utc_ms,
        ctx.fallback_tz_offset_min,
        ctx.active_or_passive_duration_ms,
        ctx.agent_added_exclusions.clone(),
        ctx.agent_added_asr_rule_exclusions.clone(),
        ctx.flapping_managed_elsewhere.clone(),
    );

    let (diff, effective_policy_sha256) = match (desired, policy_sha256) {
        (Some(compiled), Some(sha)) => {
            let diff = match floor_ctx {
                Some((floor, clocks)) => diff_defender_in_mode(compiled, &actual, &effective_profile, floor, clocks),
                None => diff_defender(compiled, &actual, &effective_profile),
            };
            (Some(diff), Some(sha))
        }
        _ => (None, None),
    };

    let tamper_protection_alert = diff.as_ref().is_some_and(|d| d.tamper_protection_alert);
    let signature_age_alert = diff.as_ref().is_some_and(|d| d.signature_age_alert);
    let antivirus_ownership = classify_antivirus_ownership(snapshot, &actual, desired, &effective_profile);

    let report = build_defender_policy_report(
        snapshot,
        &actual,
        desired,
        diff.as_ref(),
        effective_policy_sha256,
        schema_version,
        antivirus_ownership,
        ctx,
        raised_settings,
    )?;

    Ok(DefenderObservationEvaluation {
        actual,
        diff,
        report,
        antivirus_ownership,
        tamper_protection_alert,
        signature_age_alert,
    })
}

/// Convenience helper for local CLI diagnostics and verification (`ownrmm-agent observe-defender`): compiles
/// the built-in Defender baseline for a synthetic local device ID and evaluates `snapshot` read-only.
///
/// # Errors
///
/// Returns an error string if compiling built-in defaults or validating the `PolicyReport` fails.
pub fn observe_with_builtin_policy(
    snapshot: &DefenderObservationSnapshot,
    os_info: &OsInfo,
    capabilities: &BTreeMap<String, Capability>,
    now_utc_ms: i64,
    uptime_ms: u64,
) -> Result<DefenderObservationEvaluation, String> {
    let local_device_id =
        Id::parse("00000000-0000-0000-0000-000000000001").map_err(|e| format!("local device id: {e}"))?;
    let report_id = Id::parse("00000000-0000-0000-0000-000000000002").map_err(|e| format!("local report id: {e}"))?;
    let compiled = compile_defender(&DefenderCompileInput {
        device_id: local_device_id,
        builtin_version: DEFENDER_BUILTIN_VERSION,
        layers: Vec::new(),
    })
    .map_err(|e| format!("failed to compile built-in Defender policy: {e}"))?;
    let (schema_version, defender_settings) = compiled
        .document
        .families
        .get(DEFENDER_FAMILY)
        .and_then(CompiledFamily::as_defender)
        .ok_or_else(|| "compiled built-in policy missing defender family".to_owned())?;
    let profile = DeviceProfile::from_hello(os_info, capabilities);
    let ctx = DefenderObservationContext::read_only(
        report_id,
        1,
        now_utc_ms,
        InventoryTimeSource::DeviceWallClock,
        uptime_ms,
    );
    evaluate_defender_observation(
        snapshot,
        Some(defender_settings),
        Some(compiled.sha256),
        schema_version,
        &profile,
        &ctx,
    )
}

// ---------------------------------------------------------------------------------------------------------
// `PR-173` PolicyReport assembly (all 9 `DF-56` states, `DF-57`, `DF-59`, `DF-62`)
// ---------------------------------------------------------------------------------------------------------

fn sanitize_meta_text(raw: Option<&str>, max_bytes: usize) -> Option<String> {
    let text = raw?;
    let cleaned: String = text.chars().filter(|&c| c != '\0').map(|c| if c.is_control() { ' ' } else { c }).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(truncate_utf8(trimmed, max_bytes).to_owned())
}

fn sanitize_unlisted_text(raw: &str, rule: Option<&Id>) -> Option<String> {
    let mut value = rule.map_or_else(String::new, |guid| format!("[rule {guid}] "));
    let label_bytes = value.len();
    for ch in raw.chars().filter(|&c| c != '\0') {
        if value.len() + ch.len_utf8() > MAX_REPORT_UNLISTED_ENTRY_BYTES {
            break;
        }
        value.push(ch);
    }
    (value.len() > label_bytes).then_some(value)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn map_unmet_dependencies(deps: &[UnmetDependency]) -> Vec<String> {
    let mut codes: BTreeSet<&'static str> = BTreeSet::new();
    for dep in deps {
        let code = match dep {
            UnmetDependency::DefenderNotActive => dependency_code::DEFENDER_NOT_ACTIVE,
            UnmetDependency::RealtimeProtectionOff => dependency_code::REALTIME_PROTECTION_OFF,
            UnmetDependency::BehaviorMonitoringOff => dependency_code::BEHAVIOR_MONITORING_OFF,
            UnmetDependency::CloudProtectionOff => dependency_code::CLOUD_PROTECTION_OFF,
            UnmetDependency::BlockAtFirstSightOff => dependency_code::BLOCK_AT_FIRST_SIGHT_OFF,
            UnmetDependency::SampleSubmissionNever => dependency_code::SAMPLE_SUBMISSION_NEVER,
            UnmetDependency::WarnRequiresPlatform { .. } => dependency_code::WARN_REQUIRES_PLATFORM,
            UnmetDependency::WarnRequiresEngine { .. } => dependency_code::WARN_REQUIRES_ENGINE,
        };
        codes.insert(code);
    }
    codes.into_iter().map(str::to_owned).collect()
}

fn state_reason_and_owner(
    state: ComplianceState,
    detail: &ComplianceDetail,
) -> (Option<String>, Option<ownrmm_policy::PolicyOwner>) {
    match state {
        ComplianceState::NotApplicable => {
            let code = match detail {
                ComplianceDetail::NotApplicable(reason) => reason.code(),
                _ => "not_applicable",
            };
            (Some(code.to_owned()), None)
        }
        ComplianceState::NotEnforced => {
            let code = match detail {
                ComplianceDetail::NotEnforced(reason) => reason.as_str(),
                _ => "not_enforced",
            };
            (Some(code.to_owned()), None)
        }
        ComplianceState::NotAuditable => {
            let code = match detail {
                ComplianceDetail::NotAuditable(reason) => reason.as_str(),
                _ => "hidden",
            };
            (Some(code.to_owned()), None)
        }
        ComplianceState::Error => {
            let code = match detail {
                ComplianceDetail::Error(err) => err.code(),
                _ => "read_error",
            };
            (Some(code.to_owned()), None)
        }
        ComplianceState::ManagedElsewhere => {
            let owner = match detail {
                ComplianceDetail::ManagedElsewhere(owner) => *owner,
                _ => ownrmm_policy::PolicyOwner::Unknown,
            };
            (None, Some(owner))
        }
        ComplianceState::DefenderOff
        | ComplianceState::Compliant
        | ComplianceState::Repaired
        | ComplianceState::Drift => (None, None),
    }
}

fn sanitize_json_no_nul(value: Value) -> Value {
    match value {
        Value::Null | Value::Bool(_) | Value::Int(_) => value,
        Value::Str(s) => Value::Str(s.chars().filter(|&c| c != '\0').collect()),
        Value::Array(items) => Value::Array(items.into_iter().map(sanitize_json_no_nul).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k.chars().filter(|&c| c != '\0').collect(), sanitize_json_no_nul(v)))
                .collect(),
        ),
    }
}

fn policy_value_to_json<T>(pv: &PolicyValue<T>, encode: impl Fn(&T) -> Value) -> Value {
    match pv {
        PolicyValue::Known(v) => encode(v),
        PolicyValue::Unknown(UnknownPolicyValue::String(text)) => sanitize_json_no_nul(Value::Str(text.clone())),
        PolicyValue::Unknown(UnknownPolicyValue::Int(n)) => Value::Int(*n),
        PolicyValue::Unknown(UnknownPolicyValue::Other(value)) => sanitize_json_no_nul(value.clone()),
    }
}

fn observed_setting_to_json<A>(obs: &ObservedSetting<A>, encode: impl Fn(&A) -> Value) -> Option<Value> {
    match obs {
        ObservedSetting::Value(v) => Some(encode(v)),
        ObservedSetting::UnknownValue(raw) => Some(sanitize_json_no_nul(Value::Str(raw.clone()))),
        ObservedSetting::ReadError(_) => None,
    }
}

fn toggle_val(t: &Toggle) -> Value {
    Value::Str(t.as_str().to_owned())
}

fn protection_mode_val(m: &ProtectionMode) -> Value {
    Value::Str(m.as_str().to_owned())
}

fn sample_submission_val(s: &SampleSubmission) -> Value {
    Value::Str(s.as_str().to_owned())
}

fn cloud_block_val(c: &CloudBlockLevel) -> Value {
    Value::Str(c.as_str().to_owned())
}

fn observed_cloud_block_val(c: &ObservedCloudBlockLevel) -> Value {
    let text = match c {
        ObservedCloudBlockLevel::Default => "default",
        ObservedCloudBlockLevel::Moderate => "moderate",
        ObservedCloudBlockLevel::High => "high",
        ObservedCloudBlockLevel::HighPlus => "high_plus",
        ObservedCloudBlockLevel::ZeroTolerance => "zero_tolerance",
    };
    Value::Str(text.to_owned())
}

fn asr_mode_val(m: &AsrRuleMode) -> Value {
    Value::Str(m.as_str().to_owned())
}

fn observed_asr_mode_str(m: ObservedAsrRuleMode) -> &'static str {
    match m {
        ObservedAsrRuleMode::NotConfigured => "not_configured",
        ObservedAsrRuleMode::Off => "off",
        ObservedAsrRuleMode::Audit => "audit",
        ObservedAsrRuleMode::Warn => "warn",
        ObservedAsrRuleMode::Block => "block",
    }
}

fn observed_asr_mode_val(m: &ObservedAsrRuleMode) -> Value {
    Value::Str(observed_asr_mode_str(*m).to_owned())
}

fn u64_val(n: &u64) -> Value {
    Value::Int(i64::try_from(*n).unwrap_or(MAX_INT).min(MAX_INT))
}

fn server_av_val(s: &ServerPrimaryAntivirus) -> Value {
    Value::Str(s.as_str().to_owned())
}

fn enforcement_mode_val(m: &EnforcementMode) -> Value {
    Value::Str(m.as_str().to_owned())
}

fn merged_set_to_json(set: &MergedSet) -> Value {
    Value::Array(set.members.iter().map(|m| sanitize_json_no_nul(Value::Str(m.value.clone()))).collect())
}

fn observed_set_to_json(obs: &ObservedSet) -> Option<Value> {
    match obs {
        ObservedSet::Values(entries) => {
            let mut arr = Vec::new();
            let mut approx_bytes = 2usize;
            for entry in entries {
                let clean: String = entry.chars().filter(|&c| c != '\0').collect();
                // Keep `actual` comfortably inside `MAX_REPORT_SETTING_VALUE_BYTES` (65,536 B, `PR-173`).
                let item_cost = clean.len().saturating_add(4);
                if approx_bytes.saturating_add(item_cost) > 60_000 {
                    break;
                }
                approx_bytes = approx_bytes.saturating_add(item_cost);
                arr.push(Value::Str(clean));
            }
            Some(Value::Array(arr))
        }
        // `DF-36`: never emit an empty array when exclusions are hidden or unreadable.
        ObservedSet::Hidden | ObservedSet::ReadError(_) => None,
    }
}

fn scalar_report<D, A>(
    setting_key: &str,
    diff: &ScalarDiff<D, A>,
    encode_desired: impl Fn(&D) -> Value,
    encode_actual: impl Fn(&A) -> Value,
    repaired_overrides: &BTreeMap<String, Value>,
    managed_elsewhere_overrides: &BTreeMap<String, PolicyOwner>,
) -> PolicySettingReport {
    let desired = Some(policy_value_to_json(&diff.desired, encode_desired));
    let unmet_dependencies = map_unmet_dependencies(&diff.unmet_dependencies);
    if let Some(pre_repair) = repaired_overrides.get(setting_key) {
        return PolicySettingReport {
            state: ComplianceState::Repaired,
            reason: None,
            owner: None,
            desired,
            actual: Some(sanitize_json_no_nul(pre_repair.clone())),
            unmet_dependencies,
        };
    }
    let actual = diff.actual.as_ref().and_then(|obs| observed_setting_to_json(obs, encode_actual));
    if let Some(&owner) = managed_elsewhere_overrides.get(setting_key) {
        return PolicySettingReport {
            state: ComplianceState::ManagedElsewhere,
            reason: None,
            owner: Some(owner),
            desired,
            actual,
            unmet_dependencies,
        };
    }
    let (reason, owner) = state_reason_and_owner(diff.state, &diff.detail);
    PolicySettingReport { state: diff.state, reason, owner, desired, actual, unmet_dependencies }
}

fn set_report(
    setting_key: &str,
    desired_set: &MergedSet,
    actual_set: &ObservedSet,
    diff: &SetDiff,
    repaired_overrides: &BTreeMap<String, Value>,
    managed_elsewhere_overrides: &BTreeMap<String, PolicyOwner>,
) -> PolicySettingReport {
    let desired = Some(merged_set_to_json(desired_set));
    // DF-36: another write can leave the final read incomplete after an earlier successful read-back.
    let readable = !matches!(diff.state, ComplianceState::NotAuditable | ComplianceState::Error);
    if readable && let Some(pre_repair) = repaired_overrides.get(setting_key) {
        return PolicySettingReport {
            state: ComplianceState::Repaired,
            reason: None,
            owner: None,
            desired,
            actual: Some(sanitize_json_no_nul(pre_repair.clone())),
            unmet_dependencies: Vec::new(),
        };
    }
    let actual = if diff.state == ComplianceState::NotApplicable { None } else { observed_set_to_json(actual_set) };
    if readable
        && diff.state != ComplianceState::NotApplicable
        && let Some(&owner) = managed_elsewhere_overrides.get(setting_key)
    {
        return PolicySettingReport {
            state: ComplianceState::ManagedElsewhere,
            reason: None,
            owner: Some(owner),
            desired,
            actual,
            unmet_dependencies: Vec::new(),
        };
    }
    let (reason, owner) = state_reason_and_owner(diff.state, &diff.detail);
    PolicySettingReport { state: diff.state, reason, owner, desired, actual, unmet_dependencies: Vec::new() }
}

fn policy_only_report<T>(status: &PolicySettingStatus<T>, encode: impl Fn(&T) -> Value) -> PolicySettingReport {
    let (reason, owner) = state_reason_and_owner(status.state, &status.detail);
    PolicySettingReport {
        state: status.state,
        reason,
        owner,
        desired: Some(policy_value_to_json(&status.desired, encode)),
        actual: None,
        unmet_dependencies: Vec::new(),
    }
}

// DF-62: all ASR lists contribute to one count and share one sample budget.
fn collect_unlisted(
    buckets: &mut BTreeMap<ExclusionKind, UnlistedExclusionBucket>,
    kind: ExclusionKind,
    rule: Option<&Id>,
    diff: &SetDiff,
    suppressed_unlisted_owners: &BTreeMap<(String, String), PolicyOwner>,
) {
    if diff.state == ComplianceState::NotAuditable || diff.unlisted.is_empty() {
        return;
    }
    let bucket = buckets.entry(kind).or_insert_with(|| UnlistedExclusionBucket {
        total_count: 0,
        entries: Vec::with_capacity(diff.unlisted.len().min(MAX_REPORT_UNLISTED_PER_KIND)),
    });
    let count = u64::try_from(diff.unlisted.len()).unwrap_or(MAX_INT as u64);
    bucket.total_count = bucket.total_count.saturating_add(count).min(MAX_INT as u64);
    let room = MAX_REPORT_UNLISTED_PER_KIND.saturating_sub(bucket.entries.len());
    for item in diff.unlisted.iter().take(room) {
        let owner = item.owner.or_else(|| {
            let key = rule.map_or_else(|| kind.as_str().to_owned(), |id| format!("asr_rule_exclusions.{id}"));
            let norm = normalize_exclusion_for_compare(kind, &item.value);
            suppressed_unlisted_owners.get(&(key, norm)).copied()
        });
        if let Some(value) = sanitize_unlisted_text(&item.value, rule) {
            bucket.entries.push(UnlistedExclusionEntry { value, owner });
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "explicit report assembly inputs in lockstep with antivirus ownership")]
fn build_defender_policy_report(
    snapshot: &DefenderObservationSnapshot,
    actual: &DefenderActualState,
    desired: Option<&CompiledDefenderSettings>,
    diff: Option<&DefenderDiff>,
    policy_sha256: Option<Sha256Hex>,
    schema_version: SchemaVersion,
    antivirus_ownership: AntivirusOwnership,
    ctx: &DefenderObservationContext,
    raised_settings: &[String],
) -> Result<PolicyReport, String> {
    let parsed_reg = parse_gpo_registry_snapshot(&snapshot.registry);
    let status_opt = snapshot.status.as_ref().ok();

    let (signature_age_hours, signature_never_updated) = match actual.signature_age {
        Some(SignatureAge::Hours(h)) => (Some(h), false),
        Some(SignatureAge::NeverUpdated) => (None, true),
        None => (None, false),
    };

    let registered_antivirus: Vec<RegisteredAntivirus> = snapshot
        .registered_antivirus
        .iter()
        .filter_map(|av| {
            let name = sanitize_meta_text(Some(&av.name), MAX_REPORT_AV_NAME_BYTES)?;
            Some(RegisteredAntivirus { name, state: av.state, signatures_up_to_date: av.signatures_up_to_date })
        })
        .take(MAX_REPORT_REGISTERED_AV)
        .collect();

    let mut unmanaged_asr_rules = BTreeMap::new();
    if let Some(d) = diff {
        for (guid, obs) in d.unmanaged_machine_asr_rules.iter().take(MAX_REPORT_UNMANAGED_ASR_RULES) {
            let mode_str = match obs {
                ObservedSetting::Value(m) => observed_asr_mode_str(*m).to_owned(),
                ObservedSetting::UnknownValue(raw) => {
                    sanitize_meta_text(Some(raw), MAX_REPORT_META_TEXT_BYTES).unwrap_or_else(|| "unknown".to_owned())
                }
                ObservedSetting::ReadError(_) => "read_error".to_owned(),
            };
            unmanaged_asr_rules.insert(guid.clone(), mode_str);
        }
    }

    let mut unlisted_exclusions = BTreeMap::new();
    if let Some(d) = diff {
        for (kind, set) in [
            (ExclusionKind::Path, &d.exclusion_paths),
            (ExclusionKind::Extension, &d.exclusion_extensions),
            (ExclusionKind::Process, &d.exclusion_processes),
            (ExclusionKind::IpAddress, &d.exclusion_ip_addresses),
            (ExclusionKind::AsrPath, &d.asr_exclusions),
        ] {
            collect_unlisted(&mut unlisted_exclusions, kind, None, set, &ctx.suppressed_unlisted_owners);
        }
        for (guid, set) in &d.asr_rule_exclusions {
            collect_unlisted(
                &mut unlisted_exclusions,
                ExclusionKind::AsrPath,
                Some(guid),
                set,
                &ctx.suppressed_unlisted_owners,
            );
        }
    }

    let defender_obs = DefenderReportObservation {
        running_mode: actual.running_mode,
        raw_running_mode: sanitize_meta_text(
            status_opt.and_then(|s| s.am_running_mode.as_deref()),
            MAX_REPORT_META_TEXT_BYTES,
        ),
        disable_antispyware_gpo: parsed_reg.disable_antispyware_gpo,
        tamper_protected: actual.is_tamper_protected,
        tamper_protection_source: sanitize_meta_text(
            status_opt.and_then(|s| s.tamper_protection_source.as_deref()),
            MAX_REPORT_META_TEXT_BYTES,
        ),
        signature_age_hours,
        signature_never_updated,
        signature_version: sanitize_meta_text(
            status_opt.and_then(|s| s.signature_version.as_deref()),
            MAX_REPORT_META_TEXT_BYTES,
        ),
        product_version: sanitize_meta_text(actual.platform_version.as_deref(), MAX_REPORT_META_TEXT_BYTES),
        engine_version: sanitize_meta_text(actual.engine_version.as_deref(), MAX_REPORT_META_TEXT_BYTES),
        managed_defender_product_type: actual.managed_defender_product_type,
        controlled_configuration_state: sanitize_meta_text(
            status_opt.and_then(|s| s.controlled_configuration_state.as_deref()),
            MAX_REPORT_META_TEXT_BYTES,
        ),
        security_center_available: snapshot.security_center_available,
        registered_antivirus,
        unmanaged_asr_rules,
        unlisted_exclusions,
    };

    let mut settings = BTreeMap::new();
    if let (Some(desired_cfg), Some(d), Some(_sha)) = (desired, diff, policy_sha256) {
        let rep = &ctx.repaired_overrides;
        let me = &ctx.managed_elsewhere_overrides;
        let mut insert_setting = |key: String, entry: PolicySettingReport| {
            // `PR-174`: on schema `1.0` the server enforces the exact 1.0 setting key allowlist.
            if schema_version == DEFENDER_SCHEMA_V1_0 && !is_valid_defender_v1_0_setting_key(&key) {
                return;
            }
            settings.insert(key, entry);
        };

        insert_setting(
            "realtime_protection".to_owned(),
            scalar_report("realtime_protection", &d.realtime_protection, toggle_val, toggle_val, rep, me),
        );
        insert_setting(
            "behavior_monitoring".to_owned(),
            scalar_report("behavior_monitoring", &d.behavior_monitoring, toggle_val, toggle_val, rep, me),
        );
        insert_setting(
            "ioav_protection".to_owned(),
            scalar_report("ioav_protection", &d.ioav_protection, toggle_val, toggle_val, rep, me),
        );
        insert_setting(
            "script_scanning".to_owned(),
            scalar_report("script_scanning", &d.script_scanning, toggle_val, toggle_val, rep, me),
        );
        insert_setting(
            "network_protection".to_owned(),
            scalar_report(
                "network_protection",
                &d.network_protection,
                protection_mode_val,
                protection_mode_val,
                rep,
                me,
            ),
        );
        insert_setting(
            "pua_protection".to_owned(),
            scalar_report("pua_protection", &d.pua_protection, protection_mode_val, protection_mode_val, rep, me),
        );
        insert_setting(
            "cloud_protection".to_owned(),
            scalar_report("cloud_protection", &d.cloud_protection, toggle_val, toggle_val, rep, me),
        );
        insert_setting(
            "block_at_first_sight".to_owned(),
            scalar_report("block_at_first_sight", &d.block_at_first_sight, toggle_val, toggle_val, rep, me),
        );
        insert_setting(
            "sample_submission".to_owned(),
            scalar_report(
                "sample_submission",
                &d.sample_submission,
                sample_submission_val,
                sample_submission_val,
                rep,
                me,
            ),
        );
        insert_setting(
            "cloud_block_level".to_owned(),
            scalar_report(
                "cloud_block_level",
                &d.cloud_block_level,
                cloud_block_val,
                observed_cloud_block_val,
                rep,
                me,
            ),
        );
        insert_setting(
            "cloud_extended_timeout_s".to_owned(),
            scalar_report("cloud_extended_timeout_s", &d.cloud_extended_timeout_s, u64_val, u64_val, rep, me),
        );

        for (guid, rule_diff) in &d.asr_rules {
            let key = format!("asr_rules.{guid}");
            let entry = scalar_report(&key, rule_diff, asr_mode_val, observed_asr_mode_val, rep, me);
            insert_setting(key, entry);
        }

        insert_setting(
            "asr_exclusions".to_owned(),
            set_report(
                "asr_exclusions",
                &desired_cfg.asr_exclusions,
                &actual.asr_exclusions,
                &d.asr_exclusions,
                rep,
                me,
            ),
        );
        let empty_desired_set = MergedSet { members: Vec::new(), lock: None, refused: Vec::new() };
        let empty_observed_set = ObservedSet::Values(Vec::new());
        for (guid, rule_set_diff) in &d.asr_rule_exclusions {
            let key = format!("asr_rule_exclusions.{guid}");
            let desired_set = desired_cfg.asr_rule_exclusions.get(guid).unwrap_or(&empty_desired_set);
            let actual_set = actual.asr_rule_exclusions.get(guid).unwrap_or(&empty_observed_set);
            let entry = set_report(&key, desired_set, actual_set, rule_set_diff, rep, me);
            insert_setting(key, entry);
        }
        // `DF-63`: when the agent removes its last OwnRMM-tracked per-rule exclusion for a rule GUID no longer
        // present in `desired_cfg.asr_rule_exclusions`, the post-removal `d.asr_rule_exclusions` no longer lists
        // that GUID; emit the recorded `repaired` report entry with its pre-repair actual value in this cycle.
        for (key, pre_val) in rep {
            if key
                .strip_prefix("asr_rule_exclusions.")
                .and_then(|guid| Id::parse(guid).ok())
                .is_some_and(|guid| !d.asr_rule_exclusions.contains_key(&guid))
            {
                insert_setting(
                    key.clone(),
                    PolicySettingReport {
                        state: ComplianceState::Repaired,
                        reason: None,
                        owner: None,
                        desired: Some(Value::Array(Vec::new())),
                        actual: Some(sanitize_json_no_nul(pre_val.clone())),
                        unmet_dependencies: Vec::new(),
                    },
                );
            }
        }
        insert_setting(
            "exclusion_paths".to_owned(),
            set_report(
                "exclusion_paths",
                &desired_cfg.exclusion_paths,
                &actual.exclusion_paths,
                &d.exclusion_paths,
                rep,
                me,
            ),
        );
        insert_setting(
            "exclusion_extensions".to_owned(),
            set_report(
                "exclusion_extensions",
                &desired_cfg.exclusion_extensions,
                &actual.exclusion_extensions,
                &d.exclusion_extensions,
                rep,
                me,
            ),
        );
        insert_setting(
            "exclusion_processes".to_owned(),
            set_report(
                "exclusion_processes",
                &desired_cfg.exclusion_processes,
                &actual.exclusion_processes,
                &d.exclusion_processes,
                rep,
                me,
            ),
        );
        insert_setting(
            "exclusion_ip_addresses".to_owned(),
            set_report(
                "exclusion_ip_addresses",
                &desired_cfg.exclusion_ip_addresses,
                &actual.exclusion_ip_addresses,
                &d.exclusion_ip_addresses,
                rep,
                me,
            ),
        );
        insert_setting(
            "remove_unlisted_exclusions".to_owned(),
            policy_only_report(&d.remove_unlisted_exclusions, toggle_val),
        );
        insert_setting(
            "server_primary_antivirus".to_owned(),
            policy_only_report(&d.server_primary_antivirus, server_av_val),
        );
        insert_setting("enforcement_mode".to_owned(), policy_only_report(&d.enforcement_mode, enforcement_mode_val));
        insert_setting(
            "expect_tamper_protection".to_owned(),
            policy_only_report(&d.expect_tamper_protection, toggle_val),
        );
        insert_setting("signature_max_age_hours".to_owned(), policy_only_report(&d.signature_max_age_hours, u64_val));
        insert_setting("drift_interval_minutes".to_owned(), policy_only_report(&d.drift_interval_minutes, u64_val));

        for (unknown_key, detail) in &d.unknown_settings {
            let (reason, owner) = state_reason_and_owner(ComplianceState::NotApplicable, detail);
            insert_setting(
                unknown_key.clone(),
                PolicySettingReport {
                    state: ComplianceState::NotApplicable,
                    reason,
                    owner,
                    desired: None,
                    actual: None,
                    unmet_dependencies: Vec::new(),
                },
            );
        }
        for key in &ctx.cycle_timeout_keys {
            if let Some(entry) = settings.get_mut(key)
                && entry.state == ComplianceState::Drift
                && entry.reason.is_none()
            {
                entry.reason = Some("cycle_timeout".to_owned());
            }
        }
        // `DF-10`, `DF-38`, `DF-56`, `DF-62`, `H02-05`: a write that returned `Ok(())` followed by a failed
        // post-write preference read-back leaves the setting's current state unknown (`error(readback_failed)`)
        // rather than stale pre-write `drift`, below higher-precedence `DF-56` states.
        for key in &ctx.readback_error_keys {
            if let Some(entry) = settings.get_mut(key)
                && !matches!(
                    entry.state,
                    ComplianceState::NotApplicable
                        | ComplianceState::NotEnforced
                        | ComplianceState::DefenderOff
                        | ComplianceState::NotAuditable
                        | ComplianceState::Error
                )
            {
                entry.state = ComplianceState::Error;
                entry.reason = Some("readback_failed".to_owned());
                entry.owner = None;
                entry.actual = None;
            }
        }
        // `P2.3a` / `DF-10` / `DF-46` / `DF-48` / `DF-56` / `H03-04`: keep **unknown** ownership distinct from
        // confirmed **unprotected** (`defender_off`) in exact lockstep with `classify_antivirus_ownership`.
        let ownership_error_reason = match antivirus_ownership {
            AntivirusOwnership::Unknown(AntivirusUnknownReason::DefenderStatusUnreadable) => Some("status_read_error"),
            AntivirusOwnership::Unknown(AntivirusUnknownReason::SecurityCenterReadError) => {
                Some("security_center_read_error")
            }
            _ => None,
        };
        if let Some(err_reason) = ownership_error_reason {
            for entry in settings.values_mut() {
                if entry.state == ComplianceState::DefenderOff {
                    entry.state = ComplianceState::Error;
                    entry.reason = Some(err_reason.to_owned());
                    entry.owner = None;
                    entry.actual = None;
                }
            }
        }
    }

    let collected_at_ms = u64::try_from(ctx.now_utc_ms.max(0)).unwrap_or(0).min(MAX_INT as u64);
    let mut report = PolicyReport {
        report_id: ctx.report_id.clone(),
        sequence: ctx.sequence,
        family: DEFENDER_FAMILY.to_owned(),
        schema_version,
        policy_sha256,
        collected_at_ms,
        time_source: ctx.time_source,
        collected_offline: false,
        settings,
        defender: Some(defender_obs),
        raised_settings: raised_settings.to_vec(),
    };

    let build_limits = EffectiveLimits {
        frame_bytes_to_server: u64::try_from(ctx.max_frame_bytes.min(FRAME_BYTES_TO_SERVER))
            .unwrap_or(EffectiveLimits::BUILT_IN.frame_bytes_to_server),
        ..EffectiveLimits::BUILT_IN
    };
    fit_report_to_limits(&mut report, &build_limits);
    report.validate().map_err(|e| format!("assembled policy.report failed PR-173 validation: {e}"))?;
    Ok(report)
}

/// Ensures the encoded `policy.report` frame stays within `limits.frame_bytes_to_server` (`PR-140`, `PR-173`,
/// `DF-62`, `F558`).
///
/// When large unlisted exclusion arrays across several kinds would exceed the negotiated frame budget, pops
/// sampled `entries` from the largest buckets while preserving `report_id`, `sequence`, all `settings`, and
/// each bucket's exact `total_count`.
pub(crate) fn fit_report_to_limits(report: &mut PolicyReport, limits: &EffectiveLimits) {
    let max_frame_bytes = usize::try_from(limits.frame_bytes_to_server).unwrap_or(FRAME_BYTES_TO_SERVER);
    // Reserve headroom for the surrounding `Framed<AgentFrame>` envelope (`t`, up to `MAX_INT` `seq`).
    let payload_budget = max_frame_bytes.saturating_sub(512);
    loop {
        let Some(encoded_len) = estimate_report_bytes(report, limits) else {
            return;
        };
        if encoded_len <= payload_budget {
            return;
        }
        let largest_kind = report.defender.as_ref().and_then(|defender| {
            defender
                .unlisted_exclusions
                .iter()
                .filter(|(_, bucket)| !bucket.entries.is_empty())
                .max_by_key(|(_, bucket)| bucket.entries.len())
                .map(|(&kind, _)| kind)
        });
        if let Some(kind) = largest_kind {
            if let Some(defender) = report.defender.as_mut()
                && let Some(bucket) = defender.unlisted_exclusions.get_mut(&kind)
            {
                // Trim half of the largest bucket's sampled entries each iteration so convergence is O(log N).
                let keep = bucket.entries.len() / 2;
                bucket.entries.truncate(keep);
            }
            continue;
        }
        // Fallback if huge per-setting exclusion `actual` arrays alone exceed the frame cap: drop the largest
        // exclusion setting's `actual` array while preserving `state`, `desired`, and `unlisted_exclusions.total_count`.
        let largest_setting = report
            .settings
            .iter()
            .filter(|(key, _)| {
                matches!(
                    key.as_str(),
                    "exclusion_paths"
                        | "exclusion_extensions"
                        | "exclusion_processes"
                        | "exclusion_ip_addresses"
                        | "asr_exclusions"
                ) || key.starts_with("asr_rule_exclusions.")
            })
            .filter_map(|(key, setting)| {
                let actual = setting.actual.as_ref()?;
                Some((key.clone(), json::to_canonical(actual).len()))
            })
            .max_by_key(|(_, len)| *len)
            .map(|(key, _)| key);
        if let Some(key) = largest_setting
            && let Some(setting) = report.settings.get_mut(&key)
        {
            setting.actual = None;
            continue;
        }
        return;
    }
}

fn estimate_report_bytes(report: &PolicyReport, limits: &EffectiveLimits) -> Option<usize> {
    let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    match framed.encode(limits) {
        Ok(encoded) => Some(encoded.len()),
        // When the untrimmed frame already exceeds `limits.frame_bytes_to_server`, return `usize::MAX` so the
        // budget loop trims entries until encoding succeeds inside the negotiated frame budget.
        Err(ownrmm_proto::error::EncodeError(ownrmm_proto::DecodeError::TooLarge)) => Some(usize::MAX),
        Err(_) => None,
    }
}

// ---------------------------------------------------------------------------------------------------------
// Family 1 Defender enforcement engine (`P2.2c`, `DF-38` to `DF-41`, `DF-51` to `DF-55`, `DF-60`, `DF-61`)
// ---------------------------------------------------------------------------------------------------------

/// Sliding window for `DF-53` flapping detection (7 days in milliseconds).
pub const FLAPPING_WINDOW_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

/// Minimum repair count within [`FLAPPING_WINDOW_MS`] that triggers `DF-53` flapping suppression.
pub const FLAPPING_REPAIR_THRESHOLD: usize = 3;

/// Minimum wait before retrying a setting whose owner is `unknown` (`DF-41`, `DF-53`: once per 24 hours).
pub const UNKNOWN_RETRY_INTERVAL_MS: i64 = 24 * 60 * 60 * 1_000;

/// Consecutive write/read failures or timeouts after which the cycle re-checks Defender state and aborts
/// under section 8 if Defender is no longer active (`DF-51`).
pub const CONSECUTIVE_FAILURE_ABORT_LIMIT: u32 = 2;

/// Maximum repair timestamps kept per setting in [`DefenderEnforcementState`] (bounded state, `DF-55`).
const MAX_REPAIR_HISTORY_PER_SETTING: usize = 32;

/// Maximum serialized byte size of [`DefenderEnforcementState`] (`DF-55`).
pub const MAX_ENFORCEMENT_STATE_BYTES: usize = 65_536;

/// Returns `true` if `setting_key` is marked tamper-protected ("TP = yes") in `docs/spec/defender-baseline.md`
/// section 4 (`DF-39` check 4).
#[must_use]
pub const fn is_tamper_protected_setting(setting_key: &str) -> bool {
    matches!(
        setting_key.as_bytes(),
        b"realtime_protection"
            | b"behavior_monitoring"
            | b"ioav_protection"
            | b"script_scanning"
            | b"cloud_protection"
            | b"cloud_block_level"
    )
}

/// Persisted post-write `managed_elsewhere` suppression state for one setting (`DF-41`, `DF-55`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressedSetting {
    /// Post-write owner determined by `DF-39` checks 4–6 (`TamperProtection`, `Mdm`, or `Unknown`).
    pub owner: PolicyOwner,
    /// Canonical JSON value the policy wanted when the write did not hold (`DF-41` TP policy-change check).
    pub desired_value: Value,
    /// `IsTamperProtected` read immediately after the write failed (`DF-39` check 4, `DF-41`).
    pub observed_tamper_protected: Option<bool>,
    /// Defender platform version (`AMProductVersion`) when the write failed (`DF-41`).
    pub observed_platform_version: Option<String>,
    /// `ManagedDefenderProductType` when the write failed (`DF-39` check 5, `DF-41`).
    pub observed_managed_defender_product_type: Option<u32>,
    /// Whether the setting had an explicit named value under `Policy Manager` when the write failed (`DF-39` check 5).
    pub observed_policy_manager_present: bool,
    /// UTC timestamp (ms) of the last write attempt for this setting (`DF-41` 24 h cap for `unknown`).
    pub last_write_utc_ms: i64,
}

impl SuppressedSetting {
    fn to_json_value(&self) -> Value {
        let mut map = BTreeMap::new();
        map.insert("owner".to_owned(), Value::Str(self.owner.as_str().to_owned()));
        map.insert("desired_value".to_owned(), sanitize_json_no_nul(self.desired_value.clone()));
        if let Some(tp) = self.observed_tamper_protected {
            map.insert("observed_tamper_protected".to_owned(), Value::Bool(tp));
        }
        if let Some(pv) = &self.observed_platform_version {
            map.insert("observed_platform_version".to_owned(), sanitize_json_no_nul(Value::Str(pv.clone())));
        }
        if let Some(pt) = self.observed_managed_defender_product_type {
            map.insert("observed_managed_defender_product_type".to_owned(), Value::Int(i64::from(pt)));
        }
        map.insert("observed_policy_manager_present".to_owned(), Value::Bool(self.observed_policy_manager_present));
        map.insert("last_write_utc_ms".to_owned(), Value::Int(self.last_write_utc_ms.clamp(-MAX_INT, MAX_INT)));
        Value::Object(map)
    }

    fn from_json_value(value: &Value) -> Result<Self, String> {
        let Value::Object(map) = value else {
            return Err("suppressed setting entry must be an object".to_owned());
        };
        let owner_str = match map.get("owner") {
            Some(Value::Str(s)) => s.as_str(),
            _ => return Err("suppressed setting missing string owner".to_owned()),
        };
        let owner = parse_policy_owner(owner_str)?;
        let desired_value =
            map.get("desired_value").cloned().ok_or_else(|| "suppressed setting missing desired_value".to_owned())?;
        let observed_tamper_protected = match map.get("observed_tamper_protected") {
            None => None,
            Some(Value::Bool(b)) => Some(*b),
            _ => return Err("observed_tamper_protected must be boolean".to_owned()),
        };
        let observed_platform_version = match map.get("observed_platform_version") {
            None => None,
            Some(Value::Str(s)) => Some(s.clone()),
            _ => return Err("observed_platform_version must be string".to_owned()),
        };
        let observed_managed_defender_product_type = match map.get("observed_managed_defender_product_type") {
            None => None,
            Some(Value::Int(n)) => Some(
                u32::try_from(*n).map_err(|_| "observed_managed_defender_product_type out of u32 range".to_owned())?,
            ),
            _ => return Err("observed_managed_defender_product_type must be integer".to_owned()),
        };
        let observed_policy_manager_present = match map.get("observed_policy_manager_present") {
            None => false,
            Some(Value::Bool(b)) => *b,
            _ => return Err("observed_policy_manager_present must be boolean".to_owned()),
        };
        let last_write_utc_ms = match map.get("last_write_utc_ms") {
            Some(Value::Int(n)) => *n,
            _ => return Err("suppressed setting missing integer last_write_utc_ms".to_owned()),
        };
        Ok(Self {
            owner,
            desired_value,
            observed_tamper_protected,
            observed_platform_version,
            observed_managed_defender_product_type,
            observed_policy_manager_present,
            last_write_utc_ms,
        })
    }
}

/// Persisted `DF-59` suppression for one unlisted exclusion entry whose `Remove` returned `S_OK` but did not
/// hold on read-back (`DF-41`, `DF-55`, `DF-59`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressedRemoval {
    /// Post-write owner determined by `DF-39` checks 5–6 (`Mdm` or `Unknown`).
    pub owner: PolicyOwner,
    /// `ManagedDefenderProductType` when removal failed (`DF-39` check 5, `DF-41`).
    pub observed_managed_defender_product_type: Option<u32>,
    /// Whether `Policy Manager` held the setting when removal failed (`DF-39` check 5).
    pub observed_policy_manager_present: bool,
    /// UTC timestamp (ms) of the last `Remove` attempt (`DF-41` 24 h cap for `unknown`).
    pub last_write_utc_ms: i64,
}

impl SuppressedRemoval {
    fn to_json_value(&self) -> Value {
        let mut map = BTreeMap::new();
        map.insert("owner".to_owned(), Value::Str(self.owner.as_str().to_owned()));
        if let Some(pt) = self.observed_managed_defender_product_type {
            map.insert("observed_managed_defender_product_type".to_owned(), Value::Int(i64::from(pt)));
        }
        map.insert("observed_policy_manager_present".to_owned(), Value::Bool(self.observed_policy_manager_present));
        map.insert("last_write_utc_ms".to_owned(), Value::Int(self.last_write_utc_ms.clamp(-MAX_INT, MAX_INT)));
        Value::Object(map)
    }

    fn from_json_value(value: &Value) -> Result<Self, String> {
        let Value::Object(map) = value else {
            return Err("suppressed removal entry must be an object".to_owned());
        };
        let owner_str = match map.get("owner") {
            Some(Value::Str(s)) => s.as_str(),
            _ => return Err("suppressed removal missing string owner".to_owned()),
        };
        let owner = parse_policy_owner(owner_str)?;
        let observed_managed_defender_product_type = match map.get("observed_managed_defender_product_type") {
            None => None,
            Some(Value::Int(n)) => Some(
                u32::try_from(*n).map_err(|_| "observed_managed_defender_product_type out of u32 range".to_owned())?,
            ),
            _ => return Err("observed_managed_defender_product_type must be integer".to_owned()),
        };
        let observed_policy_manager_present = match map.get("observed_policy_manager_present") {
            None => false,
            Some(Value::Bool(b)) => *b,
            _ => return Err("observed_policy_manager_present must be boolean".to_owned()),
        };
        let last_write_utc_ms = match map.get("last_write_utc_ms") {
            Some(Value::Int(n)) => *n,
            _ => return Err("suppressed removal missing integer last_write_utc_ms".to_owned()),
        };
        Ok(Self { owner, observed_managed_defender_product_type, observed_policy_manager_present, last_write_utc_ms })
    }
}

/// Serializable, deterministic Defender enforcement state persisted across restarts (`DF-41`, `DF-53`,
/// `DF-55`, `DF-59`, `DF-63`, `Q-105`).
///
/// Designed for direct sealing into `AgentStore` in `P2.4b` via canonical [`ownrmm_proto::json`] encoding.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DefenderEnforcementState {
    /// Last observed Defender running mode (`DF-47` handover re-check).
    pub last_running_mode: Option<DefenderRunningMode>,
    /// Per-setting repair timestamps in UTC ms within the 7-day sliding window (`DF-53`, `DF-55`).
    pub repair_history_utc_ms: BTreeMap<String, Vec<i64>>,
    /// Per-setting UTC ms of the most recent write attempt (`DF-41`, `DF-53`, `DF-55`).
    pub last_write_utc_ms: BTreeMap<String, i64>,
    /// Per-setting active post-write `managed_elsewhere` suppression (`DF-41`, `DF-55`).
    pub suppressed: BTreeMap<String, SuppressedSetting>,
    /// Exclusions OwnRMM itself added and tracks for safe removal (`DF-63`, `DF-55`).
    pub agent_added_exclusions: ExclusionsByKind<AgentAddedExclusion>,
    /// Per-rule ASR exclusions OwnRMM itself added and tracks for safe removal (`DF-63`, `DF-55`, `Q-105`).
    pub agent_added_asr_rule_exclusions: BTreeMap<Id, Vec<AgentAddedExclusion>>,
    /// Per-setting, per-normalized-entry `DF-59` suppressions for unlisted exclusions whose `Remove` did not hold.
    pub suppressed_removals: BTreeMap<String, BTreeMap<String, SuppressedRemoval>>,
}

/// Maximum small backward NTP wall-clock skew tolerated before treating stored timestamps as out-of-window
/// (`DF-41`, `DF-53`, `DF-55`).
const CLOCK_SKEW_TOLERANCE_MS: i64 = 5 * 60 * 1_000;

fn within_unknown_retry_window(now_utc_ms: i64, last_write_utc_ms: i64) -> bool {
    match now_utc_ms.checked_sub(last_write_utc_ms) {
        Some(elapsed) if elapsed < -CLOCK_SKEW_TOLERANCE_MS => false,
        Some(elapsed) => elapsed < UNKNOWN_RETRY_INTERVAL_MS,
        None => false,
    }
}

impl DefenderEnforcementState {
    /// Prunes repair timestamps older than [`FLAPPING_WINDOW_MS`] (7 days) relative to `now_utc_ms` (`DF-53`).
    ///
    /// Tolerates minor backward NTP clock corrections up to 5 minutes so routine clock adjustments do not wipe
    /// recent flapping repair history.
    pub fn prune_repair_history(&mut self, now_utc_ms: i64) {
        let cutoff = now_utc_ms.saturating_sub(FLAPPING_WINDOW_MS);
        let future_cap = now_utc_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS);
        self.repair_history_utc_ms.retain(|_, timestamps| {
            timestamps.retain(|&ts| ts >= cutoff && ts <= future_cap);
            if timestamps.len() > MAX_REPAIR_HISTORY_PER_SETTING {
                let excess = timestamps.len() - MAX_REPAIR_HISTORY_PER_SETTING;
                timestamps.drain(0..excess);
            }
            !timestamps.is_empty()
        });
    }

    /// Records a successful repair for `setting_key` at `now_utc_ms` and returns the updated 7-day count
    /// (`DF-53`, `DF-55`).
    pub fn record_repair(&mut self, setting_key: &str, now_utc_ms: i64) -> usize {
        self.last_write_utc_ms.insert(setting_key.to_owned(), now_utc_ms);
        let entry = self.repair_history_utc_ms.entry(setting_key.to_owned()).or_default();
        entry.push(now_utc_ms);
        let cutoff = now_utc_ms.saturating_sub(FLAPPING_WINDOW_MS);
        let future_cap = now_utc_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS);
        entry.retain(|&ts| ts >= cutoff && ts <= future_cap);
        if entry.len() > MAX_REPAIR_HISTORY_PER_SETTING {
            let excess = entry.len() - MAX_REPAIR_HISTORY_PER_SETTING;
            entry.drain(0..excess);
        }
        entry.len()
    }

    /// Returns the number of recorded repairs for `setting_key` inside the 7-day window at `now_utc_ms`.
    #[must_use]
    pub fn recent_repair_count(&self, setting_key: &str, now_utc_ms: i64) -> usize {
        let cutoff = now_utc_ms.saturating_sub(FLAPPING_WINDOW_MS);
        let future_cap = now_utc_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS);
        self.repair_history_utc_ms
            .get(setting_key)
            .map_or(0, |ts| ts.iter().filter(|&&t| t >= cutoff && t <= future_cap).count())
    }

    /// Returns the set of settings currently suppressed by `DF-53` flapping (`>= 3` repairs in 7 days AND
    /// last write `< 24 h` ago).
    ///
    /// Once 24 hours have elapsed since the setting's last write (or if the wall clock jumped backward by more
    /// than 5 minutes), it is omitted from the returned set so the enforcement cycle performs at most one daily
    /// retry (`DF-41`, `DF-53`).
    #[must_use]
    pub fn active_flapping_suppressed(&self, now_utc_ms: i64) -> BTreeSet<String> {
        let cutoff = now_utc_ms.saturating_sub(FLAPPING_WINDOW_MS);
        let future_cap = now_utc_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS);
        let mut out = BTreeSet::new();
        for (key, timestamps) in &self.repair_history_utc_ms {
            let count = timestamps.iter().filter(|&&t| t >= cutoff && t <= future_cap).count();
            if count < FLAPPING_REPAIR_THRESHOLD {
                continue;
            }
            let last_write = self.last_write_utc_ms.get(key).copied().or_else(|| timestamps.last().copied());
            let still_within_24h = last_write.is_some_and(|lw| within_unknown_retry_window(now_utc_ms, lw));
            if still_within_24h {
                out.insert(key.clone());
            }
        }
        out
    }

    /// Encodes this enforcement state to deterministic canonical JSON bytes (`DF-55`).
    ///
    /// # Errors
    ///
    /// Returns an error if the encoded state exceeds [`MAX_ENFORCEMENT_STATE_BYTES`].
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let mut root = BTreeMap::new();
        root.insert("schema_version".to_owned(), Value::Int(1));
        if let Some(mode) = self.last_running_mode {
            root.insert("last_running_mode".to_owned(), Value::Str(mode.as_str().to_owned()));
        }

        let mut repairs_map = BTreeMap::new();
        for (k, list) in &self.repair_history_utc_ms {
            let arr = list.iter().map(|&t| Value::Int(t.clamp(-MAX_INT, MAX_INT))).collect();
            repairs_map.insert(k.clone(), Value::Array(arr));
        }
        root.insert("repair_history_utc_ms".to_owned(), Value::Object(repairs_map));

        let mut last_writes = BTreeMap::new();
        for (k, &t) in &self.last_write_utc_ms {
            last_writes.insert(k.clone(), Value::Int(t.clamp(-MAX_INT, MAX_INT)));
        }
        root.insert("last_write_utc_ms".to_owned(), Value::Object(last_writes));

        let mut supp_map = BTreeMap::new();
        for (k, sup) in &self.suppressed {
            supp_map.insert(k.clone(), sup.to_json_value());
        }
        root.insert("suppressed".to_owned(), Value::Object(supp_map));

        let encode_added = |items: &[AgentAddedExclusion]| -> Value {
            Value::Array(
                items
                    .iter()
                    .map(|item| {
                        let mut m = BTreeMap::new();
                        m.insert("policy_text".to_owned(), sanitize_json_no_nul(Value::Str(item.policy_text.clone())));
                        m.insert(
                            "readback_text".to_owned(),
                            sanitize_json_no_nul(Value::Str(item.readback_text.clone())),
                        );
                        Value::Object(m)
                    })
                    .collect(),
            )
        };
        let mut added_map = BTreeMap::new();
        added_map.insert("paths".to_owned(), encode_added(&self.agent_added_exclusions.paths));
        added_map.insert("extensions".to_owned(), encode_added(&self.agent_added_exclusions.extensions));
        added_map.insert("processes".to_owned(), encode_added(&self.agent_added_exclusions.processes));
        added_map.insert("ip_addresses".to_owned(), encode_added(&self.agent_added_exclusions.ip_addresses));
        added_map.insert("asr_paths".to_owned(), encode_added(&self.agent_added_exclusions.asr_paths));
        root.insert("agent_added_exclusions".to_owned(), Value::Object(added_map));

        if !self.agent_added_asr_rule_exclusions.is_empty() {
            let mut per_rule_map = BTreeMap::new();
            for (guid, items) in &self.agent_added_asr_rule_exclusions {
                if !items.is_empty() {
                    per_rule_map.insert(guid.as_str().to_owned(), encode_added(items));
                }
            }
            if !per_rule_map.is_empty() {
                root.insert("agent_added_asr_rule_exclusions".to_owned(), Value::Object(per_rule_map));
            }
        }

        if !self.suppressed_removals.is_empty() {
            let mut rem_map = BTreeMap::new();
            for (setting_key, entries) in &self.suppressed_removals {
                if entries.is_empty() {
                    continue;
                }
                let mut inner = BTreeMap::new();
                for (norm_entry, sup) in entries {
                    inner.insert(norm_entry.clone(), sup.to_json_value());
                }
                rem_map.insert(setting_key.clone(), Value::Object(inner));
            }
            if !rem_map.is_empty() {
                root.insert("suppressed_removals".to_owned(), Value::Object(rem_map));
            }
        }

        let bytes = json::to_canonical(&Value::Object(root));
        if bytes.len() > MAX_ENFORCEMENT_STATE_BYTES {
            return Err("encoded DefenderEnforcementState exceeds 64 KiB cap".to_owned());
        }
        Ok(bytes)
    }

    /// Decodes a [`DefenderEnforcementState`] from canonical JSON bytes (`DF-55`).
    ///
    /// # Errors
    ///
    /// Returns an error string on oversized, malformed, or unsupported-version JSON.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let value = json::parse(bytes, MAX_ENFORCEMENT_STATE_BYTES)
            .map_err(|e| format!("invalid enforcement state JSON: {e}"))?;
        let Value::Object(root) = value else {
            return Err("enforcement state root must be an object".to_owned());
        };
        match root.get("schema_version") {
            Some(Value::Int(1)) => {}
            _ => return Err("unsupported or missing enforcement state schema_version".to_owned()),
        }

        let last_running_mode = match root.get("last_running_mode") {
            None => None,
            Some(Value::Str(s)) => Some(parse_running_mode(s)?),
            _ => return Err("last_running_mode must be string".to_owned()),
        };

        let mut repair_history_utc_ms = BTreeMap::new();
        if let Some(val) = root.get("repair_history_utc_ms") {
            let Value::Object(map) = val else {
                return Err("repair_history_utc_ms must be an object".to_owned());
            };
            for (k, v) in map {
                let Value::Array(arr) = v else {
                    return Err("repair_history_utc_ms entry must be an array".to_owned());
                };
                let mut list = Vec::with_capacity(arr.len().min(MAX_REPAIR_HISTORY_PER_SETTING));
                for item in arr.iter().take(MAX_REPAIR_HISTORY_PER_SETTING) {
                    let Value::Int(ts) = item else {
                        return Err("repair timestamp must be integer".to_owned());
                    };
                    list.push(*ts);
                }
                repair_history_utc_ms.insert(k.clone(), list);
            }
        }

        let mut last_write_utc_ms = BTreeMap::new();
        if let Some(val) = root.get("last_write_utc_ms") {
            let Value::Object(map) = val else {
                return Err("last_write_utc_ms must be an object".to_owned());
            };
            for (k, v) in map {
                let Value::Int(ts) = v else {
                    return Err("last_write_utc_ms value must be integer".to_owned());
                };
                last_write_utc_ms.insert(k.clone(), *ts);
            }
        }

        let mut suppressed = BTreeMap::new();
        if let Some(val) = root.get("suppressed") {
            let Value::Object(map) = val else {
                return Err("suppressed must be an object".to_owned());
            };
            for (k, v) in map {
                suppressed.insert(k.clone(), SuppressedSetting::from_json_value(v)?);
            }
        }

        let mut agent_added_exclusions = ExclusionsByKind::default();
        if let Some(val) = root.get("agent_added_exclusions") {
            let Value::Object(map) = val else {
                return Err("agent_added_exclusions must be an object".to_owned());
            };
            let decode_added = |field: &str| -> Result<Vec<AgentAddedExclusion>, String> {
                let Some(v) = map.get(field) else {
                    return Ok(Vec::new());
                };
                let Value::Array(arr) = v else {
                    return Err(format!("agent_added_exclusions.{field} must be an array"));
                };
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Value::Object(obj) = item else {
                        return Err(format!("agent_added_exclusions.{field} item must be an object"));
                    };
                    let Some(Value::Str(policy_text)) = obj.get("policy_text") else {
                        return Err("agent_added_exclusion missing policy_text".to_owned());
                    };
                    let Some(Value::Str(readback_text)) = obj.get("readback_text") else {
                        return Err("agent_added_exclusion missing readback_text".to_owned());
                    };
                    out.push(AgentAddedExclusion {
                        policy_text: policy_text.clone(),
                        readback_text: readback_text.clone(),
                    });
                }
                Ok(out)
            };
            agent_added_exclusions.paths = decode_added("paths")?;
            agent_added_exclusions.extensions = decode_added("extensions")?;
            agent_added_exclusions.processes = decode_added("processes")?;
            agent_added_exclusions.ip_addresses = decode_added("ip_addresses")?;
            agent_added_exclusions.asr_paths = decode_added("asr_paths")?;
        }

        let mut agent_added_asr_rule_exclusions = BTreeMap::new();
        if let Some(val) = root.get("agent_added_asr_rule_exclusions") {
            let Value::Object(map) = val else {
                return Err("agent_added_asr_rule_exclusions must be an object".to_owned());
            };
            for (guid_str, v) in map {
                let id = Id::parse(guid_str)
                    .map_err(|_| format!("invalid GUID in agent_added_asr_rule_exclusions: {guid_str}"))?;
                let Value::Array(arr) = v else {
                    return Err(format!("agent_added_asr_rule_exclusions.{guid_str} must be an array"));
                };
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Value::Object(obj) = item else {
                        return Err(format!("agent_added_asr_rule_exclusions.{guid_str} item must be an object"));
                    };
                    let Some(Value::Str(policy_text)) = obj.get("policy_text") else {
                        return Err("agent_added_asr_rule_exclusion missing policy_text".to_owned());
                    };
                    let Some(Value::Str(readback_text)) = obj.get("readback_text") else {
                        return Err("agent_added_asr_rule_exclusion missing readback_text".to_owned());
                    };
                    out.push(AgentAddedExclusion {
                        policy_text: policy_text.clone(),
                        readback_text: readback_text.clone(),
                    });
                }
                if !out.is_empty() {
                    agent_added_asr_rule_exclusions.insert(id, out);
                }
            }
        }

        let mut suppressed_removals = BTreeMap::new();
        if let Some(val) = root.get("suppressed_removals") {
            let Value::Object(map) = val else {
                return Err("suppressed_removals must be an object".to_owned());
            };
            for (setting_key, inner_val) in map {
                let Value::Object(inner_map) = inner_val else {
                    return Err(format!("suppressed_removals.{setting_key} must be an object"));
                };
                let mut parsed_inner = BTreeMap::new();
                for (norm_entry, sup_val) in inner_map {
                    parsed_inner.insert(norm_entry.clone(), SuppressedRemoval::from_json_value(sup_val)?);
                }
                if !parsed_inner.is_empty() {
                    suppressed_removals.insert(setting_key.clone(), parsed_inner);
                }
            }
        }

        Ok(Self {
            last_running_mode,
            repair_history_utc_ms,
            last_write_utc_ms,
            suppressed,
            agent_added_exclusions,
            agent_added_asr_rule_exclusions,
            suppressed_removals,
        })
    }
}

fn parse_policy_owner(s: &str) -> Result<PolicyOwner, String> {
    match s {
        "other_antivirus" => Ok(PolicyOwner::OtherAntivirus),
        "controlled_configuration" => Ok(PolicyOwner::ControlledConfiguration),
        "group_policy" => Ok(PolicyOwner::GroupPolicy),
        "tamper_protection" => Ok(PolicyOwner::TamperProtection),
        "mdm" => Ok(PolicyOwner::Mdm),
        "unknown" => Ok(PolicyOwner::Unknown),
        other => Err(format!("unknown PolicyOwner: {other}")),
    }
}

fn parse_running_mode(s: &str) -> Result<DefenderRunningMode, String> {
    match s {
        "active" => Ok(DefenderRunningMode::Active),
        "passive" => Ok(DefenderRunningMode::Passive),
        "off" => Ok(DefenderRunningMode::Off),
        other => Err(format!("unknown DefenderRunningMode: {other}")),
    }
}

/// Complete outcome of one Family 1 Defender enforcement cycle (`P2.2c`, `DF-38` to `DF-41`, `DF-51` to `DF-56`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderEnforcementOutcome {
    /// Final end-of-cycle observation, diff, alert flags, and strictly validated `PR-173` `policy.report`.
    pub evaluation: DefenderObservationEvaluation,
    /// Total `MSFT_MpPreference.Set` calls attempted during this cycle (`0` when compliant/suppressed/inactive).
    pub writes_attempted: u32,
    /// Setting keys that drifted, were written, and held on read-back (`DF-38`, `DF-53`).
    pub settings_repaired: Vec<String>,
    /// Setting keys skipped with zero writes because of active `DF-41` or `DF-53` suppression.
    pub settings_suppressed_no_write: Vec<String>,
    /// Setting keys whose write returned `S_OK` / apparent success but failed read-back, with classified owner
    /// (`DF-38`, `DF-39`).
    pub settings_failed_readback: Vec<(String, PolicyOwner)>,
    /// Setting keys whose write or read-back returned a WMI/COM error or timeout (`DF-10`, `DF-51`).
    pub write_errors: Vec<(String, String)>,
    /// `true` if the cycle aborted early under section 8 after 2 consecutive failures revealed Defender is no
    /// longer active (`DF-51`).
    pub aborted_defender_inactive: bool,
    /// `true` if the cycle stopped issuing further writes because `DF-50`'s half-drift-interval deadline was
    /// reached.
    pub stopped_on_cycle_deadline: bool,
}

/// Planned Family 1 scalar write item extracted from [`DefenderDiff`].
struct Family1PlanItem {
    key: &'static str,
    write: Option<DefenderScalarWrite>,
    state: ComplianceState,
    detail: ComplianceDetail,
    desired_json: Value,
    pre_repair_actual: Option<Value>,
}

fn build_family1_plan(diff: &DefenderDiff) -> Vec<Family1PlanItem> {
    let toggle_item =
        |key: &'static str, sd: &ScalarDiff<Toggle>, mk: fn(Toggle) -> DefenderScalarWrite| Family1PlanItem {
            key,
            write: sd.write_value.map(mk),
            state: sd.state,
            detail: sd.detail.clone(),
            desired_json: policy_value_to_json(&sd.desired, toggle_val),
            pre_repair_actual: sd.actual.as_ref().and_then(|o| observed_setting_to_json(o, toggle_val)),
        };

    let np = &diff.network_protection;
    let np_write = if np.needs_write() {
        Some(DefenderScalarWrite::NetworkProtection {
            mode: np.write_value,
            allow_on_win_server: np.set_allow_network_protection_on_win_server.then_some(true),
        })
    } else {
        None
    };

    let pua = &diff.pua_protection;
    let ss = &diff.sample_submission;
    let cbl = &diff.cloud_block_level;
    let cto = &diff.cloud_extended_timeout_s;

    vec![
        toggle_item("realtime_protection", &diff.realtime_protection, DefenderScalarWrite::RealtimeProtection),
        toggle_item("behavior_monitoring", &diff.behavior_monitoring, DefenderScalarWrite::BehaviorMonitoring),
        toggle_item("ioav_protection", &diff.ioav_protection, DefenderScalarWrite::IoavProtection),
        toggle_item("script_scanning", &diff.script_scanning, DefenderScalarWrite::ScriptScanning),
        Family1PlanItem {
            key: "network_protection",
            write: np_write,
            state: np.state,
            detail: np.detail.clone(),
            desired_json: policy_value_to_json(&np.desired, protection_mode_val),
            pre_repair_actual: np.actual.as_ref().and_then(|o| observed_setting_to_json(o, protection_mode_val)),
        },
        Family1PlanItem {
            key: "pua_protection",
            write: pua.write_value.map(DefenderScalarWrite::PuaProtection),
            state: pua.state,
            detail: pua.detail.clone(),
            desired_json: policy_value_to_json(&pua.desired, protection_mode_val),
            pre_repair_actual: pua.actual.as_ref().and_then(|o| observed_setting_to_json(o, protection_mode_val)),
        },
        toggle_item("cloud_protection", &diff.cloud_protection, DefenderScalarWrite::CloudProtection),
        toggle_item("block_at_first_sight", &diff.block_at_first_sight, DefenderScalarWrite::BlockAtFirstSight),
        Family1PlanItem {
            key: "sample_submission",
            write: ss.write_value.map(DefenderScalarWrite::SampleSubmission),
            state: ss.state,
            detail: ss.detail.clone(),
            desired_json: policy_value_to_json(&ss.desired, sample_submission_val),
            pre_repair_actual: ss.actual.as_ref().and_then(|o| observed_setting_to_json(o, sample_submission_val)),
        },
        Family1PlanItem {
            key: "cloud_block_level",
            write: cbl.write_value.map(DefenderScalarWrite::CloudBlockLevel),
            state: cbl.state,
            detail: cbl.detail.clone(),
            desired_json: policy_value_to_json(&cbl.desired, cloud_block_val),
            pre_repair_actual: cbl.actual.as_ref().and_then(|o| observed_setting_to_json(o, observed_cloud_block_val)),
        },
        Family1PlanItem {
            key: "cloud_extended_timeout_s",
            write: cto.write_value.map(DefenderScalarWrite::CloudExtendedTimeoutS),
            state: cto.state,
            detail: cto.detail.clone(),
            desired_json: policy_value_to_json(&cto.desired, u64_val),
            pre_repair_actual: cto.actual.as_ref().and_then(|o| observed_setting_to_json(o, u64_val)),
        },
    ]
}

/// Checks whether a Family 1 [`DefenderScalarWrite`] held in the freshly read back [`RawDefenderPreferences`]
/// (`DF-19`, `DF-38`).
fn readback_held(write: &DefenderScalarWrite, prefs: &RawDefenderPreferences) -> bool {
    match *write {
        DefenderScalarWrite::RealtimeProtection(expected) => {
            decode_disable_toggle(prefs.disable_realtime_monitoring, None, "DisableRealtimeMonitoring")
                == ObservedSetting::Value(expected)
        }
        DefenderScalarWrite::BehaviorMonitoring(expected) => {
            decode_disable_toggle(prefs.disable_behavior_monitoring, None, "DisableBehaviorMonitoring")
                == ObservedSetting::Value(expected)
        }
        DefenderScalarWrite::IoavProtection(expected) => {
            decode_disable_toggle(prefs.disable_ioav_protection, None, "DisableIOAVProtection")
                == ObservedSetting::Value(expected)
        }
        DefenderScalarWrite::ScriptScanning(expected) => {
            decode_disable_toggle(prefs.disable_script_scanning, None, "DisableScriptScanning")
                == ObservedSetting::Value(expected)
        }
        DefenderScalarWrite::NetworkProtection { mode, allow_on_win_server } => {
            let mode_ok = mode.is_none_or(|expected| {
                decode_protection_mode(prefs.enable_network_protection, None, "EnableNetworkProtection")
                    == ObservedSetting::Value(expected)
            });
            let server_ok = allow_on_win_server
                .is_none_or(|expected| prefs.allow_network_protection_on_win_server == Some(expected));
            mode_ok && server_ok
        }
        DefenderScalarWrite::PuaProtection(expected) => {
            decode_protection_mode(prefs.pua_protection, None, "PUAProtection") == ObservedSetting::Value(expected)
        }
        DefenderScalarWrite::CloudProtection(expected) => {
            decode_maps_reporting(prefs.maps_reporting, None) == ObservedSetting::Value(expected)
        }
        DefenderScalarWrite::BlockAtFirstSight(expected) => {
            decode_disable_toggle(prefs.disable_block_at_first_seen, None, "DisableBlockAtFirstSeen")
                == ObservedSetting::Value(expected)
        }
        DefenderScalarWrite::SampleSubmission(expected) => {
            decode_sample_submission(prefs.submit_samples_consent, None) == ObservedSetting::Value(expected)
        }
        DefenderScalarWrite::CloudBlockLevel(expected) => {
            decode_cloud_block_level(prefs.cloud_block_level, None)
                == ObservedSetting::Value(ObservedCloudBlockLevel::from(expected))
        }
        DefenderScalarWrite::CloudExtendedTimeoutS(expected) => {
            decode_cloud_extended_timeout(prefs.cloud_extended_timeout_s, None) == ObservedSetting::Value(expected)
        }
    }
}

/// Checks whether an existing `DF-41` post-write suppression record still holds for `setting_key`.
fn suppression_still_active(
    setting_key: &str,
    sup: &SuppressedSetting,
    desired_json: &Value,
    current_is_tamper_protected: Option<bool>,
    current_platform_version: Option<&str>,
    parsed_reg: &ParsedDefenderRegistry,
    now_utc_ms: i64,
) -> bool {
    match sup.owner {
        PolicyOwner::TamperProtection => {
            // `DF-41`: retry when `IsTamperProtected`, the policy's value, or Defender's platform version changed.
            sup.observed_tamper_protected == current_is_tamper_protected
                && &sup.desired_value == desired_json
                && sup.observed_platform_version.as_deref() == current_platform_version
        }
        PolicyOwner::Mdm => {
            // `DF-41`: retry only when the MDM owner is gone (`ManagedDefenderProductType` no longer 6/7 AND
            // `Policy Manager` value absent).
            let product_type_still_mdm = sup
                .observed_managed_defender_product_type
                .is_some_and(|prev| matches!(prev, 6 | 7) && parsed_reg.managed_defender_product_type == Some(prev));
            let policy_manager_still_present =
                sup.observed_policy_manager_present && parsed_reg.mdm_policy_manager_settings.contains(setting_key);
            product_type_still_mdm || policy_manager_still_present
        }
        PolicyOwner::Unknown => {
            // `DF-41`: an unknown owner is written again at most once per 24 hours (a large backward wall-clock
            // jump > 5 min does not suppress retries indefinitely).
            within_unknown_retry_window(now_utc_ms, sup.last_write_utc_ms)
        }
        PolicyOwner::OtherAntivirus | PolicyOwner::ControlledConfiguration | PolicyOwner::GroupPolicy => false,
    }
}

/// Classifies the post-write owner for a write that returned `S_OK` / apparent success but failed read-back
/// (`DF-39` checks 4, 5, and 6).
fn classify_post_write_owner(
    setting_key: &str,
    fresh_is_tamper_protected: Option<bool>,
    parsed_reg: &ParsedDefenderRegistry,
) -> PolicyOwner {
    // Check 4: `tamper_protection` when `IsTamperProtected` (re-read right now) is true and TP = yes.
    if fresh_is_tamper_protected == Some(true) && is_tamper_protected_setting(setting_key) {
        return PolicyOwner::TamperProtection;
    }
    // Check 5: `mdm` when `ManagedDefenderProductType` is 6 or 7, or explicit value under `Policy Manager`.
    if matches!(parsed_reg.managed_defender_product_type, Some(6 | 7))
        || parsed_reg.mdm_policy_manager_settings.contains(setting_key)
    {
        return PolicyOwner::Mdm;
    }
    // Check 6: `unknown`.
    PolicyOwner::Unknown
}

/// Which Defender setting families an enforcement cycle writes (`P2.2c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefenderEnforcementScope {
    /// Family 1 only: Core scanning, Network protection, PUA protection, and Cloud protection (`MSFT_MpPreference.Set`).
    Family1Scalars,
    /// Family 2 only: Attack Surface Reduction (ASR) rules (`MSFT_MpPreference.Add`, `DF-20` to `DF-27`).
    Family2AsrRules,
    /// Family 3 only: Global exclusions + per-rule ASR exclusions (`MSFT_MpPreference.Add` / `Remove`,
    /// `DF-28` to `DF-37`, `DF-59`, `DF-63`, `Q-28`, `Q-105`).
    Family3Exclusions,
    /// Families 1 and 2 together in one `DF-51` cycle.
    Families1And2,
    /// All three families (Family 1 + Family 2 + Family 3) in one complete `DF-51` cycle.
    All,
}

impl DefenderEnforcementScope {
    const fn includes_family1(self) -> bool {
        matches!(self, Self::Family1Scalars | Self::Families1And2 | Self::All)
    }

    const fn includes_family2(self) -> bool {
        matches!(self, Self::Family2AsrRules | Self::Families1And2 | Self::All)
    }

    const fn includes_family3(self) -> bool {
        matches!(self, Self::Family3Exclusions | Self::All)
    }
}

/// Planned Family 2 ASR rule item extracted from [`DefenderDiff`].
struct Family2PlanItem {
    key: String,
    write: Option<DefenderAsrRuleWrite>,
    state: ComplianceState,
    detail: ComplianceDetail,
    desired_json: Value,
    pre_repair_actual: Option<Value>,
}

fn build_family2_plan(diff: &DefenderDiff) -> Vec<Family2PlanItem> {
    let mut plan = Vec::with_capacity(diff.asr_rules.len());
    for (guid, rule_diff) in &diff.asr_rules {
        let key = format!("asr_rules.{guid}");
        let write = rule_diff.write_value.and_then(|mode| {
            // Defense-in-depth (`DF-23`): never schedule `warn` for rules that do not support warn mode
            // (Rules 2 and 11), even if a compiled policy bypassed server validation.
            if mode == AsrRuleMode::Warn && asr_rule_by_guid(guid.as_str()).is_some_and(|spec| !spec.supports_warn) {
                return None;
            }
            WritableAsrRuleMode::from_asr_rule_mode(mode)
                .map(|writable| DefenderAsrRuleWrite { rule_id: guid.clone(), mode: writable })
        });
        plan.push(Family2PlanItem {
            key,
            write,
            state: rule_diff.state,
            detail: rule_diff.detail.clone(),
            desired_json: policy_value_to_json(&rule_diff.desired, asr_mode_val),
            pre_repair_actual: rule_diff
                .actual
                .as_ref()
                .and_then(|o| observed_setting_to_json(o, observed_asr_mode_val)),
        });
    }
    plan
}

/// Verifies a batch of written ASR rules against freshly read-back [`RawDefenderPreferences`] (`DF-25`, `DF-38`,
/// `DF-39`, `DF-41`, `DF-53`).
#[expect(clippy::too_many_arguments, reason = "explicit per-cycle accumulators without hidden state")]
fn verify_asr_readback_batch(
    batch: &[Family2PlanItem],
    fresh_prefs: &RawDefenderPreferences,
    current_tp: Option<bool>,
    current_platform: Option<&str>,
    parsed_reg: &ParsedDefenderRegistry,
    now_utc_ms: i64,
    state: &mut DefenderEnforcementState,
    repaired_overrides: &mut BTreeMap<String, Value>,
    managed_elsewhere_overrides: &mut BTreeMap<String, PolicyOwner>,
    settings_repaired: &mut Vec<String>,
    settings_failed_readback: &mut Vec<(String, PolicyOwner)>,
    write_errors: &mut Vec<(String, String)>,
    readback_error_keys: &mut BTreeSet<String>,
) {
    if !asr_parallel_lists_aligned(fresh_prefs.asr_rule_ids.as_deref(), fresh_prefs.asr_rule_actions.as_deref()) {
        // Fail closed on misaligned parallel arrays (`DF-25`, `DF-38`, `H02-05`): never treat as repaired,
        // managed_elsewhere, or stale drift.
        for item in batch {
            repaired_overrides.remove(&item.key);
            managed_elsewhere_overrides.remove(&item.key);
            readback_error_keys.insert(item.key.clone());
            write_errors.push((item.key.clone(), "read-back failed: asr_parallel_list_mismatch".to_owned()));
        }
        return;
    }

    let decoded = decode_asr_rules(fresh_prefs.asr_rule_ids.as_deref(), fresh_prefs.asr_rule_actions.as_deref(), None);

    for item in batch {
        let Some(ref write_cmd) = item.write else {
            continue;
        };
        match decoded.get(&write_cmd.rule_id) {
            Some(ObservedSetting::Value(obs)) if *obs == write_cmd.mode.as_observed() => {
                // Write held (`DF-38`): clear suppression, record 7-day repair (`DF-53`), report `repaired`.
                state.suppressed.remove(&item.key);
                let _count_7d = state.record_repair(&item.key, now_utc_ms);
                if let Some(pre) = &item.pre_repair_actual {
                    repaired_overrides.insert(item.key.clone(), pre.clone());
                }
                settings_repaired.push(item.key.clone());
            }
            Some(ObservedSetting::ReadError(err)) => {
                repaired_overrides.remove(&item.key);
                managed_elsewhere_overrides.remove(&item.key);
                readback_error_keys.insert(item.key.clone());
                write_errors.push((item.key.clone(), format!("read-back failed: {err}")));
            }
            _ => {
                // `MSFT_MpPreference.Add` returned `S_OK` / apparent success but did NOT hold (`DF-38`, `DF-39`,
                // `DF-41`). ASR rules are not Tamper Protected (`TP = no`), so checks 5 (`mdm`) and 6 (`unknown`) apply.
                let owner = classify_post_write_owner(&item.key, current_tp, parsed_reg);
                state.suppressed.insert(
                    item.key.clone(),
                    SuppressedSetting {
                        owner,
                        desired_value: item.desired_json.clone(),
                        observed_tamper_protected: current_tp,
                        observed_platform_version: current_platform.map(str::to_owned),
                        observed_managed_defender_product_type: parsed_reg.managed_defender_product_type,
                        observed_policy_manager_present: parsed_reg.mdm_policy_manager_settings.contains(&item.key),
                        last_write_utc_ms: now_utc_ms,
                    },
                );
                managed_elsewhere_overrides.insert(item.key.clone(), owner);
                settings_failed_readback.push((item.key.clone(), owner));
            }
        }
    }
}

/// Executes one Family 1 Microsoft Defender enforcement-and-verification cycle (`P2.2c`, `DF-38` to `DF-41`,
/// `DF-51` to `DF-56`, `DF-60`, `DF-61`).
///
/// Covers all 11 Family 1 scalar settings via `MSFT_MpPreference.Set`.
///
/// # Errors
///
/// Returns an error string only if the final `PR-173` `policy.report` fails validation (for example, an
/// invalid `sequence == 0` in `base_ctx`).
pub fn enforce_defender_family1(
    backend: &mut dyn DefenderBackend,
    desired: &CompiledDefenderSettings,
    policy_sha256: Sha256Hex,
    schema_version: SchemaVersion,
    profile: &DeviceProfile,
    base_ctx: &DefenderObservationContext,
    state: &mut DefenderEnforcementState,
) -> Result<DefenderEnforcementOutcome, String> {
    enforce_defender_cycle(
        backend,
        desired,
        policy_sha256,
        schema_version,
        profile,
        base_ctx,
        state,
        DefenderEnforcementScope::Family1Scalars,
    )
}

/// Executes one Family 2 Microsoft Defender Attack Surface Reduction (ASR) enforcement-and-verification cycle
/// (`P2.2c`, `DF-20` to `DF-27`, `DF-38` to `DF-41`, `DF-51` to `DF-56`, `DF-60`, `DF-61`).
///
/// Covers all 19 catalog ASR rules via `MSFT_MpPreference.Add` with exact 1-to-1 parallel
/// `AttackSurfaceReductionRules_Ids` and `AttackSurfaceReductionRules_Actions` lists, preserving sibling,
/// `unmanaged`, GPO-owned, stricter-than-builtin, and unknown/future machine rules untouched.
///
/// # Errors
///
/// Returns an error string only if the final `PR-173` `policy.report` fails validation (for example, an
/// invalid `sequence == 0` in `base_ctx`).
pub fn enforce_defender_family2(
    backend: &mut dyn DefenderBackend,
    desired: &CompiledDefenderSettings,
    policy_sha256: Sha256Hex,
    schema_version: SchemaVersion,
    profile: &DeviceProfile,
    base_ctx: &DefenderObservationContext,
    state: &mut DefenderEnforcementState,
) -> Result<DefenderEnforcementOutcome, String> {
    enforce_defender_cycle(
        backend,
        desired,
        policy_sha256,
        schema_version,
        profile,
        base_ctx,
        state,
        DefenderEnforcementScope::Family2AsrRules,
    )
}

/// Executes one Family 3 Microsoft Defender exclusions enforcement-and-verification cycle (`P2.2c`, `DF-28`
/// to `DF-37`, `DF-38` to `DF-41`, `DF-51` to `DF-56`, `DF-59`, `DF-60`, `DF-63`, `Q-28`, `Q-105`).
///
/// Covers all 5 global exclusion sets (`ExclusionPath`, `ExclusionExtension`, `ExclusionProcess`,
/// `ExclusionIpAddress`, `AttackSurfaceReductionOnlyExclusions`) and per-rule ASR exclusions
/// (`AttackSurfaceReductionRules_RuleSpecificExclusions*`, only when confirmed via runtime `DF-7` WMI
/// introspection).
///
/// # Errors
///
/// Returns an error string only if the final `PR-173` `policy.report` fails validation (for example, an
/// invalid `sequence == 0` in `base_ctx`).
pub fn enforce_defender_family3(
    backend: &mut dyn DefenderBackend,
    desired: &CompiledDefenderSettings,
    policy_sha256: Sha256Hex,
    schema_version: SchemaVersion,
    profile: &DeviceProfile,
    base_ctx: &DefenderObservationContext,
    state: &mut DefenderEnforcementState,
) -> Result<DefenderEnforcementOutcome, String> {
    enforce_defender_cycle(
        backend,
        desired,
        policy_sha256,
        schema_version,
        profile,
        base_ctx,
        state,
        DefenderEnforcementScope::Family3Exclusions,
    )
}

/// Executes a complete Microsoft Defender enforcement-and-verification cycle across Families 1, 2, and 3
/// (`P2.2c`, `DF-1` to `DF-63`, `Q-28`, `Q-105`).
///
/// # Errors
///
/// Returns an error string only if the final `PR-173` `policy.report` fails validation.
pub fn enforce_defender_all(
    backend: &mut dyn DefenderBackend,
    desired: &CompiledDefenderSettings,
    policy_sha256: Sha256Hex,
    schema_version: SchemaVersion,
    profile: &DeviceProfile,
    base_ctx: &DefenderObservationContext,
    state: &mut DefenderEnforcementState,
) -> Result<DefenderEnforcementOutcome, String> {
    enforce_defender_cycle(
        backend,
        desired,
        policy_sha256,
        schema_version,
        profile,
        base_ctx,
        state,
        DefenderEnforcementScope::All,
    )
}

/// Executes one Microsoft Defender enforcement-and-verification cycle for the requested `scope` (`P2.2c`,
/// `DF-20` to `DF-27`, `DF-38` to `DF-41`, `DF-51` to `DF-56`, `DF-60`, `DF-61`).
///
/// Never writes Tamper Protection (`DF-4`, `DF-13`), performs zero writes when already compliant or stricter
/// under a built-in floor (`DF-54`, `DF-61`), performs zero writes when Defender is not active (`DF-46`) or on
/// Windows Server with `server_primary_antivirus != defender` (`DF-60`), performs zero writes when a pre-write
/// owner or active `DF-41`/`DF-53` suppression exists, reads back every write (`DF-38`), and aborts under
/// section 8 if two consecutive write/read failures reveal Defender stopped mid-cycle (`DF-51`).
///
/// # Errors
///
/// Returns an error string only if the final `PR-173` `policy.report` fails validation (for example, an
/// invalid `sequence == 0` in `base_ctx`).
#[expect(
    clippy::too_many_arguments,
    reason = "explicit deterministic DF-51 cycle inputs without hidden clock or state"
)]
pub fn enforce_defender_cycle(
    backend: &mut dyn DefenderBackend,
    desired: &CompiledDefenderSettings,
    policy_sha256: Sha256Hex,
    schema_version: SchemaVersion,
    profile: &DeviceProfile,
    base_ctx: &DefenderObservationContext,
    state: &mut DefenderEnforcementState,
    scope: DefenderEnforcementScope,
) -> Result<DefenderEnforcementOutcome, String> {
    enforce_defender_cycle_with_deadline(
        backend,
        desired,
        policy_sha256,
        schema_version,
        profile,
        base_ctx,
        state,
        scope,
        None,
    )
}

/// Variant of [`enforce_defender_cycle`] enforcing `DF-50`'s monotonic half-drift-interval cycle cutoff.
///
/// When `cycle_deadline` is `Some((mono_clock, deadline_mono_ms))`, the cycle checks `mono_clock.now_ms() >=
/// deadline_mono_ms` before issuing each write batch; once reached, it stops issuing further writes, tags
/// remaining unwritten drifted settings with reason `cycle_timeout`, and returns the completed report with
/// everything repaired so far (`DF-50`).
///
/// # Errors
///
/// Returns an error string only if the final `PR-173` `policy.report` fails validation.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit deterministic DF-50/DF-51 cycle inputs without hidden clock or state"
)]
pub fn enforce_defender_cycle_with_deadline(
    backend: &mut dyn DefenderBackend,
    desired: &CompiledDefenderSettings,
    policy_sha256: Sha256Hex,
    schema_version: SchemaVersion,
    profile: &DeviceProfile,
    base_ctx: &DefenderObservationContext,
    state: &mut DefenderEnforcementState,
    scope: DefenderEnforcementScope,
    cycle_deadline: Option<(&dyn MonotonicClock, u64)>,
) -> Result<DefenderEnforcementOutcome, String> {
    enforce_defender_cycle_with_floor(
        backend,
        desired,
        Some(policy_sha256),
        schema_version,
        profile,
        base_ctx,
        state,
        scope,
        cycle_deadline,
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit deterministic DF-50/DF-51/PF-5/PF-6 cycle inputs without hidden clock or state"
)]
pub(crate) fn enforce_defender_cycle_with_floor(
    backend: &mut dyn DefenderBackend,
    desired: &CompiledDefenderSettings,
    policy_sha256: Option<Sha256Hex>,
    schema_version: SchemaVersion,
    profile: &DeviceProfile,
    base_ctx: &DefenderObservationContext,
    state: &mut DefenderEnforcementState,
    scope: DefenderEnforcementScope,
    cycle_deadline: Option<(&dyn MonotonicClock, u64)>,
    floor_ctx: Option<(&Floor, &Clocks)>,
) -> Result<DefenderEnforcementOutcome, String> {
    let raised_desired;
    let (desired, raised_settings) = match floor_ctx {
        Some((floor, clocks)) => {
            let (enforced, raised) = floor.apply_to_defender(desired, clocks);
            let (wire, _) = format_setting_names(&raised);
            raised_desired = enforced;
            (&raised_desired, wire)
        }
        None => (desired, Vec::new()),
    };
    let deadline_expired = || -> bool { cycle_deadline.is_some_and(|(clock, limit)| clock.now_ms() >= limit) };
    // 1. Read Defender's state, preferences, WSC, and registry (`DF-51`).
    let mut snapshot = backend.observe_defender();
    let parsed_reg = parse_gpo_registry_snapshot(&snapshot.registry);

    state.prune_repair_history(base_ctx.now_utc_ms);

    let mut effective_profile = profile.clone();
    effective_profile.defender_modern_available = snapshot.defender_modern_available;
    effective_profile.defender_modern_detail = snapshot.defender_modern_detail.clone();
    if let Some(sc_avail) = snapshot.security_center_available {
        effective_profile.security_center2_available = sc_avail;
    }
    if let Some(params) = &snapshot.available_wmi_parameters {
        effective_profile = effective_profile.with_wmi_parameters(params.iter().cloned());
    }

    let initial_running_mode = snapshot.status.as_ref().map_or(DefenderRunningMode::Off, |st| {
        classify_running_mode(
            st.am_service_enabled.unwrap_or(false),
            st.am_running_mode.as_deref(),
            parsed_reg.force_defender_passive_mode,
        )
    });

    // `DF-47`: when Defender transitions back to `Active` from `Passive`/`Off`, clear prior post-write and
    // `DF-53` flapping suppressions so every setting is rechecked and applied cleanly on handover (preserving
    // `DF-63` agent-added exclusion records).
    if state.last_running_mode.is_some_and(|prev| prev != DefenderRunningMode::Active)
        && initial_running_mode == DefenderRunningMode::Active
    {
        state.suppressed.clear();
        state.suppressed_removals.clear();
        state.repair_history_utc_ms.clear();
        state.last_write_utc_ms.clear();
    }

    let flapping_set = state.active_flapping_suppressed(base_ctx.now_utc_ms);

    let initial_actual = build_defender_actual_state(
        &snapshot,
        base_ctx.now_utc_ms,
        base_ctx.fallback_tz_offset_min,
        base_ctx.active_or_passive_duration_ms,
        state.agent_added_exclusions.clone(),
        state.agent_added_asr_rule_exclusions.clone(),
        flapping_set.clone(),
    );
    let initial_diff = match floor_ctx {
        Some((floor, clocks)) => diff_defender_in_mode(desired, &initial_actual, &effective_profile, floor, clocks),
        None => diff_defender(desired, &initial_actual, &effective_profile),
    };

    // 2. Section 8 / `DF-46` / `DF-51` / `DF-60` / `DF-64` gate: zero writes if Defender is
    //    unavailable/inactive, policy selects observation-only (`enforcement_mode != enforce`), or Windows Server
    //    primary AV is not declared as `defender`.
    let observation_only = !matches!(desired.enforcement_mode.value, PolicyValue::Known(EnforcementMode::Enforce));
    let server_blocks_writes = effective_profile.requires_server_primary_av_declaration()
        && !matches!(desired.server_primary_antivirus.value, PolicyValue::Known(ServerPrimaryAntivirus::Defender));
    if !snapshot.defender_modern_available
        || snapshot.status.is_err()
        || initial_actual.running_mode != DefenderRunningMode::Active
        || observation_only
        || server_blocks_writes
    {
        // `DF-47` / `DF-60`: on Windows Server (or client without WSC) where `server_primary_antivirus` is not
        // `defender`, another AV or undeclared state owns the machine even if Defender reports `Normal`; clear
        // stale post-write/flapping suppressions so every setting is rechecked when ownership transfers to
        // `defender`.
        if server_blocks_writes {
            state.suppressed.clear();
            state.suppressed_removals.clear();
            state.repair_history_utc_ms.clear();
            state.last_write_utc_ms.clear();
        }
        state.last_running_mode = Some(initial_actual.running_mode);
        let mut final_ctx = base_ctx.clone();
        final_ctx.agent_added_exclusions = state.agent_added_exclusions.clone();
        final_ctx.agent_added_asr_rule_exclusions = state.agent_added_asr_rule_exclusions.clone();
        final_ctx.flapping_managed_elsewhere = flapping_set;
        final_ctx.repaired_overrides.clear();
        final_ctx.managed_elsewhere_overrides.clear();
        final_ctx.suppressed_unlisted_owners.clear();
        final_ctx.cycle_timeout_keys.clear();
        final_ctx.readback_error_keys.clear();
        let evaluation = evaluate_defender_observation_with_floor(
            &snapshot,
            Some(desired),
            policy_sha256,
            schema_version,
            profile,
            &final_ctx,
            floor_ctx,
            &raised_settings,
        )?;
        return Ok(DefenderEnforcementOutcome {
            evaluation,
            writes_attempted: 0,
            settings_repaired: Vec::new(),
            settings_suppressed_no_write: Vec::new(),
            settings_failed_readback: Vec::new(),
            write_errors: Vec::new(),
            aborted_defender_inactive: false,
            stopped_on_cycle_deadline: false,
        });
    }

    let mut writes_attempted: u32 = 0;
    let mut settings_repaired: Vec<String> = Vec::new();
    let mut settings_suppressed_no_write: Vec<String> = Vec::new();
    let mut settings_failed_readback: Vec<(String, PolicyOwner)> = Vec::new();
    let mut write_errors: Vec<(String, String)> = Vec::new();
    let mut repaired_overrides: BTreeMap<String, Value> = BTreeMap::new();
    let mut managed_elsewhere_overrides: BTreeMap<String, PolicyOwner> = BTreeMap::new();
    let mut suppressed_unlisted_owners: BTreeMap<(String, String), PolicyOwner> = BTreeMap::new();
    let mut cycle_timeout_keys: BTreeSet<String> = BTreeSet::new();
    let mut readback_error_keys: BTreeSet<String> = BTreeSet::new();
    let mut consecutive_failures: u32 = 0;
    let mut aborted_defender_inactive = false;
    let mut stopped_on_cycle_deadline = false;

    // 3a. Enforce Family 1 scalar settings in deterministic order (`DF-38` to `DF-41`, `DF-51` to `DF-54`).
    if scope.includes_family1() {
        let plan = build_family1_plan(&initial_diff);
        for item in plan {
            // Track current TP / platform version from the latest status snapshot.
            let (current_tp, current_platform) = match &snapshot.status {
                Ok(st) => (st.is_tamper_protected, st.product_version.clone()),
                Err(_) => (None, None),
            };

            let Some(write_cmd) = item.write else {
                // Zero writes needed (`DF-54`, `DF-61`, pre-write owner, flapping, or N/A).
                if item.state == ComplianceState::Compliant {
                    state.suppressed.remove(item.key);
                } else if item.state == ComplianceState::ManagedElsewhere {
                    if matches!(
                        item.detail,
                        ComplianceDetail::ManagedElsewhere(
                            PolicyOwner::GroupPolicy | PolicyOwner::ControlledConfiguration
                        )
                    ) {
                        state.suppressed.remove(item.key);
                    } else if flapping_set.contains(item.key) {
                        settings_suppressed_no_write.push(item.key.to_owned());
                    }
                }
                continue;
            };

            // Check `DF-41` post-write suppression before attempting any write.
            if let Some(sup) = state.suppressed.get(item.key) {
                if suppression_still_active(
                    item.key,
                    sup,
                    &item.desired_json,
                    current_tp,
                    current_platform.as_deref(),
                    &parsed_reg,
                    base_ctx.now_utc_ms,
                ) {
                    managed_elsewhere_overrides.insert(item.key.to_owned(), sup.owner);
                    settings_suppressed_no_write.push(item.key.to_owned());
                    continue;
                }
                state.suppressed.remove(item.key);
            }

            // Check `DF-50` half-drift-interval cycle cutoff before issuing another write.
            if stopped_on_cycle_deadline || deadline_expired() {
                stopped_on_cycle_deadline = true;
                cycle_timeout_keys.insert(item.key.to_owned());
                continue;
            }

            // Write the setting once (`DF-5`, `DF-38`).
            writes_attempted = writes_attempted.saturating_add(1);
            state.last_write_utc_ms.insert(item.key.to_owned(), base_ctx.now_utc_ms);

            match backend.write_defender_scalar(&write_cmd) {
                Err(err) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    write_errors.push((item.key.to_owned(), err.to_string()));
                    if consecutive_failures >= CONSECUTIVE_FAILURE_ABORT_LIMIT {
                        if check_defender_inactive_after_failures(backend, &mut snapshot, &parsed_reg) {
                            aborted_defender_inactive = true;
                            break;
                        }
                        consecutive_failures = 0;
                    }
                    continue;
                }
                Ok(()) => {
                    consecutive_failures = 0;
                }
            }

            // Mandatory post-write read-back (`DF-38`).
            let fresh_prefs = match backend.read_defender_preferences() {
                Ok(p) => {
                    consecutive_failures = 0;
                    snapshot.preferences = Ok(p.clone());
                    p
                }
                Err(err) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    repaired_overrides.remove(item.key);
                    managed_elsewhere_overrides.remove(item.key);
                    readback_error_keys.insert(item.key.to_owned());
                    write_errors.push((item.key.to_owned(), format!("read-back failed: {err}")));
                    if consecutive_failures >= CONSECUTIVE_FAILURE_ABORT_LIMIT {
                        if check_defender_inactive_after_failures(backend, &mut snapshot, &parsed_reg) {
                            aborted_defender_inactive = true;
                            break;
                        }
                        consecutive_failures = 0;
                    }
                    continue;
                }
            };

            if readback_held(&write_cmd, &fresh_prefs) {
                // Write held: record repair in 7-day history (`DF-53`) and report `repaired` with pre-repair value.
                state.suppressed.remove(item.key);
                let _count_7d = state.record_repair(item.key, base_ctx.now_utc_ms);
                if let Some(pre) = item.pre_repair_actual {
                    repaired_overrides.insert(item.key.to_owned(), pre);
                }
                settings_repaired.push(item.key.to_owned());
            } else {
                // Write returned `S_OK` / apparent success but did NOT hold (`DF-38`, `DF-39`, `DF-41`).
                // Re-read `IsTamperProtected` right now for TP-protected settings (`DF-39` check 4).
                let (fresh_tp, fresh_platform) = if is_tamper_protected_setting(item.key) {
                    match backend.read_defender_status() {
                        Ok(st) => {
                            let tp = st.is_tamper_protected;
                            let plat = st.product_version.clone();
                            snapshot.status = Ok(st);
                            (tp, plat)
                        }
                        Err(_) => (current_tp, current_platform),
                    }
                } else {
                    (current_tp, current_platform)
                };

                let owner = classify_post_write_owner(item.key, fresh_tp, &parsed_reg);
                state.suppressed.insert(
                    item.key.to_owned(),
                    SuppressedSetting {
                        owner,
                        desired_value: item.desired_json,
                        observed_tamper_protected: fresh_tp,
                        observed_platform_version: fresh_platform,
                        observed_managed_defender_product_type: parsed_reg.managed_defender_product_type,
                        observed_policy_manager_present: parsed_reg.mdm_policy_manager_settings.contains(item.key),
                        last_write_utc_ms: base_ctx.now_utc_ms,
                    },
                );
                managed_elsewhere_overrides.insert(item.key.to_owned(), owner);
                settings_failed_readback.push((item.key.to_owned(), owner));
            }
        }
    }

    // 3b. Enforce Family 2 ASR rules via `MSFT_MpPreference.Add` (`DF-20` to `DF-27`, `DF-38` to `DF-41`, `DF-53`).
    if scope.includes_family2() && !aborted_defender_inactive {
        let family2_plan = build_family2_plan(&initial_diff);
        let (current_tp, current_platform) = match &snapshot.status {
            Ok(st) => (st.is_tamper_protected, st.product_version.clone()),
            Err(_) => (None, None),
        };

        let mut asr_batch: Vec<Family2PlanItem> = Vec::new();
        for item in family2_plan {
            if item.write.is_none() {
                // Zero writes needed (`DF-21` unmanaged, `DF-22` ConfigMgr, `DF-24` N/A, `DF-40` GPO, `DF-53`
                // flapping, `DF-54`/`DF-61` compliant/stricter floor, or read/unknown error).
                if item.state == ComplianceState::Compliant {
                    state.suppressed.remove(&item.key);
                } else if item.state == ComplianceState::ManagedElsewhere {
                    if matches!(
                        item.detail,
                        ComplianceDetail::ManagedElsewhere(
                            PolicyOwner::GroupPolicy | PolicyOwner::ControlledConfiguration
                        )
                    ) {
                        state.suppressed.remove(&item.key);
                    } else if flapping_set.contains(&item.key) {
                        settings_suppressed_no_write.push(item.key);
                    }
                }
                continue;
            }

            // Check `DF-41` post-write suppression before attempting any write.
            if let Some(sup) = state.suppressed.get(&item.key) {
                if suppression_still_active(
                    &item.key,
                    sup,
                    &item.desired_json,
                    current_tp,
                    current_platform.as_deref(),
                    &parsed_reg,
                    base_ctx.now_utc_ms,
                ) {
                    managed_elsewhere_overrides.insert(item.key.clone(), sup.owner);
                    settings_suppressed_no_write.push(item.key);
                    continue;
                }
                state.suppressed.remove(&item.key);
            }

            asr_batch.push(item);
        }

        if !asr_batch.is_empty() {
            if stopped_on_cycle_deadline || deadline_expired() {
                stopped_on_cycle_deadline = true;
                for item in &asr_batch {
                    cycle_timeout_keys.insert(item.key.clone());
                }
            } else {
                let writes: Vec<DefenderAsrRuleWrite> = asr_batch.iter().filter_map(|i| i.write.clone()).collect();
                writes_attempted = writes_attempted.saturating_add(1);
                for item in &asr_batch {
                    state.last_write_utc_ms.insert(item.key.clone(), base_ctx.now_utc_ms);
                }

                match backend.write_defender_asr_rules(&writes) {
                    Ok(()) => {
                        consecutive_failures = 0;
                        match backend.read_defender_preferences() {
                            Ok(fresh_prefs) => {
                                snapshot.preferences = Ok(fresh_prefs.clone());
                                verify_asr_readback_batch(
                                    &asr_batch,
                                    &fresh_prefs,
                                    current_tp,
                                    current_platform.as_deref(),
                                    &parsed_reg,
                                    base_ctx.now_utc_ms,
                                    state,
                                    &mut repaired_overrides,
                                    &mut managed_elsewhere_overrides,
                                    &mut settings_repaired,
                                    &mut settings_failed_readback,
                                    &mut write_errors,
                                    &mut readback_error_keys,
                                );
                            }
                            Err(err) => {
                                consecutive_failures = consecutive_failures.saturating_add(1);
                                for item in &asr_batch {
                                    repaired_overrides.remove(&item.key);
                                    managed_elsewhere_overrides.remove(&item.key);
                                    readback_error_keys.insert(item.key.clone());
                                    write_errors.push((item.key.clone(), format!("read-back failed: {err}")));
                                }
                                if consecutive_failures >= CONSECUTIVE_FAILURE_ABORT_LIMIT
                                    && check_defender_inactive_after_failures(backend, &mut snapshot, &parsed_reg)
                                {
                                    aborted_defender_inactive = true;
                                }
                            }
                        }
                    }
                    Err(batch_err) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        if asr_batch.len() == 1 {
                            if let Some(only) = asr_batch.first() {
                                write_errors.push((only.key.clone(), batch_err.to_string()));
                            }
                            if consecutive_failures >= CONSECUTIVE_FAILURE_ABORT_LIMIT
                                && check_defender_inactive_after_failures(backend, &mut snapshot, &parsed_reg)
                            {
                                aborted_defender_inactive = true;
                            }
                        } else {
                            // A multi-rule batch failed: if we already hit the 2-failure abort limit and Defender
                            // stopped, abort immediately (`DF-51`); otherwise isolate rules one by one so one
                            // failing rule never blocks the rest of the cycle (`DF-10`).
                            if consecutive_failures >= CONSECUTIVE_FAILURE_ABORT_LIMIT {
                                if check_defender_inactive_after_failures(backend, &mut snapshot, &parsed_reg) {
                                    for item in &asr_batch {
                                        write_errors.push((item.key.clone(), batch_err.to_string()));
                                    }
                                    aborted_defender_inactive = true;
                                } else {
                                    consecutive_failures = 0;
                                }
                            }
                            if !aborted_defender_inactive {
                                for item in asr_batch {
                                    let Some(ref write_cmd) = item.write else {
                                        continue;
                                    };
                                    if stopped_on_cycle_deadline || deadline_expired() {
                                        stopped_on_cycle_deadline = true;
                                        cycle_timeout_keys.insert(item.key.clone());
                                        continue;
                                    }
                                    writes_attempted = writes_attempted.saturating_add(1);
                                    state.last_write_utc_ms.insert(item.key.clone(), base_ctx.now_utc_ms);
                                    match backend.write_defender_asr_rules(std::slice::from_ref(write_cmd)) {
                                        Err(err) => {
                                            consecutive_failures = consecutive_failures.saturating_add(1);
                                            write_errors.push((item.key.clone(), err.to_string()));
                                            if consecutive_failures >= CONSECUTIVE_FAILURE_ABORT_LIMIT {
                                                if check_defender_inactive_after_failures(
                                                    backend,
                                                    &mut snapshot,
                                                    &parsed_reg,
                                                ) {
                                                    aborted_defender_inactive = true;
                                                    break;
                                                }
                                                consecutive_failures = 0;
                                            }
                                        }
                                        Ok(()) => {
                                            consecutive_failures = 0;
                                            match backend.read_defender_preferences() {
                                                Ok(fresh_prefs) => {
                                                    consecutive_failures = 0;
                                                    snapshot.preferences = Ok(fresh_prefs.clone());
                                                    verify_asr_readback_batch(
                                                        std::slice::from_ref(&item),
                                                        &fresh_prefs,
                                                        current_tp,
                                                        current_platform.as_deref(),
                                                        &parsed_reg,
                                                        base_ctx.now_utc_ms,
                                                        state,
                                                        &mut repaired_overrides,
                                                        &mut managed_elsewhere_overrides,
                                                        &mut settings_repaired,
                                                        &mut settings_failed_readback,
                                                        &mut write_errors,
                                                        &mut readback_error_keys,
                                                    );
                                                }
                                                Err(err) => {
                                                    consecutive_failures = consecutive_failures.saturating_add(1);
                                                    repaired_overrides.remove(&item.key);
                                                    managed_elsewhere_overrides.remove(&item.key);
                                                    readback_error_keys.insert(item.key.clone());
                                                    write_errors
                                                        .push((item.key.clone(), format!("read-back failed: {err}")));
                                                    if consecutive_failures >= CONSECUTIVE_FAILURE_ABORT_LIMIT {
                                                        if check_defender_inactive_after_failures(
                                                            backend,
                                                            &mut snapshot,
                                                            &parsed_reg,
                                                        ) {
                                                            aborted_defender_inactive = true;
                                                            break;
                                                        }
                                                        consecutive_failures = 0;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3c. Enforce Family 3 global exclusions and per-rule ASR exclusions (`DF-28` to `DF-37`, `DF-59`, `DF-63`,
    //     `Q-28`, `Q-105`, §11 items 7–8).
    if scope.includes_family3() && !aborted_defender_inactive {
        let remove_unlisted_on = matches!(desired.remove_unlisted_exclusions.value, PolicyValue::Known(Toggle::On));
        let mut accum = Family3Accum {
            writes_attempted: &mut writes_attempted,
            settings_repaired: &mut settings_repaired,
            settings_suppressed_no_write: &mut settings_suppressed_no_write,
            settings_failed_readback: &mut settings_failed_readback,
            write_errors: &mut write_errors,
            repaired_overrides: &mut repaired_overrides,
            managed_elsewhere_overrides: &mut managed_elsewhere_overrides,
            suppressed_unlisted_owners: &mut suppressed_unlisted_owners,
            consecutive_failures: &mut consecutive_failures,
            aborted_defender_inactive: &mut aborted_defender_inactive,
            time_is_over: &deadline_expired,
            stopped_on_cycle_deadline: &mut stopped_on_cycle_deadline,
            cycle_timeout_keys: &mut cycle_timeout_keys,
            readback_error_keys: &mut readback_error_keys,
        };

        let global_sets: [(&str, ExclusionKind, &MergedSet, &ObservedSet, &SetDiff); 5] = [
            (
                "exclusion_paths",
                ExclusionKind::Path,
                &desired.exclusion_paths,
                &initial_actual.exclusion_paths,
                &initial_diff.exclusion_paths,
            ),
            (
                "exclusion_extensions",
                ExclusionKind::Extension,
                &desired.exclusion_extensions,
                &initial_actual.exclusion_extensions,
                &initial_diff.exclusion_extensions,
            ),
            (
                "exclusion_processes",
                ExclusionKind::Process,
                &desired.exclusion_processes,
                &initial_actual.exclusion_processes,
                &initial_diff.exclusion_processes,
            ),
            (
                "exclusion_ip_addresses",
                ExclusionKind::IpAddress,
                &desired.exclusion_ip_addresses,
                &initial_actual.exclusion_ip_addresses,
                &initial_diff.exclusion_ip_addresses,
            ),
            (
                "asr_exclusions",
                ExclusionKind::AsrPath,
                &desired.asr_exclusions,
                &initial_actual.asr_exclusions,
                &initial_diff.asr_exclusions,
            ),
        ];

        for (setting_key, kind, desired_set, initial_obs, set_diff) in global_sets {
            if *accum.aborted_defender_inactive {
                break;
            }
            if set_diff.needs_write() && accum.is_over(setting_key) {
                continue;
            }
            enforce_global_exclusion_set(
                backend,
                setting_key,
                kind,
                desired_set,
                initial_obs,
                set_diff,
                remove_unlisted_on,
                &parsed_reg,
                &flapping_set,
                base_ctx.now_utc_ms,
                &mut snapshot,
                state,
                &mut accum,
            );
        }

        // Per-rule ASR exclusions (`Q-28`, `Q-105`): strictly gated on runtime `DF-7` WMI parameter support.
        if effective_profile.local_asr_rule_exclusions_supported && !*accum.aborted_defender_inactive {
            let empty_desired = MergedSet { members: Vec::new(), lock: None, refused: Vec::new() };
            let empty_obs = ObservedSet::Values(Vec::new());
            for (guid, rule_set_diff) in &initial_diff.asr_rule_exclusions {
                if *accum.aborted_defender_inactive {
                    break;
                }
                if rule_set_diff.needs_write() && accum.is_over(&format!("asr_rule_exclusions.{guid}")) {
                    continue;
                }
                let desired_set = desired.asr_rule_exclusions.get(guid).unwrap_or(&empty_desired);
                let initial_obs = initial_actual.asr_rule_exclusions.get(guid).unwrap_or(&empty_obs);
                enforce_asr_rule_exclusion_set(
                    backend,
                    guid,
                    desired_set,
                    initial_obs,
                    rule_set_diff,
                    remove_unlisted_on,
                    &parsed_reg,
                    &flapping_set,
                    base_ctx.now_utc_ms,
                    &mut snapshot,
                    state,
                    &mut accum,
                );
            }
        }
    }

    // 4. Build final end-of-cycle evaluation & `PR-173` `policy.report` (`DF-52`, `DF-56`, `DF-57`).
    let final_running_mode = snapshot.status.as_ref().map_or(DefenderRunningMode::Off, |st| {
        classify_running_mode(
            st.am_service_enabled.unwrap_or(false),
            st.am_running_mode.as_deref(),
            parsed_reg.force_defender_passive_mode,
        )
    });
    state.last_running_mode = Some(final_running_mode);

    let mut final_ctx = base_ctx.clone();
    final_ctx.agent_added_exclusions = state.agent_added_exclusions.clone();
    final_ctx.agent_added_asr_rule_exclusions = state.agent_added_asr_rule_exclusions.clone();
    final_ctx.flapping_managed_elsewhere = flapping_set;
    if aborted_defender_inactive {
        // Section 8 governs the entire report when Defender stopped mid-cycle (`DF-51`).
        final_ctx.repaired_overrides.clear();
        final_ctx.managed_elsewhere_overrides.clear();
        final_ctx.suppressed_unlisted_owners.clear();
        final_ctx.cycle_timeout_keys.clear();
        final_ctx.readback_error_keys.clear();
    } else {
        final_ctx.repaired_overrides = repaired_overrides;
        final_ctx.managed_elsewhere_overrides = managed_elsewhere_overrides;
        final_ctx.suppressed_unlisted_owners = suppressed_unlisted_owners;
        final_ctx.cycle_timeout_keys = cycle_timeout_keys;
        final_ctx.readback_error_keys = readback_error_keys;
    }

    let evaluation = evaluate_defender_observation_with_floor(
        &snapshot,
        Some(desired),
        policy_sha256,
        schema_version,
        profile,
        &final_ctx,
        floor_ctx,
        &raised_settings,
    )?;

    Ok(DefenderEnforcementOutcome {
        evaluation,
        writes_attempted,
        settings_repaired,
        settings_suppressed_no_write,
        settings_failed_readback,
        write_errors,
        aborted_defender_inactive,
        stopped_on_cycle_deadline,
    })
}

struct Family3Accum<'a> {
    writes_attempted: &'a mut u32,
    settings_repaired: &'a mut Vec<String>,
    settings_suppressed_no_write: &'a mut Vec<String>,
    settings_failed_readback: &'a mut Vec<(String, PolicyOwner)>,
    write_errors: &'a mut Vec<(String, String)>,
    repaired_overrides: &'a mut BTreeMap<String, Value>,
    managed_elsewhere_overrides: &'a mut BTreeMap<String, PolicyOwner>,
    suppressed_unlisted_owners: &'a mut BTreeMap<(String, String), PolicyOwner>,
    consecutive_failures: &'a mut u32,
    aborted_defender_inactive: &'a mut bool,
    time_is_over: &'a dyn Fn() -> bool,
    stopped_on_cycle_deadline: &'a mut bool,
    cycle_timeout_keys: &'a mut BTreeSet<String>,
    readback_error_keys: &'a mut BTreeSet<String>,
}

impl Family3Accum<'_> {
    fn mark_readback_error(&mut self, setting_key: &str) {
        self.repaired_overrides.remove(setting_key);
        self.managed_elsewhere_overrides.remove(setting_key);
        self.readback_error_keys.insert(setting_key.to_owned());
    }
    /// Whether no write may begin any more, because the time for them is over (`DF-50`) or the cycle was told to stand down
    /// (`RT-51`). What is left of the setting then counts as not done.
    fn is_over(&mut self, setting_key: &str) -> bool {
        *self.stopped_on_cycle_deadline |= (self.time_is_over)();
        if *self.stopped_on_cycle_deadline {
            self.cycle_timeout_keys.insert(setting_key.to_owned());
        }
        *self.stopped_on_cycle_deadline
    }
}

fn agent_added_mut(
    exclusions: &mut ExclusionsByKind<AgentAddedExclusion>,
    kind: ExclusionKind,
) -> &mut Vec<AgentAddedExclusion> {
    match kind {
        ExclusionKind::Path => &mut exclusions.paths,
        ExclusionKind::Extension => &mut exclusions.extensions,
        ExclusionKind::Process => &mut exclusions.processes,
        ExclusionKind::IpAddress => &mut exclusions.ip_addresses,
        ExclusionKind::AsrPath => &mut exclusions.asr_paths,
    }
}

fn raw_global_exclusion_slice(prefs: &RawDefenderPreferences, kind: ExclusionKind) -> Option<&[String]> {
    match kind {
        ExclusionKind::Path => prefs.exclusion_paths.as_deref(),
        ExclusionKind::Extension => prefs.exclusion_extensions.as_deref(),
        ExclusionKind::Process => prefs.exclusion_processes.as_deref(),
        ExclusionKind::IpAddress => prefs.exclusion_ip_addresses.as_deref(),
        ExclusionKind::AsrPath => prefs.asr_exclusions.as_deref(),
    }
}

fn exclusion_desired_json(desired_set: &MergedSet, remove_unlisted_on: bool) -> Value {
    let mut map = BTreeMap::new();
    map.insert("members".to_owned(), merged_set_to_json(desired_set));
    map.insert("remove_unlisted".to_owned(), Value::Bool(remove_unlisted_on));
    Value::Object(map)
}

fn suppressed_removal_still_active(
    setting_key: &str,
    sup: &SuppressedRemoval,
    parsed_reg: &ParsedDefenderRegistry,
    now_utc_ms: i64,
) -> bool {
    match sup.owner {
        PolicyOwner::Mdm => {
            let product_type_still_mdm = sup
                .observed_managed_defender_product_type
                .is_some_and(|prev| matches!(prev, 6 | 7) && parsed_reg.managed_defender_product_type == Some(prev));
            let policy_manager_still_present =
                sup.observed_policy_manager_present && parsed_reg.mdm_policy_manager_settings.contains(setting_key);
            product_type_still_mdm || policy_manager_still_present
        }
        PolicyOwner::Unknown => within_unknown_retry_window(now_utc_ms, sup.last_write_utc_ms),
        PolicyOwner::OtherAntivirus
        | PolicyOwner::ControlledConfiguration
        | PolicyOwner::GroupPolicy
        | PolicyOwner::TamperProtection => false,
    }
}

fn find_readback_match(kind: ExclusionKind, entries: &[String], policy_text: &str) -> Option<String> {
    if let Some(exact) = entries.iter().find(|e| e.eq_ignore_ascii_case(policy_text)) {
        return Some(exact.clone());
    }
    let target_norm = normalize_exclusion_for_compare(kind, policy_text);
    entries.iter().find(|e| normalize_exclusion_for_compare(kind, e) == target_norm).cloned()
}

fn upsert_agent_added(list: &mut Vec<AgentAddedExclusion>, kind: ExclusionKind, entry: AgentAddedExclusion) {
    let policy_norm = normalize_exclusion_for_compare(kind, &entry.policy_text);
    let readback_norm = normalize_exclusion_for_compare(kind, &entry.readback_text);
    if let Some(existing) = list.iter_mut().find(|item| {
        normalize_exclusion_for_compare(kind, &item.policy_text) == policy_norm
            || normalize_exclusion_for_compare(kind, &item.readback_text) == readback_norm
    }) {
        *existing = entry;
    } else {
        list.push(entry);
    }
}

fn remove_agent_added(list: &mut Vec<AgentAddedExclusion>, kind: ExclusionKind, tracked: &AgentAddedExclusion) {
    let policy_norm = normalize_exclusion_for_compare(kind, &tracked.policy_text);
    list.retain(|item| {
        !(item.readback_text.eq_ignore_ascii_case(&tracked.readback_text)
            && normalize_exclusion_for_compare(kind, &item.policy_text) == policy_norm)
    });
}

fn prune_stale_tracking(
    setting_key: &str,
    kind: ExclusionKind,
    desired_set: &MergedSet,
    current_entries: &[String],
    agent_added: &mut Vec<AgentAddedExclusion>,
    suppressed_removals: &mut BTreeMap<String, BTreeMap<String, SuppressedRemoval>>,
) {
    let desired_norm: BTreeSet<String> =
        desired_set.members.iter().map(|m| normalize_exclusion_for_compare(kind, &m.value)).collect();
    let actual_norm: BTreeSet<String> =
        current_entries.iter().map(|e| normalize_exclusion_for_compare(kind, e)).collect();

    // Remove stale `DF-63` records that have already left both the policy and the machine.
    agent_added.retain(|item| {
        let p_norm = normalize_exclusion_for_compare(kind, &item.policy_text);
        let r_norm = normalize_exclusion_for_compare(kind, &item.readback_text);
        desired_norm.contains(&p_norm) || actual_norm.contains(&r_norm)
    });

    // Clear `DF-59` failed-removal suppressions once the entry actually leaves the machine.
    if let Some(map) = suppressed_removals.get_mut(setting_key) {
        map.retain(|norm, _| actual_norm.contains(norm));
        if map.is_empty() {
            suppressed_removals.remove(setting_key);
        }
    }
}

fn handle_family3_failure(
    backend: &dyn DefenderBackend,
    snapshot: &mut DefenderObservationSnapshot,
    parsed_reg: &ParsedDefenderRegistry,
    setting_key: &str,
    error_msg: String,
    accum: &mut Family3Accum<'_>,
) -> bool {
    *accum.consecutive_failures = accum.consecutive_failures.saturating_add(1);
    accum.write_errors.push((setting_key.to_owned(), error_msg));
    if *accum.consecutive_failures >= CONSECUTIVE_FAILURE_ABORT_LIMIT {
        if check_defender_inactive_after_failures(backend, snapshot, parsed_reg) {
            *accum.aborted_defender_inactive = true;
            return true;
        }
        *accum.consecutive_failures = 0;
    }
    false
}

#[expect(clippy::too_many_arguments, reason = "explicit per-set Family 3 enforcement inputs without hidden state")]
fn enforce_global_exclusion_set(
    backend: &mut dyn DefenderBackend,
    setting_key: &str,
    kind: ExclusionKind,
    desired_set: &MergedSet,
    initial_obs: &ObservedSet,
    set_diff: &SetDiff,
    remove_unlisted_on: bool,
    parsed_reg: &ParsedDefenderRegistry,
    flapping_set: &BTreeSet<String>,
    now_utc_ms: i64,
    snapshot: &mut DefenderObservationSnapshot,
    state: &mut DefenderEnforcementState,
    accum: &mut Family3Accum<'_>,
) {
    if let ObservedSet::Values(entries) = initial_obs {
        prune_stale_tracking(
            setting_key,
            kind,
            desired_set,
            entries,
            agent_added_mut(&mut state.agent_added_exclusions, kind),
            &mut state.suppressed_removals,
        );
    }

    if !set_diff.needs_write() {
        if set_diff.state == ComplianceState::Compliant {
            state.suppressed.remove(setting_key);
        } else if set_diff.state == ComplianceState::ManagedElsewhere {
            if matches!(
                set_diff.detail,
                ComplianceDetail::ManagedElsewhere(PolicyOwner::GroupPolicy | PolicyOwner::ControlledConfiguration)
            ) {
                state.suppressed.remove(setting_key);
            } else if flapping_set.contains(setting_key) {
                accum.settings_suppressed_no_write.push(setting_key.to_owned());
            }
        }
        return;
    }

    let ObservedSet::Values(initial_entries) = initial_obs else {
        return;
    };

    let (current_tp, current_platform) = match &snapshot.status {
        Ok(st) => (st.is_tamper_protected, st.product_version.clone()),
        Err(_) => (None, None),
    };
    let desired_json = exclusion_desired_json(desired_set, remove_unlisted_on);

    // Filter `to_remove_unlisted` against active `DF-59` per-entry failed-removal suppressions.
    let mut active_remove_unlisted = Vec::new();
    let mut suppressed_unlisted_owner: Option<PolicyOwner> = None;
    for entry in &set_diff.to_remove_unlisted {
        let norm = normalize_exclusion_for_compare(kind, entry);
        let active_owner = state.suppressed_removals.get(setting_key).and_then(|m| m.get(&norm)).and_then(|sup| {
            suppressed_removal_still_active(setting_key, sup, parsed_reg, now_utc_ms).then_some(sup.owner)
        });
        if let Some(owner) = active_owner {
            accum.suppressed_unlisted_owners.insert((setting_key.to_owned(), norm), owner);
            suppressed_unlisted_owner.get_or_insert(owner);
        } else {
            if let Some(m) = state.suppressed_removals.get_mut(setting_key) {
                m.remove(&norm);
                if m.is_empty() {
                    state.suppressed_removals.remove(setting_key);
                }
            }
            active_remove_unlisted.push(entry.clone());
        }
    }

    if set_diff.to_add.is_empty() && set_diff.to_remove_own.is_empty() && active_remove_unlisted.is_empty() {
        if let Some(owner) = suppressed_unlisted_owner {
            accum.managed_elsewhere_overrides.insert(setting_key.to_owned(), owner);
            accum.settings_suppressed_no_write.push(setting_key.to_owned());
        }
        return;
    }

    // Check setting-level `DF-41` suppression for `to_add` / `to_remove_own`.
    if let Some(sup) = state.suppressed.get(setting_key) {
        if suppression_still_active(
            setting_key,
            sup,
            &desired_json,
            current_tp,
            current_platform.as_deref(),
            parsed_reg,
            now_utc_ms,
        ) {
            accum.managed_elsewhere_overrides.insert(setting_key.to_owned(), sup.owner);
            accum.settings_suppressed_no_write.push(setting_key.to_owned());
            return;
        }
        state.suppressed.remove(setting_key);
    }

    let pre_repair_actual = observed_set_to_json(initial_obs);
    let mut current_entries = initial_entries.clone();
    let mut set_repaired = false;
    let mut set_failed_owner: Option<PolicyOwner> = None;
    let mut set_became_hidden = false;
    let mut set_had_error = false;
    let mut was_cut_off = false;

    // Step A: `Add` missing policy-allowed exclusions (`DF-33`, `DF-63`).
    if !set_diff.to_add.is_empty() {
        *accum.writes_attempted = accum.writes_attempted.saturating_add(1);
        state.last_write_utc_ms.insert(setting_key.to_owned(), now_utc_ms);
        let add_cmd = DefenderExclusionWrite::AddGlobal { kind, entries: set_diff.to_add.clone() };
        match backend.write_defender_exclusion(&add_cmd) {
            Err(err) => {
                set_had_error = true;
                if handle_family3_failure(backend, snapshot, parsed_reg, setting_key, err.to_string(), accum) {
                    return;
                }
            }
            Ok(()) => {
                *accum.consecutive_failures = 0;
                match backend.read_defender_preferences() {
                    Err(err) => {
                        set_had_error = true;
                        accum.mark_readback_error(setting_key);
                        if handle_family3_failure(
                            backend,
                            snapshot,
                            parsed_reg,
                            setting_key,
                            format!("read-back failed: {err}"),
                            accum,
                        ) {
                            return;
                        }
                    }
                    Ok(fresh_prefs) => {
                        *accum.consecutive_failures = 0;
                        snapshot.preferences = Ok(fresh_prefs.clone());
                        match decode_exclusion_set(
                            raw_global_exclusion_slice(&fresh_prefs, kind),
                            parsed_reg.hide_exclusions_from_local_admins,
                            None,
                        ) {
                            ObservedSet::Hidden => {
                                set_became_hidden = true;
                            }
                            ObservedSet::ReadError(err) => {
                                set_had_error = true;
                                accum.mark_readback_error(setting_key);
                                accum.write_errors.push((setting_key.to_owned(), format!("read-back failed: {err}")));
                            }
                            ObservedSet::Values(fresh_entries) => {
                                current_entries = fresh_entries;
                                let mut any_missing = false;
                                for policy_text in &set_diff.to_add {
                                    if let Some(rb_text) = find_readback_match(kind, &current_entries, policy_text) {
                                        upsert_agent_added(
                                            agent_added_mut(&mut state.agent_added_exclusions, kind),
                                            kind,
                                            AgentAddedExclusion {
                                                policy_text: policy_text.clone(),
                                                readback_text: rb_text,
                                            },
                                        );
                                        set_repaired = true;
                                    } else {
                                        any_missing = true;
                                    }
                                }
                                if any_missing {
                                    let owner = classify_post_write_owner(setting_key, current_tp, parsed_reg);
                                    state.suppressed.insert(
                                        setting_key.to_owned(),
                                        SuppressedSetting {
                                            owner,
                                            desired_value: desired_json.clone(),
                                            observed_tamper_protected: current_tp,
                                            observed_platform_version: current_platform.clone(),
                                            observed_managed_defender_product_type: parsed_reg
                                                .managed_defender_product_type,
                                            observed_policy_manager_present: parsed_reg
                                                .mdm_policy_manager_settings
                                                .contains(setting_key),
                                            last_write_utc_ms: now_utc_ms,
                                        },
                                    );
                                    set_failed_owner = Some(owner);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Snapshot surviving extensions BEFORE any `Remove` to protect against `P2.2a` Item 7's leading-dot
    // insensitive `ExclusionExtension` `Remove` behavior (where `Remove(".ext")` removes both `.ext` and `ext`).
    let preserved_extensions: Vec<String> = if kind == ExclusionKind::Extension
        && (!set_diff.to_remove_own.is_empty() || !active_remove_unlisted.is_empty())
    {
        current_entries
            .iter()
            .filter(|entry| {
                !set_diff.to_remove_own.iter().any(|t| t.readback_text.eq_ignore_ascii_case(entry))
                    && !active_remove_unlisted.iter().any(|u| u.eq_ignore_ascii_case(entry))
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };

    // Step B1: `Remove` OwnRMM-tracked entries that left the policy (`DF-63`), using exact `readback_text`.
    was_cut_off = was_cut_off || (!set_diff.to_remove_own.is_empty() && accum.is_over(setting_key));
    if !set_became_hidden && !was_cut_off && !set_diff.to_remove_own.is_empty() {
        let remove_texts: Vec<String> = set_diff.to_remove_own.iter().map(|t| t.readback_text.clone()).collect();
        *accum.writes_attempted = accum.writes_attempted.saturating_add(1);
        state.last_write_utc_ms.insert(setting_key.to_owned(), now_utc_ms);
        let rem_cmd = DefenderExclusionWrite::RemoveGlobal { kind, entries: remove_texts };
        match backend.write_defender_exclusion(&rem_cmd) {
            Err(err) => {
                set_had_error = true;
                if handle_family3_failure(backend, snapshot, parsed_reg, setting_key, err.to_string(), accum) {
                    return;
                }
            }
            Ok(()) => {
                *accum.consecutive_failures = 0;
                match backend.read_defender_preferences() {
                    Err(err) => {
                        set_had_error = true;
                        accum.mark_readback_error(setting_key);
                        if handle_family3_failure(
                            backend,
                            snapshot,
                            parsed_reg,
                            setting_key,
                            format!("read-back failed: {err}"),
                            accum,
                        ) {
                            return;
                        }
                    }
                    Ok(fresh_prefs) => {
                        *accum.consecutive_failures = 0;
                        snapshot.preferences = Ok(fresh_prefs.clone());
                        match decode_exclusion_set(
                            raw_global_exclusion_slice(&fresh_prefs, kind),
                            parsed_reg.hide_exclusions_from_local_admins,
                            None,
                        ) {
                            ObservedSet::Hidden => {
                                set_became_hidden = true;
                            }
                            ObservedSet::ReadError(err) => {
                                set_had_error = true;
                                accum.mark_readback_error(setting_key);
                                accum.write_errors.push((setting_key.to_owned(), format!("read-back failed: {err}")));
                            }
                            ObservedSet::Values(fresh_entries) => {
                                current_entries = fresh_entries;
                                let mut any_stuck = false;
                                for tracked in &set_diff.to_remove_own {
                                    let still_present =
                                        current_entries.iter().any(|e| e.eq_ignore_ascii_case(&tracked.readback_text));
                                    if !still_present {
                                        remove_agent_added(
                                            agent_added_mut(&mut state.agent_added_exclusions, kind),
                                            kind,
                                            tracked,
                                        );
                                        set_repaired = true;
                                    } else {
                                        any_stuck = true;
                                    }
                                }
                                if any_stuck {
                                    let owner = classify_post_write_owner(setting_key, current_tp, parsed_reg);
                                    state.suppressed.insert(
                                        setting_key.to_owned(),
                                        SuppressedSetting {
                                            owner,
                                            desired_value: desired_json.clone(),
                                            observed_tamper_protected: current_tp,
                                            observed_platform_version: current_platform.clone(),
                                            observed_managed_defender_product_type: parsed_reg
                                                .managed_defender_product_type,
                                            observed_policy_manager_present: parsed_reg
                                                .mdm_policy_manager_settings
                                                .contains(setting_key),
                                            last_write_utc_ms: now_utc_ms,
                                        },
                                    );
                                    set_failed_owner = Some(owner);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Step B2: `Remove` unlisted non-GPO entries when `remove_unlisted_exclusions = on` (`DF-34`, `DF-59`).
    was_cut_off = was_cut_off || (!active_remove_unlisted.is_empty() && accum.is_over(setting_key));
    if !set_became_hidden && !was_cut_off && !active_remove_unlisted.is_empty() {
        *accum.writes_attempted = accum.writes_attempted.saturating_add(1);
        state.last_write_utc_ms.insert(setting_key.to_owned(), now_utc_ms);
        let rem_cmd = DefenderExclusionWrite::RemoveGlobal { kind, entries: active_remove_unlisted.clone() };
        match backend.write_defender_exclusion(&rem_cmd) {
            Err(err) => {
                set_had_error = true;
                if handle_family3_failure(backend, snapshot, parsed_reg, setting_key, err.to_string(), accum) {
                    return;
                }
            }
            Ok(()) => {
                *accum.consecutive_failures = 0;
                match backend.read_defender_preferences() {
                    Err(err) => {
                        set_had_error = true;
                        accum.mark_readback_error(setting_key);
                        if handle_family3_failure(
                            backend,
                            snapshot,
                            parsed_reg,
                            setting_key,
                            format!("read-back failed: {err}"),
                            accum,
                        ) {
                            return;
                        }
                    }
                    Ok(fresh_prefs) => {
                        *accum.consecutive_failures = 0;
                        snapshot.preferences = Ok(fresh_prefs.clone());
                        match decode_exclusion_set(
                            raw_global_exclusion_slice(&fresh_prefs, kind),
                            parsed_reg.hide_exclusions_from_local_admins,
                            None,
                        ) {
                            ObservedSet::Hidden => {
                                set_became_hidden = true;
                            }
                            ObservedSet::ReadError(err) => {
                                set_had_error = true;
                                accum.mark_readback_error(setting_key);
                                accum.write_errors.push((setting_key.to_owned(), format!("read-back failed: {err}")));
                            }
                            ObservedSet::Values(fresh_entries) => {
                                current_entries = fresh_entries;
                                for unlisted_text in &active_remove_unlisted {
                                    let still_present =
                                        current_entries.iter().any(|e| e.eq_ignore_ascii_case(unlisted_text));
                                    if !still_present {
                                        set_repaired = true;
                                    } else {
                                        // `DF-59`: removal did not hold -> suppress retries & report owner.
                                        let owner = classify_post_write_owner(setting_key, current_tp, parsed_reg);
                                        let norm = normalize_exclusion_for_compare(kind, unlisted_text);
                                        state.suppressed_removals.entry(setting_key.to_owned()).or_default().insert(
                                            norm.clone(),
                                            SuppressedRemoval {
                                                owner,
                                                observed_managed_defender_product_type: parsed_reg
                                                    .managed_defender_product_type,
                                                observed_policy_manager_present: parsed_reg
                                                    .mdm_policy_manager_settings
                                                    .contains(setting_key),
                                                last_write_utc_ms: now_utc_ms,
                                            },
                                        );
                                        accum.suppressed_unlisted_owners.insert((setting_key.to_owned(), norm), owner);
                                        set_failed_owner = Some(owner);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Step B3 (`P2.2a` Item 7): if `ExclusionExtension` leading-dot-insensitive `Remove` collaterally deleted
    // a surviving policy-required or independent extension (e.g. removing `.ext` deleted `ext`), restore the
    // surviving entry verbatim without tracking independent entries as agent-added.
    if kind == ExclusionKind::Extension && !set_became_hidden && !preserved_extensions.is_empty() {
        let collateral_lost: Vec<String> = preserved_extensions
            .into_iter()
            .filter(|ext| !current_entries.iter().any(|e| e.eq_ignore_ascii_case(ext)))
            .collect();
        if !collateral_lost.is_empty() {
            *accum.writes_attempted = accum.writes_attempted.saturating_add(1);
            let restore_cmd =
                DefenderExclusionWrite::AddGlobal { kind: ExclusionKind::Extension, entries: collateral_lost.clone() };
            match backend.write_defender_exclusion(&restore_cmd) {
                Err(err) => {
                    set_had_error = true;
                    if handle_family3_failure(backend, snapshot, parsed_reg, setting_key, err.to_string(), accum) {
                        return;
                    }
                }
                Ok(()) => {
                    *accum.consecutive_failures = 0;
                    match backend.read_defender_preferences() {
                        Err(err) => {
                            set_had_error = true;
                            accum.mark_readback_error(setting_key);
                            if handle_family3_failure(
                                backend,
                                snapshot,
                                parsed_reg,
                                setting_key,
                                format!("read-back failed: {err}"),
                                accum,
                            ) {
                                return;
                            }
                        }
                        Ok(fresh_prefs) => {
                            *accum.consecutive_failures = 0;
                            snapshot.preferences = Ok(fresh_prefs.clone());
                            match decode_exclusion_set(
                                raw_global_exclusion_slice(&fresh_prefs, kind),
                                parsed_reg.hide_exclusions_from_local_admins,
                                None,
                            ) {
                                ObservedSet::Hidden => {
                                    set_became_hidden = true;
                                }
                                ObservedSet::ReadError(err) => {
                                    set_had_error = true;
                                    accum.mark_readback_error(setting_key);
                                    accum
                                        .write_errors
                                        .push((setting_key.to_owned(), format!("read-back failed: {err}")));
                                }
                                ObservedSet::Values(fresh_entries) => {
                                    current_entries = fresh_entries;
                                    for restored in &collateral_lost {
                                        if !current_entries.iter().any(|e| e.eq_ignore_ascii_case(restored)) {
                                            set_had_error = true;
                                            accum.write_errors.push((
                                                setting_key.to_owned(),
                                                format!("failed to preserve sibling extension: {restored}"),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Step C: Finalize per-set reporting (`DF-53`, `DF-56`, `DF-62`, `H02-05`).
    if set_became_hidden {
        accum.readback_error_keys.remove(setting_key);
        return;
    }
    if accum.readback_error_keys.contains(setting_key) {
        accum.repaired_overrides.remove(setting_key);
        accum.managed_elsewhere_overrides.remove(setting_key);
        return;
    }
    if let Some(owner) = set_failed_owner.or(suppressed_unlisted_owner) {
        accum.managed_elsewhere_overrides.insert(setting_key.to_owned(), owner);
        if let Some(failed) = set_failed_owner {
            accum.settings_failed_readback.push((setting_key.to_owned(), failed));
        }
    } else if set_repaired && !set_had_error && !was_cut_off {
        state.suppressed.remove(setting_key);
        let _count_7d = state.record_repair(setting_key, now_utc_ms);
        if let Some(pre) = pre_repair_actual {
            accum.repaired_overrides.insert(setting_key.to_owned(), pre);
        }
        accum.settings_repaired.push(setting_key.to_owned());
    }
}

#[expect(clippy::too_many_arguments, reason = "explicit per-rule Family 3 enforcement inputs without hidden state")]
fn enforce_asr_rule_exclusion_set(
    backend: &mut dyn DefenderBackend,
    guid: &Id,
    desired_set: &MergedSet,
    initial_obs: &ObservedSet,
    set_diff: &SetDiff,
    remove_unlisted_on: bool,
    parsed_reg: &ParsedDefenderRegistry,
    flapping_set: &BTreeSet<String>,
    now_utc_ms: i64,
    snapshot: &mut DefenderObservationSnapshot,
    state: &mut DefenderEnforcementState,
    accum: &mut Family3Accum<'_>,
) {
    let setting_key = format!("asr_rule_exclusions.{guid}");
    let kind = ExclusionKind::AsrPath;

    if let ObservedSet::Values(entries) = initial_obs {
        let tracked_list = state.agent_added_asr_rule_exclusions.entry(guid.clone()).or_default();
        prune_stale_tracking(&setting_key, kind, desired_set, entries, tracked_list, &mut state.suppressed_removals);
        if tracked_list.is_empty() {
            state.agent_added_asr_rule_exclusions.remove(guid);
        }
    }

    if !set_diff.needs_write() {
        if set_diff.state == ComplianceState::Compliant {
            state.suppressed.remove(&setting_key);
        } else if set_diff.state == ComplianceState::ManagedElsewhere {
            if matches!(
                set_diff.detail,
                ComplianceDetail::ManagedElsewhere(PolicyOwner::GroupPolicy | PolicyOwner::ControlledConfiguration)
            ) {
                state.suppressed.remove(&setting_key);
            } else if flapping_set.contains(&setting_key) {
                accum.settings_suppressed_no_write.push(setting_key);
            }
        }
        return;
    }

    let ObservedSet::Values(_) = initial_obs else {
        return;
    };

    let (current_tp, current_platform) = match &snapshot.status {
        Ok(st) => (st.is_tamper_protected, st.product_version.clone()),
        Err(_) => (None, None),
    };
    let desired_json = exclusion_desired_json(desired_set, remove_unlisted_on);

    // Filter `to_remove_unlisted` against active `DF-59` failed-removal suppressions.
    let mut active_remove_unlisted = Vec::new();
    let mut suppressed_unlisted_owner: Option<PolicyOwner> = None;
    for entry in &set_diff.to_remove_unlisted {
        let norm = normalize_exclusion_for_compare(kind, entry);
        let active_owner = state.suppressed_removals.get(&setting_key).and_then(|m| m.get(&norm)).and_then(|sup| {
            suppressed_removal_still_active(&setting_key, sup, parsed_reg, now_utc_ms).then_some(sup.owner)
        });
        if let Some(owner) = active_owner {
            accum.suppressed_unlisted_owners.insert((setting_key.clone(), norm), owner);
            suppressed_unlisted_owner.get_or_insert(owner);
        } else {
            if let Some(m) = state.suppressed_removals.get_mut(&setting_key) {
                m.remove(&norm);
                if m.is_empty() {
                    state.suppressed_removals.remove(&setting_key);
                }
            }
            active_remove_unlisted.push(entry.clone());
        }
    }

    if set_diff.to_add.is_empty() && set_diff.to_remove_own.is_empty() && active_remove_unlisted.is_empty() {
        if let Some(owner) = suppressed_unlisted_owner {
            accum.managed_elsewhere_overrides.insert(setting_key.clone(), owner);
            accum.settings_suppressed_no_write.push(setting_key);
        }
        return;
    }

    if let Some(sup) = state.suppressed.get(&setting_key) {
        if suppression_still_active(
            &setting_key,
            sup,
            &desired_json,
            current_tp,
            current_platform.as_deref(),
            parsed_reg,
            now_utc_ms,
        ) {
            accum.managed_elsewhere_overrides.insert(setting_key.clone(), sup.owner);
            accum.settings_suppressed_no_write.push(setting_key);
            return;
        }
        state.suppressed.remove(&setting_key);
    }

    let pre_repair_actual = observed_set_to_json(initial_obs);
    let mut set_repaired = false;
    let mut set_failed_owner: Option<PolicyOwner> = None;
    let mut set_became_hidden = false;
    let mut set_had_error = false;
    let mut was_cut_off = false;

    let read_rule_entries = |fresh_prefs: &RawDefenderPreferences| -> ObservedSet {
        let decoded = decode_asr_rule_exclusions(
            fresh_prefs.asr_rule_exclusion_ids.as_deref(),
            fresh_prefs.asr_rule_exclusions.as_deref(),
            parsed_reg.hide_exclusions_from_local_admins,
            None,
        );
        decoded.get(guid).cloned().unwrap_or_else(|| ObservedSet::Values(Vec::new()))
    };

    // Step A: `Add` missing per-rule ASR exclusions one path at a time (`Q-28`, `Q-105`, §11 item 8).
    for policy_text in &set_diff.to_add {
        was_cut_off = was_cut_off || accum.is_over(&setting_key);
        if set_became_hidden || was_cut_off {
            break;
        }
        *accum.writes_attempted = accum.writes_attempted.saturating_add(1);
        state.last_write_utc_ms.insert(setting_key.clone(), now_utc_ms);
        let cmd = DefenderExclusionWrite::AddAsrRule { rule_id: guid.clone(), entry: policy_text.clone() };
        match backend.write_defender_exclusion(&cmd) {
            Err(err) => {
                set_had_error = true;
                if handle_family3_failure(backend, snapshot, parsed_reg, &setting_key, err.to_string(), accum) {
                    return;
                }
            }
            Ok(()) => {
                *accum.consecutive_failures = 0;
                match backend.read_defender_preferences() {
                    Err(err) => {
                        set_had_error = true;
                        accum.mark_readback_error(&setting_key);
                        if handle_family3_failure(
                            backend,
                            snapshot,
                            parsed_reg,
                            &setting_key,
                            format!("read-back failed: {err}"),
                            accum,
                        ) {
                            return;
                        }
                    }
                    Ok(fresh_prefs) => {
                        *accum.consecutive_failures = 0;
                        snapshot.preferences = Ok(fresh_prefs.clone());
                        match read_rule_entries(&fresh_prefs) {
                            ObservedSet::Hidden => {
                                set_became_hidden = true;
                            }
                            ObservedSet::ReadError(err) => {
                                set_had_error = true;
                                accum.mark_readback_error(&setting_key);
                                accum.write_errors.push((setting_key.clone(), format!("read-back failed: {err}")));
                            }
                            ObservedSet::Values(fresh_entries) => {
                                if let Some(rb_text) = find_readback_match(kind, &fresh_entries, policy_text) {
                                    let list = state.agent_added_asr_rule_exclusions.entry(guid.clone()).or_default();
                                    upsert_agent_added(
                                        list,
                                        kind,
                                        AgentAddedExclusion {
                                            policy_text: policy_text.clone(),
                                            readback_text: rb_text,
                                        },
                                    );
                                    set_repaired = true;
                                } else {
                                    let owner = classify_post_write_owner(&setting_key, current_tp, parsed_reg);
                                    state.suppressed.insert(
                                        setting_key.clone(),
                                        SuppressedSetting {
                                            owner,
                                            desired_value: desired_json.clone(),
                                            observed_tamper_protected: current_tp,
                                            observed_platform_version: current_platform.clone(),
                                            observed_managed_defender_product_type: parsed_reg
                                                .managed_defender_product_type,
                                            observed_policy_manager_present: parsed_reg
                                                .mdm_policy_manager_settings
                                                .contains(&setting_key),
                                            last_write_utc_ms: now_utc_ms,
                                        },
                                    );
                                    set_failed_owner = Some(owner);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Step B1: `Remove` OwnRMM-tracked per-rule entries via scalar `String` `Remove(Id, Exclusions)` (`DF-63`, §11 item 8).
    for tracked in &set_diff.to_remove_own {
        was_cut_off = was_cut_off || accum.is_over(&setting_key);
        if set_became_hidden || was_cut_off {
            break;
        }
        *accum.writes_attempted = accum.writes_attempted.saturating_add(1);
        state.last_write_utc_ms.insert(setting_key.clone(), now_utc_ms);
        let cmd = DefenderExclusionWrite::RemoveAsrRule { rule_id: guid.clone(), entry: tracked.readback_text.clone() };
        match backend.write_defender_exclusion(&cmd) {
            Err(err) => {
                set_had_error = true;
                if handle_family3_failure(backend, snapshot, parsed_reg, &setting_key, err.to_string(), accum) {
                    return;
                }
            }
            Ok(()) => {
                *accum.consecutive_failures = 0;
                match backend.read_defender_preferences() {
                    Err(err) => {
                        set_had_error = true;
                        accum.mark_readback_error(&setting_key);
                        if handle_family3_failure(
                            backend,
                            snapshot,
                            parsed_reg,
                            &setting_key,
                            format!("read-back failed: {err}"),
                            accum,
                        ) {
                            return;
                        }
                    }
                    Ok(fresh_prefs) => {
                        *accum.consecutive_failures = 0;
                        snapshot.preferences = Ok(fresh_prefs.clone());
                        match read_rule_entries(&fresh_prefs) {
                            ObservedSet::Hidden => {
                                set_became_hidden = true;
                            }
                            ObservedSet::ReadError(err) => {
                                set_had_error = true;
                                accum.mark_readback_error(&setting_key);
                                accum.write_errors.push((setting_key.clone(), format!("read-back failed: {err}")));
                            }
                            ObservedSet::Values(fresh_entries) => {
                                let still_present =
                                    fresh_entries.iter().any(|e| e.eq_ignore_ascii_case(&tracked.readback_text));
                                if !still_present {
                                    if let Some(list) = state.agent_added_asr_rule_exclusions.get_mut(guid) {
                                        remove_agent_added(list, kind, tracked);
                                        if list.is_empty() {
                                            state.agent_added_asr_rule_exclusions.remove(guid);
                                        }
                                    }
                                    set_repaired = true;
                                } else {
                                    let owner = classify_post_write_owner(&setting_key, current_tp, parsed_reg);
                                    state.suppressed.insert(
                                        setting_key.clone(),
                                        SuppressedSetting {
                                            owner,
                                            desired_value: desired_json.clone(),
                                            observed_tamper_protected: current_tp,
                                            observed_platform_version: current_platform.clone(),
                                            observed_managed_defender_product_type: parsed_reg
                                                .managed_defender_product_type,
                                            observed_policy_manager_present: parsed_reg
                                                .mdm_policy_manager_settings
                                                .contains(&setting_key),
                                            last_write_utc_ms: now_utc_ms,
                                        },
                                    );
                                    set_failed_owner = Some(owner);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Step B2: `Remove` unlisted per-rule entries when `remove_unlisted_exclusions = on` (`DF-34`, `DF-59`).
    for unlisted_text in &active_remove_unlisted {
        was_cut_off = was_cut_off || accum.is_over(&setting_key);
        if set_became_hidden || was_cut_off {
            break;
        }
        *accum.writes_attempted = accum.writes_attempted.saturating_add(1);
        state.last_write_utc_ms.insert(setting_key.clone(), now_utc_ms);
        let cmd = DefenderExclusionWrite::RemoveAsrRule { rule_id: guid.clone(), entry: unlisted_text.clone() };
        match backend.write_defender_exclusion(&cmd) {
            Err(err) => {
                set_had_error = true;
                if handle_family3_failure(backend, snapshot, parsed_reg, &setting_key, err.to_string(), accum) {
                    return;
                }
            }
            Ok(()) => {
                *accum.consecutive_failures = 0;
                match backend.read_defender_preferences() {
                    Err(err) => {
                        set_had_error = true;
                        accum.mark_readback_error(&setting_key);
                        if handle_family3_failure(
                            backend,
                            snapshot,
                            parsed_reg,
                            &setting_key,
                            format!("read-back failed: {err}"),
                            accum,
                        ) {
                            return;
                        }
                    }
                    Ok(fresh_prefs) => {
                        *accum.consecutive_failures = 0;
                        snapshot.preferences = Ok(fresh_prefs.clone());
                        match read_rule_entries(&fresh_prefs) {
                            ObservedSet::Hidden => {
                                set_became_hidden = true;
                            }
                            ObservedSet::ReadError(err) => {
                                set_had_error = true;
                                accum.mark_readback_error(&setting_key);
                                accum.write_errors.push((setting_key.clone(), format!("read-back failed: {err}")));
                            }
                            ObservedSet::Values(fresh_entries) => {
                                let still_present = fresh_entries.iter().any(|e| e.eq_ignore_ascii_case(unlisted_text));
                                if !still_present {
                                    set_repaired = true;
                                } else {
                                    let owner = classify_post_write_owner(&setting_key, current_tp, parsed_reg);
                                    let norm = normalize_exclusion_for_compare(kind, unlisted_text);
                                    state.suppressed_removals.entry(setting_key.clone()).or_default().insert(
                                        norm.clone(),
                                        SuppressedRemoval {
                                            owner,
                                            observed_managed_defender_product_type: parsed_reg
                                                .managed_defender_product_type,
                                            observed_policy_manager_present: parsed_reg
                                                .mdm_policy_manager_settings
                                                .contains(&setting_key),
                                            last_write_utc_ms: now_utc_ms,
                                        },
                                    );
                                    accum.suppressed_unlisted_owners.insert((setting_key.clone(), norm), owner);
                                    set_failed_owner = Some(owner);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if set_became_hidden {
        accum.readback_error_keys.remove(&setting_key);
        return;
    }
    if accum.readback_error_keys.contains(&setting_key) {
        accum.repaired_overrides.remove(&setting_key);
        accum.managed_elsewhere_overrides.remove(&setting_key);
        return;
    }
    if let Some(owner) = set_failed_owner.or(suppressed_unlisted_owner) {
        accum.managed_elsewhere_overrides.insert(setting_key.clone(), owner);
        if let Some(failed) = set_failed_owner {
            accum.settings_failed_readback.push((setting_key, failed));
        }
    } else if set_repaired && !set_had_error && !was_cut_off {
        state.suppressed.remove(&setting_key);
        let _count_7d = state.record_repair(&setting_key, now_utc_ms);
        if let Some(pre) = pre_repair_actual {
            accum.repaired_overrides.insert(setting_key.clone(), pre);
        }
        accum.settings_repaired.push(setting_key);
    }
}

/// Re-reads Defender status after 2 consecutive failures (`DF-51`) and returns `true` if Defender is no longer
/// `Active`, updating `snapshot.status` so section 8 governs the aborted cycle report.
fn check_defender_inactive_after_failures(
    backend: &dyn DefenderBackend,
    snapshot: &mut DefenderObservationSnapshot,
    parsed_reg: &ParsedDefenderRegistry,
) -> bool {
    match backend.read_defender_status() {
        Ok(fresh_status) => {
            let mode = classify_running_mode(
                fresh_status.am_service_enabled.unwrap_or(false),
                fresh_status.am_running_mode.as_deref(),
                parsed_reg.force_defender_passive_mode,
            );
            snapshot.status = Ok(fresh_status);
            mode != DefenderRunningMode::Active
        }
        Err(err) => {
            snapshot.status = Err(err);
            true
        }
    }
}

/// Locally compiled Defender policy for lab verification (`verify-defender-family1`).
#[derive(Debug, Clone)]
pub struct LocalCompiledDefenderPolicy {
    /// Compiled Defender settings (built-in plus optional tenant-level overrides).
    pub settings: CompiledDefenderSettings,
    /// Deterministic SHA-256 of the compiled policy document.
    pub sha256: Sha256Hex,
    /// Schema version of the Defender family.
    pub schema_version: SchemaVersion,
}

/// Compiles OwnRMM's built-in Defender baseline with an optional `PR-170` tenant-level override JSON document
/// for lab verification (`verify-defender-family1`).
///
/// # Errors
///
/// Returns an error string if the JSON document fails `PR-170` validation or compilation fails.
pub fn compile_local_defender_policy(override_json: Option<&[u8]>) -> Result<LocalCompiledDefenderPolicy, String> {
    let local_device_id =
        Id::parse("00000000-0000-0000-0000-000000000001").map_err(|e| format!("local device id: {e}"))?;
    let mut layers = Vec::new();
    if let Some(raw) = override_json {
        let doc = DefenderPolicyDocument::decode(raw).map_err(|e| format!("invalid Defender policy JSON: {e}"))?;
        let tenant_id = Id::parse("00000000-0000-0000-0000-000000000010").map_err(|e| format!("tenant id: {e}"))?;
        let policy_id = Id::parse("00000000-0000-0000-0000-000000000011").map_err(|e| format!("policy id: {e}"))?;
        layers.push(DefenderLayer { source: ProvenanceSource::tenant(&tenant_id, policy_id, 1), document: doc });
    }
    let compiled = compile_defender(&DefenderCompileInput {
        device_id: local_device_id,
        builtin_version: DEFENDER_BUILTIN_VERSION,
        layers,
    })
    .map_err(|e| format!("failed to compile Defender policy: {e}"))?;
    let (schema_version, settings) = compiled
        .document
        .families
        .get(DEFENDER_FAMILY)
        .and_then(CompiledFamily::as_defender)
        .ok_or_else(|| "compiled policy missing defender family".to_owned())?;
    Ok(LocalCompiledDefenderPolicy { settings: settings.clone(), sha256: compiled.sha256, schema_version })
}

/// Portable self-check exercising Defender observation decoding, `diff_defender`, and `DF-55` enforcement
/// state canonical serialization without touching the OS.
///
/// # Errors
///
/// Returns a descriptive error string if any invariant check fails.
pub fn self_check_portable() -> Result<(), String> {
    let utc = parse_cim_datetime_utc_ms("20261220100000.000000-360", None)
        .ok_or_else(|| "CIM_DATETIME parse failed".to_owned())?;
    let expected = parse_cim_datetime_utc_ms("20261220160000.000000+000", None)
        .ok_or_else(|| "CIM_DATETIME UTC parse failed".to_owned())?;
    if utc != expected {
        return Err("CIM_DATETIME timezone offset normalization mismatch".to_owned());
    }
    let sentinel = vec![ownrmm_policy::HIDDEN_EXCLUSIONS_SENTINEL.to_owned()];
    if decode_exclusion_set(Some(&sentinel), false, None) != ObservedSet::Hidden {
        return Err("hidden exclusions sentinel did not map to ObservedSet::Hidden".to_owned());
    }
    let mut state = DefenderEnforcementState {
        last_running_mode: Some(DefenderRunningMode::Active),
        ..DefenderEnforcementState::default()
    };
    let _ = state.record_repair("pua_protection", 1_766_200_000_000);
    state.suppressed.insert(
        "realtime_protection".to_owned(),
        SuppressedSetting {
            owner: PolicyOwner::TamperProtection,
            desired_value: Value::Str("off".to_owned()),
            observed_tamper_protected: Some(true),
            observed_platform_version: Some("4.18.26110.10".to_owned()),
            observed_managed_defender_product_type: Some(0),
            observed_policy_manager_present: false,
            last_write_utc_ms: 1_766_200_000_000,
        },
    );
    let r13 = Id::parse("d1e49aac-8f56-4280-b9ba-993a6d77406c").map_err(|e| format!("rule 13 id: {e}"))?;
    state.agent_added_exclusions.paths.push(AgentAddedExclusion {
        policy_text: r"C:\OwnRMM\Tool".to_owned(),
        readback_text: r"C:\OwnRMM\Tool".to_owned(),
    });
    state.agent_added_asr_rule_exclusions.insert(
        r13.clone(),
        vec![AgentAddedExclusion {
            policy_text: r"C:\OwnRMM\PerRule.exe".to_owned(),
            readback_text: r"C:\OwnRMM\PerRule.exe".to_owned(),
        }],
    );
    state.suppressed_removals.entry("exclusion_paths".to_owned()).or_default().insert(
        r"c:\sticky\rogue".to_owned(),
        SuppressedRemoval {
            owner: PolicyOwner::Unknown,
            observed_managed_defender_product_type: Some(0),
            observed_policy_manager_present: false,
            last_write_utc_ms: 1_766_200_000_000,
        },
    );
    let encoded = state.to_canonical_bytes()?;
    let decoded = DefenderEnforcementState::from_bytes(&encoded)?;
    if decoded != state {
        return Err("DefenderEnforcementState canonical round-trip mismatch".to_owned());
    }
    let pm_keys =
        parse_policy_manager_asr_keys("56A863A9-875E-4185-98A7-B882C64B5CE5=1|d1e49aac-8f56-4280-b9ba-993a6d77406c=2");
    if pm_keys.len() != 2 || pm_keys[0] != "asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5" {
        return Err("Policy Manager ASR key parser mismatch".to_owned());
    }
    if asr_parallel_lists_aligned(Some(&["56a863a9-875e-4185-98a7-b882c64b5ce5".to_owned()]), Some(&[])) {
        return Err("ASR parallel-list mismatch must be detected".to_owned());
    }
    let decoded_per_rule = decode_asr_rule_exclusions(
        Some(&[r13.as_str().to_owned()]),
        Some(&[r"C:\A\one.exe|C:\B\two.exe".to_owned()]),
        false,
        None,
    );
    if decoded_per_rule.get(&r13)
        != Some(&ObservedSet::Values(vec![r"C:\A\one.exe".to_owned(), r"C:\B\two.exe".to_owned()]))
    {
        return Err("per-rule ASR exclusion pipe-delimited decode mismatch".to_owned());
    }
    if decode_asr_rule_exclusions(Some(&sentinel), Some(&sentinel), false, None).get(&r13) != Some(&ObservedSet::Hidden)
    {
        return Err("hidden per-rule ASR exclusion sentinel did not map to ObservedSet::Hidden".to_owned());
    }
    if asr_rule_exclusion_lists_aligned(Some(&[r13.as_str().to_owned()]), Some(&[])) {
        return Err("per-rule ASR exclusion parallel-list mismatch must be detected".to_owned());
    }
    Ok(())
}

/// Helper to encode a [`PolicyReport`] to canonical JSON text for human/lab diagnostics (`observe-defender`).
///
/// # Errors
///
/// Returns an error string if the report fails `PR-173` validation or canonical encoding.
pub fn encode_report_canonical_json(report: &PolicyReport) -> Result<String, String> {
    report.validate().map_err(|e| format!("policy.report validation failed: {e}"))?;
    let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    let bytes = framed.encode(&EffectiveLimits::BUILT_IN).map_err(|e| format!("policy.report encode failed: {e}"))?;
    let val = json::parse(&bytes, FRAME_BYTES_TO_SERVER).map_err(|e| format!("policy.report parse failed: {e}"))?;
    let canonical = json::to_canonical(&val);
    String::from_utf8(canonical).map_err(|e| format!("utf8: {e}"))
}
