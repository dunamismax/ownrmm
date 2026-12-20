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
    DefenderRunningMode, DeviceProfile, ExclusionsByKind, ObservedAsrRuleMode, ObservedCloudBlockLevel, ObservedSet,
    ObservedSetting, PolicySettingStatus, ScalarDiff, SetDiff, SignatureAge, UnmetDependency, classify_running_mode,
    compile_defender, compute_signature_age, diff_defender, is_hidden_exclusion_sentinel,
};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, OsInfo};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::limits::{EffectiveLimits, FRAME_BYTES_TO_SERVER};
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CLOUD_EXTENDED_TIMEOUT_MAX_S, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily,
    DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, ExclusionKind, MergedSet, PolicyValue,
    ProtectionMode, SampleSubmission, SchemaVersion, ServerPrimaryAntivirus, Toggle, UnknownPolicyValue,
};
use ownrmm_proto::policy_report::{
    AntivirusRegistrationState, DefenderReportObservation, MAX_REPORT_AV_NAME_BYTES, MAX_REPORT_META_TEXT_BYTES,
    MAX_REPORT_REGISTERED_AV, MAX_REPORT_UNLISTED_ENTRY_BYTES, MAX_REPORT_UNLISTED_PER_KIND,
    MAX_REPORT_UNMANAGED_ASR_RULES, PolicyReport, PolicySettingReport, RegisteredAntivirus, UnlistedExclusionBucket,
    UnlistedExclusionEntry, dependency_code, is_valid_defender_v1_0_setting_key,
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
}

/// Interpreted registry facts derived from [`GpoRegistrySnapshot`] (`DF-12`, `DF-36`, `DF-37`, `DF-40`,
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
    /// Exclusions present under Group Policy's exclusions registry keys (`DF-59`).
    pub group_policy_exclusions: ExclusionsByKind<String>,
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
        group_policy_exclusions,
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

const fn days_in_month(year: i32, month: u32) -> u32 {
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
const fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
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
        out.insert(id, obs);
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
            flapping_managed_elsewhere: BTreeSet::new(),
            report_id,
            sequence,
            max_frame_bytes: FRAME_BYTES_TO_SERVER,
            repaired_overrides: BTreeMap::new(),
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
    flapping_managed_elsewhere: BTreeSet<String>,
) -> DefenderActualState {
    let parsed_reg = parse_gpo_registry_snapshot(&snapshot.registry);
    let other_antivirus_active = is_other_antivirus_active(&snapshot.registered_antivirus);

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
        ctx.flapping_managed_elsewhere.clone(),
    );

    let (diff, effective_policy_sha256) = match (desired, policy_sha256) {
        (Some(compiled), Some(sha)) => (Some(diff_defender(compiled, &actual, &effective_profile)), Some(sha)),
        _ => (None, None),
    };

    let tamper_protection_alert = diff.as_ref().is_some_and(|d| d.tamper_protection_alert);
    let signature_age_alert = diff.as_ref().is_some_and(|d| d.signature_age_alert);

    let report = build_defender_policy_report(
        snapshot,
        &actual,
        desired,
        diff.as_ref(),
        effective_policy_sha256,
        schema_version,
        ctx,
    )?;

    Ok(DefenderObservationEvaluation { actual, diff, report, tamper_protection_alert, signature_age_alert })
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
    let CompiledFamily::Defender { schema_version, settings: defender_settings } = compiled
        .document
        .families
        .get(DEFENDER_FAMILY)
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
        *schema_version,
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

fn sanitize_unlisted_text(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|&c| c != '\0').collect();
    if cleaned.is_empty() {
        return None;
    }
    Some(truncate_utf8(&cleaned, MAX_REPORT_UNLISTED_ENTRY_BYTES).to_owned())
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
    let (reason, owner) = state_reason_and_owner(diff.state, &diff.detail);
    let actual = diff.actual.as_ref().and_then(|obs| observed_setting_to_json(obs, encode_actual));
    PolicySettingReport { state: diff.state, reason, owner, desired, actual, unmet_dependencies }
}

fn set_report(
    setting_key: &str,
    desired_set: &MergedSet,
    actual_set: &ObservedSet,
    diff: &SetDiff,
    repaired_overrides: &BTreeMap<String, Value>,
) -> PolicySettingReport {
    let desired = Some(merged_set_to_json(desired_set));
    if let Some(pre_repair) = repaired_overrides.get(setting_key) {
        return PolicySettingReport {
            state: ComplianceState::Repaired,
            reason: None,
            owner: None,
            desired,
            actual: Some(sanitize_json_no_nul(pre_repair.clone())),
            unmet_dependencies: Vec::new(),
        };
    }
    let (reason, owner) = state_reason_and_owner(diff.state, &diff.detail);
    let actual = if diff.state == ComplianceState::NotApplicable { None } else { observed_set_to_json(actual_set) };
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

fn build_unlisted_bucket(diff: &SetDiff) -> Option<UnlistedExclusionBucket> {
    if diff.state == ComplianceState::NotAuditable || diff.unlisted.is_empty() {
        return None;
    }
    let total_count = u64::try_from(diff.unlisted.len()).unwrap_or(MAX_INT as u64).min(MAX_INT as u64);
    let mut entries = Vec::with_capacity(diff.unlisted.len().min(MAX_REPORT_UNLISTED_PER_KIND));
    for item in diff.unlisted.iter().take(MAX_REPORT_UNLISTED_PER_KIND) {
        if let Some(val) = sanitize_unlisted_text(&item.value) {
            entries.push(UnlistedExclusionEntry { value: val, owner: item.owner });
        }
    }
    Some(UnlistedExclusionBucket { total_count, entries })
}

fn build_defender_policy_report(
    snapshot: &DefenderObservationSnapshot,
    actual: &DefenderActualState,
    desired: Option<&CompiledDefenderSettings>,
    diff: Option<&DefenderDiff>,
    policy_sha256: Option<Sha256Hex>,
    schema_version: SchemaVersion,
    ctx: &DefenderObservationContext,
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
        let pairs: [(ExclusionKind, &SetDiff); 5] = [
            (ExclusionKind::Path, &d.exclusion_paths),
            (ExclusionKind::Extension, &d.exclusion_extensions),
            (ExclusionKind::Process, &d.exclusion_processes),
            (ExclusionKind::IpAddress, &d.exclusion_ip_addresses),
            (ExclusionKind::AsrPath, &d.asr_exclusions),
        ];
        for (kind, set_diff) in pairs {
            if let Some(bucket) = build_unlisted_bucket(set_diff) {
                unlisted_exclusions.insert(kind, bucket);
            }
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
        let mut insert_setting = |key: String, entry: PolicySettingReport| {
            // `PR-174`: on schema `1.0` the server enforces the exact 1.0 setting key allowlist.
            if schema_version == DEFENDER_SCHEMA_V1_0 && !is_valid_defender_v1_0_setting_key(&key) {
                return;
            }
            settings.insert(key, entry);
        };

        insert_setting(
            "realtime_protection".to_owned(),
            scalar_report("realtime_protection", &d.realtime_protection, toggle_val, toggle_val, rep),
        );
        insert_setting(
            "behavior_monitoring".to_owned(),
            scalar_report("behavior_monitoring", &d.behavior_monitoring, toggle_val, toggle_val, rep),
        );
        insert_setting(
            "ioav_protection".to_owned(),
            scalar_report("ioav_protection", &d.ioav_protection, toggle_val, toggle_val, rep),
        );
        insert_setting(
            "script_scanning".to_owned(),
            scalar_report("script_scanning", &d.script_scanning, toggle_val, toggle_val, rep),
        );
        insert_setting(
            "network_protection".to_owned(),
            scalar_report("network_protection", &d.network_protection, protection_mode_val, protection_mode_val, rep),
        );
        insert_setting(
            "pua_protection".to_owned(),
            scalar_report("pua_protection", &d.pua_protection, protection_mode_val, protection_mode_val, rep),
        );
        insert_setting(
            "cloud_protection".to_owned(),
            scalar_report("cloud_protection", &d.cloud_protection, toggle_val, toggle_val, rep),
        );
        insert_setting(
            "block_at_first_sight".to_owned(),
            scalar_report("block_at_first_sight", &d.block_at_first_sight, toggle_val, toggle_val, rep),
        );
        insert_setting(
            "sample_submission".to_owned(),
            scalar_report("sample_submission", &d.sample_submission, sample_submission_val, sample_submission_val, rep),
        );
        insert_setting(
            "cloud_block_level".to_owned(),
            scalar_report("cloud_block_level", &d.cloud_block_level, cloud_block_val, observed_cloud_block_val, rep),
        );
        insert_setting(
            "cloud_extended_timeout_s".to_owned(),
            scalar_report("cloud_extended_timeout_s", &d.cloud_extended_timeout_s, u64_val, u64_val, rep),
        );

        for (guid, rule_diff) in &d.asr_rules {
            let key = format!("asr_rules.{guid}");
            let entry = scalar_report(&key, rule_diff, asr_mode_val, observed_asr_mode_val, rep);
            insert_setting(key, entry);
        }

        insert_setting(
            "asr_exclusions".to_owned(),
            set_report("asr_exclusions", &desired_cfg.asr_exclusions, &actual.asr_exclusions, &d.asr_exclusions, rep),
        );
        for (guid, rule_set_diff) in &d.asr_rule_exclusions {
            let key = format!("asr_rule_exclusions.{guid}");
            if let Some(desired_set) = desired_cfg.asr_rule_exclusions.get(guid) {
                let entry = set_report(&key, desired_set, &ObservedSet::Values(Vec::new()), rule_set_diff, rep);
                insert_setting(key, entry);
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
        settings,
        defender: Some(defender_obs),
    };

    enforce_report_frame_budget(&mut report, ctx.max_frame_bytes.min(FRAME_BYTES_TO_SERVER));
    report.validate().map_err(|e| format!("assembled policy.report failed PR-173 validation: {e}"))?;
    Ok(report)
}

/// Ensures the encoded `policy.report` frame stays within `max_frame_bytes` (`PR-140`, `PR-173`, `DF-62`).
///
/// When large unlisted exclusion arrays across several kinds would exceed the frame budget, pops sampled
/// `entries` from the largest buckets while preserving each bucket's exact `total_count`.
fn enforce_report_frame_budget(report: &mut PolicyReport, max_frame_bytes: usize) {
    // Reserve 512 bytes of headroom for the surrounding `Framed<AgentFrame>` envelope (`t`, `seq`).
    let payload_budget = max_frame_bytes.saturating_sub(512);
    loop {
        let Some(encoded_len) = estimate_report_bytes(report) else {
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
        let exclusion_keys = [
            "exclusion_paths",
            "exclusion_extensions",
            "exclusion_processes",
            "exclusion_ip_addresses",
            "asr_exclusions",
        ];
        let largest_setting = exclusion_keys
            .into_iter()
            .filter_map(|key| {
                let actual = report.settings.get(key)?.actual.as_ref()?;
                Some((key, json::to_canonical(actual).len()))
            })
            .max_by_key(|(_, len)| *len)
            .map(|(key, _)| key);
        if let Some(key) = largest_setting
            && let Some(setting) = report.settings.get_mut(key)
        {
            setting.actual = None;
            continue;
        }
        return;
    }
}

fn estimate_report_bytes(report: &PolicyReport) -> Option<usize> {
    let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    match framed.encode(&EffectiveLimits::BUILT_IN) {
        Ok(encoded) => Some(encoded.len()),
        // When the untrimmed frame already exceeds `FRAME_BYTES_TO_SERVER`, return `usize::MAX` so the
        // budget loop trims entries until encoding succeeds inside `max_frame_bytes`.
        Err(ownrmm_proto::error::EncodeError(ownrmm_proto::DecodeError::TooLarge)) => Some(usize::MAX),
        Err(_) => None,
    }
}

/// Portable self-check exercising Defender observation decoding and `diff_defender` without touching the OS.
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
