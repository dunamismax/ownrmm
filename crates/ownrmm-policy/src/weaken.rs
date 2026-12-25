//! Defender policy weakening detection (`docs/spec/multi-tenancy.md`, MT-63, MT-96;
//! `docs/spec/threat-model.md`, TM-20; `docs/spec/defender-baseline.md`, DF-19, DF-21, DF-22, DF-31, DF-43,
//! DF-60, DF-61; `docs/spec/protocol.md`, PR-169).
//!
//! Every operator action that can change a compiled Defender policy — editing, assigning, unassigning or
//! deleting a policy; moving a device across sites, rings or tags; changing a tag's priority or deleting a tag;
//! assigning a policy to an empty target; or editing the global policy — is judged by comparing compiled
//! before/after state both with locks applied and with locks ignored (`MT-63`, `MT-96`).
//!
//! This module is pure and depends on no capabilities (`MT-59`): weakening is decided from policy semantics
//! and provenance alone, independent of what a device currently reports in `hello.capabilities`.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::policy::{
    ASR_RULES, CompiledDefenderSettings, CompiledFamily, DEFENDER_FAMILY, DefenderPolicyDocument, MergedScalar,
    MergedSet, PolicyLevel, PolicyValue, ScalarOverride, SetOverride,
};

use crate::CompileError;
use crate::applicability::ASR_RULE_WMI_PERSISTENCE;
use crate::defender::{
    CompiledPolicy, DefenderBuiltins, DefenderCompileInput, DefenderLayer, compile_defender,
    compile_defender_unblocked, compile_defender_unblocked_with_builtins, compile_defender_with_builtins,
};

/// Synthetic device identifier used to evaluate an empty target (e.g. a tag, site, ring or tenant with zero
/// assigned devices) per `MT-63` and `MT-96`.
pub const IMAGINED_DEVICE_ID_BYTES: [u8; 16] = [0; 16];

/// Which comparison pass found a weakening (`MT-63`, `MT-96`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WeakeningPass {
    /// Normal compiled policy with active locks enforced (`FoldMode::EnforceLocks`).
    Effective,
    /// Same cascade folded with locks ignored (`FoldMode::IgnoreLocks`), catching weak values parked beneath a
    /// wider lock (`MT-63`).
    LocksIgnored,
    /// Setting-by-setting comparison of the global policy document without compiling any tenant (`MT-63`).
    GlobalDocument,
}

/// Specific reason a Defender policy change counts as a weakening (`MT-63`, `MT-96`, `DF-61`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WeakeningKind {
    /// A graded setting moved to a strictly weaker value (`MT-63`).
    ValueWeakened,
    /// A graded setting stayed at the same value while moving from `builtin` (floor) to an explicit non-`builtin`
    /// override (exact), which can lower a stronger local setting (`MT-96`, `DF-61`).
    BuiltinFloorToExplicit,
    /// A setting whose explicit override opts into wider enforcement or alert scope (`network_protection` `DF-19`,
    /// ASR rule 3 `DF-22`, `expect_tamper_protection` `DF-43`) reverted to `builtin` at an equal value (`MT-96`).
    EnforcementScopeRelaxed,
    /// `server_primary_antivirus` changed in either direction (`MT-96`, `DF-60`).
    ChoiceChanged,
    /// An exclusion set (`LargerIsWeaker`) gained one or more members (`MT-63`, `DF-31`).
    SetGainedMembers,
    /// An active lock was removed (`MT-63`).
    LockRemoved,
    /// An active lock's floor became weaker (or a locked choice changed, `MT-96`).
    LockWeakened,
    /// An active lock at the same value (or on a set) moved to a strictly narrower cascade level, exposing
    /// intermediate levels that were previously bound (`MT-96`).
    LockScopeNarrowed,
    /// An unknown setting or unknown value changed, so weakening cannot be excluded (`MT-96`).
    UnknownSettingChanged,
}

/// One detected weakening finding (`MT-63`, `MT-96`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeakeningFinding {
    /// Canonical setting path (e.g. `"network_protection"`, `"asr_rules.<guid>"`, `"exclusion_paths"`).
    pub setting: String,
    /// Which pass produced this finding.
    pub pass: WeakeningPass,
    /// Why this transition requires step-up.
    pub kind: WeakeningKind,
}

/// Result of judging whether a change weakens Defender for one device, empty target, or global policy (`MT-63`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WeakeningReport {
    /// Every weakening found across the checked pass(es). Empty iff no weakening occurred.
    pub findings: Vec<WeakeningFinding>,
}

impl WeakeningReport {
    /// Returns `true` if step-up is required (`MT-63`, `MT-96`).
    #[must_use]
    pub fn is_weakening(&self) -> bool {
        !self.findings.is_empty()
    }

    fn push(&mut self, setting: impl Into<String>, pass: WeakeningPass, kind: WeakeningKind) {
        self.findings.push(WeakeningFinding { setting: setting.into(), pass, kind });
    }
}

/// One device's weakening findings inside a multi-device fleet comparison (`MT-63`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceWeakening {
    /// Device whose effective or unblocked policy weakened.
    pub device_id: Id,
    /// Findings for that device.
    pub report: WeakeningReport,
}

/// Aggregated weakening judgement across a set of affected devices (`MT-63`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FleetWeakeningReport {
    /// Devices that experienced at least one weakening (`MT-63`: any one device weakens the change).
    pub weakened_devices: Vec<DeviceWeakening>,
}

impl FleetWeakeningReport {
    /// Returns `true` if ANY affected device weakened (`MT-63`).
    #[must_use]
    pub fn is_weakening(&self) -> bool {
        !self.weakened_devices.is_empty()
    }
}

/// Combined result of comparing `before` and `after` Defender cascades while keeping the compiled `after`
/// document and tolerating a pre-existing `MT-55`/`PR-92` overflow on `before` (`MT-96`, `MT-117`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceComparison {
    /// Compiled Defender effective hash before the change (`None` if `before` overflowed `MT-55`/`PR-92`).
    pub before_sha256: Option<Sha256Hex>,
    /// Compiled Defender effective policy after the change.
    pub after: CompiledPolicy,
    /// Weakening findings across `Effective` and `LocksIgnored` passes.
    pub report: WeakeningReport,
}

/// Judges whether changing one device's Defender cascade from `before` to `after` weakens protection (`MT-63`,
/// `MT-96`, `MT-117`), returning the compiled `after` document alongside the weakening report.
///
/// Enforces `MT-55`/`PR-92` limits strictly on `after`. If `before` overflows `SetLimitExceeded` or
/// `DocumentTooLarge` (e.g. after a global policy update pushed a tenant device past 64 exclusions) while
/// `after` compiles cleanly, fails safe to weakening (`UnknownSettingChanged` on `"*"`) so a stepped-up
/// administrator can recover instead of being permanently locked out (`MT-96`, `MT-117`).
///
/// # Errors
///
/// [`CompileError`] if `after` fails validation or exceeds `MT-55`/`PR-92` limits, or if `before` has invalid
/// source documents/layers.
pub fn compare_defender_device_with_output(
    before: &DefenderCompileInput,
    after: &DefenderCompileInput,
) -> Result<DeviceComparison, CompileError> {
    let mut builtins = DefenderBuiltins::v1();
    builtins.version = after.builtin_version;
    compare_defender_device_with_builtins(before, after, &builtins)
}

/// Variant of [`compare_defender_device_with_output`] evaluated against explicit [`DefenderBuiltins`]
/// (`MT-63`, `MT-96`, `MT-117`, `MT-121`).
///
/// # Errors
///
/// [`CompileError`] if `builtins`, `after`, or `before` fails validation or `after` exceeds `MT-55`/`PR-92`
/// limits.
pub fn compare_defender_device_with_builtins(
    before: &DefenderCompileInput,
    after: &DefenderCompileInput,
    builtins: &DefenderBuiltins,
) -> Result<DeviceComparison, CompileError> {
    let after_compiled = compile_defender_with_builtins(after, builtins)?;
    let before_compiled = match compile_defender_with_builtins(before, builtins) {
        Ok(compiled) => compiled,
        Err(CompileError::SetLimitExceeded { .. } | CompileError::DocumentTooLarge { .. }) => {
            let mut report = WeakeningReport::default();
            report.push("*", WeakeningPass::Effective, WeakeningKind::UnknownSettingChanged);
            return Ok(DeviceComparison { before_sha256: None, after: after_compiled, report });
        }
        Err(err) => return Err(err),
    };

    let before_unblocked = compile_defender_unblocked_with_builtins(before, builtins)?;
    let after_unblocked = compile_defender_unblocked_with_builtins(after, builtins)?;

    let before_locked = extract_defender_settings(&before_compiled.document);
    let after_locked = extract_defender_settings(&after_compiled.document);

    let mut report = WeakeningReport::default();
    if let (Some(b), Some(a)) = (before_locked, after_locked) {
        compare_settings_into(b, a, WeakeningPass::Effective, &mut report);
    }
    compare_settings_into(&before_unblocked, &after_unblocked, WeakeningPass::LocksIgnored, &mut report);
    Ok(DeviceComparison { before_sha256: Some(before_compiled.sha256), after: after_compiled, report })
}

/// Evaluates one target baseline on `device_id` (`IMAGINED_DEVICE_ID_BYTES` for non-device targets, or the
/// revoked device's own ID for a revoked `device` target) with `MT-55`/`PR-92` overflow recovery (`MT-117`).
///
/// # Errors
///
/// [`CompileError`] if `after_layers` fails validation or exceeds `MT-55`/`PR-92` limits, or if `before_layers`
/// has invalid source documents/layers.
pub fn compare_defender_target_with_output(
    device_id: Id,
    before_layers: Vec<DefenderLayer>,
    after_layers: Vec<DefenderLayer>,
    builtin_version: u64,
) -> Result<DeviceComparison, CompileError> {
    let mut builtins = DefenderBuiltins::v1();
    builtins.version = builtin_version;
    compare_defender_target_with_builtins(device_id, before_layers, after_layers, &builtins)
}

/// Variant of [`compare_defender_target_with_output`] evaluated against explicit [`DefenderBuiltins`]
/// (`MT-117`, `MT-121`).
///
/// # Errors
///
/// [`CompileError`] if `builtins`, `after_layers`, or `before_layers` fails validation or `after_layers`
/// exceeds `MT-55`/`PR-92` limits.
pub fn compare_defender_target_with_builtins(
    device_id: Id,
    before_layers: Vec<DefenderLayer>,
    after_layers: Vec<DefenderLayer>,
    builtins: &DefenderBuiltins,
) -> Result<DeviceComparison, CompileError> {
    let before =
        DefenderCompileInput { device_id: device_id.clone(), builtin_version: builtins.version, layers: before_layers };
    let after = DefenderCompileInput { device_id, builtin_version: builtins.version, layers: after_layers };
    compare_defender_device_with_builtins(&before, &after, builtins)
}

/// Judges whether changing one device's Defender cascade from `before` to `after` weakens protection (`MT-63`,
/// `MT-96`, `TM-20`, `DF-61`).
///
/// Evaluates the cascade TWICE: once with active locks applied ([`WeakeningPass::Effective`]) and once with
/// locks ignored ([`WeakeningPass::LocksIgnored`]), so a weak value or exclusion parked beneath a lock is still
/// detected.
///
/// # Errors
///
/// [`CompileError`] if either `before` or `after` fails policy validation or exceeds effective set/document
/// limits under [`compile_defender`].
pub fn compare_defender_device(
    before: &DefenderCompileInput,
    after: &DefenderCompileInput,
) -> Result<WeakeningReport, CompileError> {
    let before_compiled = compile_defender(before)?;
    let after_compiled = compile_defender(after)?;

    let before_unblocked = compile_defender_unblocked(before)?;
    let after_unblocked = compile_defender_unblocked(after)?;

    let before_locked = extract_defender_settings(&before_compiled.document);
    let after_locked = extract_defender_settings(&after_compiled.document);

    let mut report = WeakeningReport::default();
    if let (Some(b), Some(a)) = (before_locked, after_locked) {
        compare_settings_into(b, a, WeakeningPass::Effective, &mut report);
    }
    compare_settings_into(&before_unblocked, &after_unblocked, WeakeningPass::LocksIgnored, &mut report);
    Ok(report)
}

/// Judges a change across all affected devices (`MT-63`: a change that weakens any one device is a weakening,
/// whatever it does to others).
///
/// # Errors
///
/// [`CompileError`] if any device's `before` or `after` cascade is invalid or exceeds limits.
pub fn compare_defender_fleet(
    devices: &[(DefenderCompileInput, DefenderCompileInput)],
) -> Result<FleetWeakeningReport, CompileError> {
    let mut weakened_devices = Vec::new();
    for (before, after) in devices {
        let report = compare_defender_device(before, after)?;
        if report.is_weakening() {
            weakened_devices.push(DeviceWeakening { device_id: after.device_id.clone(), report });
        }
    }
    Ok(FleetWeakeningReport { weakened_devices })
}

/// Judges a policy change on an empty target (e.g. a tag, site, ring or tenant that currently reaches zero
/// devices) by compiling one imagined device carrying `before_layers` vs `after_layers` (`MT-63`, `MT-96`).
///
/// # Errors
///
/// [`CompileError`] if any layer is invalid or exceeds effective limits.
pub fn compare_defender_empty_target(
    before_layers: Vec<DefenderLayer>,
    after_layers: Vec<DefenderLayer>,
    builtin_version: u64,
) -> Result<WeakeningReport, CompileError> {
    let imagined = Id::from_bytes(IMAGINED_DEVICE_ID_BYTES);
    let before = DefenderCompileInput { device_id: imagined.clone(), builtin_version, layers: before_layers };
    let after = DefenderCompileInput { device_id: imagined, builtin_version, layers: after_layers };
    compare_defender_device(&before, &after)
}

/// Compares two already-folded [`CompiledDefenderSettings`] values directly under `pass`.
#[must_use]
pub fn compare_defender_settings(
    before: &CompiledDefenderSettings,
    after: &CompiledDefenderSettings,
    pass: WeakeningPass,
) -> WeakeningReport {
    let mut report = WeakeningReport::default();
    compare_settings_into(before, after, pass, &mut report);
    report
}

/// Judges a change to the global Defender policy setting by setting, without compiling any tenant (`MT-63`).
///
/// Errs towards asking (`MT-63`): any edit that could weaken ANY possible tenant/site/ring/tag/device cascade
/// beneath the global policy is reported as a weakening.
///
/// # Errors
///
/// [`CompileError::InvalidSourceDocument`] if `before` or `after` fails `PR-170` validation.
pub fn compare_defender_global_policy(
    before: Option<&DefenderPolicyDocument>,
    after: Option<&DefenderPolicyDocument>,
) -> Result<WeakeningReport, CompileError> {
    compare_defender_global_policy_with_builtins(before, after, &DefenderBuiltins::v1())
}

/// Variant of [`compare_defender_global_policy`] evaluated against explicit [`DefenderBuiltins`] (`MT-63`,
/// `MT-121`).
///
/// # Errors
///
/// [`CompileError::InvalidBuiltins`] / [`CompileError::InvalidBuiltinVersion`] if `builtins` is invalid, or
/// [`CompileError::InvalidSourceDocument`] if `before` or `after` fails `PR-170` validation.
pub fn compare_defender_global_policy_with_builtins(
    before: Option<&DefenderPolicyDocument>,
    after: Option<&DefenderPolicyDocument>,
    builtins: &DefenderBuiltins,
) -> Result<WeakeningReport, CompileError> {
    builtins.validate()?;
    let placeholder_source = ownrmm_proto::policy::ProvenanceSource::global(Id::from_bytes([0; 16]), 1);
    if let Some(doc) = before {
        doc.validate()
            .map_err(|error| CompileError::InvalidSourceDocument { source: placeholder_source.clone(), error })?;
    }
    if let Some(doc) = after {
        doc.validate().map_err(|error| CompileError::InvalidSourceDocument { source: placeholder_source, error })?;
    }

    let empty = DefenderPolicyDocument::default();
    let b = before.unwrap_or(&empty);
    let a = after.unwrap_or(&empty);
    let mut report = WeakeningReport::default();

    compare_global_graded(
        "realtime_protection",
        builtins.realtime_protection,
        b.realtime_protection.as_ref(),
        a.realtime_protection.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_graded(
        "behavior_monitoring",
        builtins.behavior_monitoring,
        b.behavior_monitoring.as_ref(),
        a.behavior_monitoring.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_graded(
        "ioav_protection",
        builtins.ioav_protection,
        b.ioav_protection.as_ref(),
        a.ioav_protection.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_graded(
        "script_scanning",
        builtins.script_scanning,
        b.script_scanning.as_ref(),
        a.script_scanning.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_graded(
        "network_protection",
        builtins.network_protection,
        b.network_protection.as_ref(),
        a.network_protection.as_ref(),
        Ord::cmp,
        true, // `DF-19`: explicit opts in on Windows Server
        &mut report,
    );
    compare_global_graded(
        "pua_protection",
        builtins.pua_protection,
        b.pua_protection.as_ref(),
        a.pua_protection.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_graded(
        "cloud_protection",
        builtins.cloud_protection,
        b.cloud_protection.as_ref(),
        a.cloud_protection.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_graded(
        "block_at_first_sight",
        builtins.block_at_first_sight,
        b.block_at_first_sight.as_ref(),
        a.block_at_first_sight.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_graded(
        "sample_submission",
        builtins.sample_submission,
        b.sample_submission.as_ref(),
        a.sample_submission.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_graded(
        "cloud_block_level",
        builtins.cloud_block_level,
        b.cloud_block_level.as_ref(),
        a.cloud_block_level.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_graded(
        "cloud_extended_timeout_s",
        builtins.cloud_extended_timeout_s,
        b.cloud_extended_timeout_s.as_ref(),
        a.cloud_extended_timeout_s.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );

    for rule in ASR_RULES {
        #[expect(clippy::expect_used, reason = "ASR_RULES contains compile-time-constant canonical UUIDs")]
        let guid = Id::parse(rule.guid).expect("static canonical ASR GUID");
        let builtin_mode = builtins.asr_rules.get(&guid).copied().unwrap_or(rule.builtin_mode);
        compare_global_graded(
            &format!("asr_rules.{guid}"),
            builtin_mode,
            b.asr_rules.get(&guid),
            a.asr_rules.get(&guid),
            Ord::cmp,
            rule.guid == ASR_RULE_WMI_PERSISTENCE, // `DF-22`: explicit opts in on ConfigMgr
            &mut report,
        );
    }

    compare_global_set("asr_exclusions", b.asr_exclusions.as_ref(), a.asr_exclusions.as_ref(), &mut report);
    let mut rule_excl_keys: BTreeSet<&Id> = BTreeSet::new();
    rule_excl_keys.extend(b.asr_rule_exclusions.keys());
    rule_excl_keys.extend(a.asr_rule_exclusions.keys());
    for guid in rule_excl_keys {
        compare_global_set(
            &format!("asr_rule_exclusions.{guid}"),
            b.asr_rule_exclusions.get(guid),
            a.asr_rule_exclusions.get(guid),
            &mut report,
        );
    }
    compare_global_set("exclusion_paths", b.exclusion_paths.as_ref(), a.exclusion_paths.as_ref(), &mut report);
    compare_global_set(
        "exclusion_extensions",
        b.exclusion_extensions.as_ref(),
        a.exclusion_extensions.as_ref(),
        &mut report,
    );
    compare_global_set(
        "exclusion_processes",
        b.exclusion_processes.as_ref(),
        a.exclusion_processes.as_ref(),
        &mut report,
    );
    compare_global_set(
        "exclusion_ip_addresses",
        b.exclusion_ip_addresses.as_ref(),
        a.exclusion_ip_addresses.as_ref(),
        &mut report,
    );

    compare_global_graded(
        "remove_unlisted_exclusions",
        builtins.remove_unlisted_exclusions,
        b.remove_unlisted_exclusions.as_ref(),
        a.remove_unlisted_exclusions.as_ref(),
        Ord::cmp,
        false,
        &mut report,
    );
    compare_global_choice(
        "server_primary_antivirus",
        builtins.server_primary_antivirus,
        b.server_primary_antivirus.as_ref(),
        a.server_primary_antivirus.as_ref(),
        &mut report,
    );
    compare_global_choice(
        "enforcement_mode",
        builtins.enforcement_mode,
        b.enforcement_mode.as_ref(),
        a.enforcement_mode.as_ref(),
        &mut report,
    );
    compare_global_graded(
        "expect_tamper_protection",
        builtins.expect_tamper_protection,
        b.expect_tamper_protection.as_ref(),
        a.expect_tamper_protection.as_ref(),
        Ord::cmp,
        true, // `DF-43`: explicit opts in on Server 2019 / Windows 10 1809
        &mut report,
    );
    compare_global_graded(
        "signature_max_age_hours",
        builtins.signature_max_age_hours,
        b.signature_max_age_hours.as_ref(),
        a.signature_max_age_hours.as_ref(),
        |x, y| y.cmp(x),
        false,
        &mut report,
    );
    compare_global_graded(
        "drift_interval_minutes",
        builtins.drift_interval_minutes,
        b.drift_interval_minutes.as_ref(),
        a.drift_interval_minutes.as_ref(),
        |x, y| y.cmp(x),
        false,
        &mut report,
    );

    Ok(report)
}

fn extract_defender_settings(doc: &ownrmm_proto::policy::CompiledPolicyDocument) -> Option<&CompiledDefenderSettings> {
    doc.families.get(DEFENDER_FAMILY).and_then(CompiledFamily::as_defender).map(|(_, settings)| settings)
}

fn compare_settings_into(
    before: &CompiledDefenderSettings,
    after: &CompiledDefenderSettings,
    pass: WeakeningPass,
    report: &mut WeakeningReport,
) {
    let asc = |x: &u64, y: &u64| x.cmp(y);
    let desc = |x: &u64, y: &u64| y.cmp(x);

    compare_graded(
        "realtime_protection",
        &before.realtime_protection,
        &after.realtime_protection,
        Ord::cmp,
        false,
        pass,
        report,
    );
    compare_graded(
        "behavior_monitoring",
        &before.behavior_monitoring,
        &after.behavior_monitoring,
        Ord::cmp,
        false,
        pass,
        report,
    );
    compare_graded("ioav_protection", &before.ioav_protection, &after.ioav_protection, Ord::cmp, false, pass, report);
    compare_graded("script_scanning", &before.script_scanning, &after.script_scanning, Ord::cmp, false, pass, report);
    compare_graded(
        "network_protection",
        &before.network_protection,
        &after.network_protection,
        Ord::cmp,
        true,
        pass,
        report,
    );
    compare_graded("pua_protection", &before.pua_protection, &after.pua_protection, Ord::cmp, false, pass, report);
    compare_graded(
        "cloud_protection",
        &before.cloud_protection,
        &after.cloud_protection,
        Ord::cmp,
        false,
        pass,
        report,
    );
    compare_graded(
        "block_at_first_sight",
        &before.block_at_first_sight,
        &after.block_at_first_sight,
        Ord::cmp,
        false,
        pass,
        report,
    );
    compare_graded(
        "sample_submission",
        &before.sample_submission,
        &after.sample_submission,
        Ord::cmp,
        false,
        pass,
        report,
    );
    compare_graded(
        "cloud_block_level",
        &before.cloud_block_level,
        &after.cloud_block_level,
        Ord::cmp,
        false,
        pass,
        report,
    );
    compare_graded(
        "cloud_extended_timeout_s",
        &before.cloud_extended_timeout_s,
        &after.cloud_extended_timeout_s,
        asc,
        false,
        pass,
        report,
    );

    let mut asr_keys: BTreeSet<&Id> = BTreeSet::new();
    asr_keys.extend(before.asr_rules.keys());
    asr_keys.extend(after.asr_rules.keys());
    for guid in asr_keys {
        let name = format!("asr_rules.{guid}");
        match (before.asr_rules.get(guid), after.asr_rules.get(guid)) {
            (Some(b_rule), Some(a_rule)) => {
                compare_graded(&name, b_rule, a_rule, Ord::cmp, guid.as_str() == ASR_RULE_WMI_PERSISTENCE, pass, report)
            }
            _ => report.push(name, pass, WeakeningKind::UnknownSettingChanged),
        }
    }

    compare_weaker_set("asr_exclusions", &before.asr_exclusions, &after.asr_exclusions, pass, report);

    let empty_set = MergedSet::default();
    let mut rule_excl_keys: BTreeSet<&Id> = BTreeSet::new();
    rule_excl_keys.extend(before.asr_rule_exclusions.keys());
    rule_excl_keys.extend(after.asr_rule_exclusions.keys());
    for guid in rule_excl_keys {
        let b_set = before.asr_rule_exclusions.get(guid).unwrap_or(&empty_set);
        let a_set = after.asr_rule_exclusions.get(guid).unwrap_or(&empty_set);
        compare_weaker_set(&format!("asr_rule_exclusions.{guid}"), b_set, a_set, pass, report);
    }

    compare_weaker_set("exclusion_paths", &before.exclusion_paths, &after.exclusion_paths, pass, report);
    compare_weaker_set("exclusion_extensions", &before.exclusion_extensions, &after.exclusion_extensions, pass, report);
    compare_weaker_set("exclusion_processes", &before.exclusion_processes, &after.exclusion_processes, pass, report);
    compare_weaker_set(
        "exclusion_ip_addresses",
        &before.exclusion_ip_addresses,
        &after.exclusion_ip_addresses,
        pass,
        report,
    );

    compare_graded(
        "remove_unlisted_exclusions",
        &before.remove_unlisted_exclusions,
        &after.remove_unlisted_exclusions,
        Ord::cmp,
        false,
        pass,
        report,
    );
    compare_choice(
        "server_primary_antivirus",
        &before.server_primary_antivirus,
        &after.server_primary_antivirus,
        pass,
        report,
    );
    compare_choice("enforcement_mode", &before.enforcement_mode, &after.enforcement_mode, pass, report);
    compare_graded(
        "expect_tamper_protection",
        &before.expect_tamper_protection,
        &after.expect_tamper_protection,
        Ord::cmp,
        true,
        pass,
        report,
    );
    compare_graded(
        "signature_max_age_hours",
        &before.signature_max_age_hours,
        &after.signature_max_age_hours,
        desc,
        false,
        pass,
        report,
    );
    compare_graded(
        "drift_interval_minutes",
        &before.drift_interval_minutes,
        &after.drift_interval_minutes,
        desc,
        false,
        pass,
        report,
    );

    // Unknown minor-schema settings (`MT-96`: whenever comparison cannot exclude weakening, ask).
    let mut unknown_keys: BTreeSet<&String> = BTreeSet::new();
    unknown_keys.extend(before.unknown_settings.keys());
    unknown_keys.extend(after.unknown_settings.keys());
    for key in unknown_keys {
        if before.unknown_settings.get(key) != after.unknown_settings.get(key) {
            report.push(key.clone(), pass, WeakeningKind::UnknownSettingChanged);
        }
    }
}

fn compare_graded<T: Copy + Eq>(
    setting: &str,
    before: &MergedScalar<PolicyValue<T>>,
    after: &MergedScalar<PolicyValue<T>>,
    cmp_strength: impl Fn(&T, &T) -> Ordering,
    explicit_widens_enforcement_scope: bool,
    pass: WeakeningPass,
    report: &mut WeakeningReport,
) {
    match (&before.value, &after.value) {
        (PolicyValue::Known(bv), PolicyValue::Known(av)) => match cmp_strength(av, bv) {
            Ordering::Less => report.push(setting, pass, WeakeningKind::ValueWeakened),
            Ordering::Equal => {
                // `MT-96` & `DF-61`: moving from a `builtin` floor to an explicit equal value can lower a
                // stronger local setting.
                if before.source.level == PolicyLevel::Builtin && after.source.level != PolicyLevel::Builtin {
                    report.push(setting, pass, WeakeningKind::BuiltinFloorToExplicit);
                }
                // `MT-96` + `DF-19`/`DF-22`/`DF-43`: for settings where an explicit override opts into wider
                // enforcement/alert scope (Windows Server network protection, ConfigMgr ASR rule 3, Server
                // 2019 / Win10 1809 Tamper Protection alert), reverting explicit -> builtin at an equal value
                // relaxes enforcement scope.
                if explicit_widens_enforcement_scope
                    && before.source.level != PolicyLevel::Builtin
                    && after.source.level == PolicyLevel::Builtin
                {
                    report.push(setting, pass, WeakeningKind::EnforcementScopeRelaxed);
                }
            }
            Ordering::Greater => {}
        },
        (bv, av) if bv != av => report.push(setting, pass, WeakeningKind::UnknownSettingChanged),
        _ => {}
    }

    if pass == WeakeningPass::Effective {
        match (&before.lock, &after.lock) {
            (Some(_), None) => report.push(setting, pass, WeakeningKind::LockRemoved),
            (Some(bl), Some(al)) => match (&bl.value, &al.value) {
                (PolicyValue::Known(bv), PolicyValue::Known(av)) => match cmp_strength(av, bv) {
                    Ordering::Less => report.push(setting, pass, WeakeningKind::LockWeakened),
                    Ordering::Equal => {
                        if al.source.cascade_key() > bl.source.cascade_key() {
                            report.push(setting, pass, WeakeningKind::LockScopeNarrowed);
                        }
                    }
                    Ordering::Greater => {}
                },
                (bv, av) if bv != av => report.push(setting, pass, WeakeningKind::UnknownSettingChanged),
                _ => {
                    if al.source.cascade_key() > bl.source.cascade_key() {
                        report.push(setting, pass, WeakeningKind::LockScopeNarrowed);
                    }
                }
            },
            (None, _) => {}
        }
    }
}

fn compare_choice<T: Copy + Eq>(
    setting: &str,
    before: &MergedScalar<PolicyValue<T>>,
    after: &MergedScalar<PolicyValue<T>>,
    pass: WeakeningPass,
    report: &mut WeakeningReport,
) {
    // `MT-96`: any change of `server_primary_antivirus` asks in either direction, because each changes what is
    // enforced (`DF-60`).
    if before.value != after.value {
        report.push(setting, pass, WeakeningKind::ChoiceChanged);
    }

    if pass == WeakeningPass::Effective {
        match (&before.lock, &after.lock) {
            (Some(_), None) => report.push(setting, pass, WeakeningKind::LockRemoved),
            (Some(bl), Some(al)) => {
                if bl.value != al.value {
                    report.push(setting, pass, WeakeningKind::LockWeakened);
                } else if al.source.cascade_key() > bl.source.cascade_key() {
                    report.push(setting, pass, WeakeningKind::LockScopeNarrowed);
                }
            }
            (None, _) => {}
        }
    }
}

fn compare_weaker_set(
    setting: &str,
    before: &MergedSet,
    after: &MergedSet,
    pass: WeakeningPass,
    report: &mut WeakeningReport,
) {
    let before_members: BTreeSet<&str> = before.members.iter().map(|m| m.value.as_str()).collect();
    if after.members.iter().any(|m| !before_members.contains(m.value.as_str())) {
        report.push(setting, pass, WeakeningKind::SetGainedMembers);
    }

    if pass == WeakeningPass::Effective {
        match (&before.lock, &after.lock) {
            (Some(_), None) => report.push(setting, pass, WeakeningKind::LockRemoved),
            (Some(bl), Some(al)) if al.cascade_key() > bl.cascade_key() => {
                report.push(setting, pass, WeakeningKind::LockScopeNarrowed);
            }
            _ => {}
        }
    }
}

fn compare_global_graded<T: Copy + Eq>(
    setting: &str,
    builtin: T,
    before: Option<&ScalarOverride<T>>,
    after: Option<&ScalarOverride<T>>,
    cmp_strength: impl Fn(&T, &T) -> Ordering,
    explicit_widens_enforcement_scope: bool,
    report: &mut WeakeningReport,
) {
    let pass = WeakeningPass::GlobalDocument;
    match (before, after) {
        (None, None) => {}
        (None, Some(a)) => match cmp_strength(&a.value, &builtin) {
            Ordering::Less => report.push(setting, pass, WeakeningKind::ValueWeakened),
            Ordering::Equal => report.push(setting, pass, WeakeningKind::BuiltinFloorToExplicit),
            Ordering::Greater => {}
        },
        (Some(b), None) => {
            if b.locked {
                report.push(setting, pass, WeakeningKind::LockRemoved);
            }
            match cmp_strength(&builtin, &b.value) {
                Ordering::Less => report.push(setting, pass, WeakeningKind::ValueWeakened),
                Ordering::Equal if explicit_widens_enforcement_scope => {
                    report.push(setting, pass, WeakeningKind::EnforcementScopeRelaxed);
                }
                _ => {}
            }
        }
        (Some(b), Some(a)) => {
            if cmp_strength(&a.value, &b.value) == Ordering::Less {
                report.push(setting, pass, WeakeningKind::ValueWeakened);
            }
            if b.locked && !a.locked {
                report.push(setting, pass, WeakeningKind::LockRemoved);
            }
        }
    }
}

fn compare_global_choice<T: Copy + Eq>(
    setting: &str,
    builtin: T,
    before: Option<&ScalarOverride<T>>,
    after: Option<&ScalarOverride<T>>,
    report: &mut WeakeningReport,
) {
    let pass = WeakeningPass::GlobalDocument;
    let b_val = before.map_or(builtin, |entry| entry.value);
    let a_val = after.map_or(builtin, |entry| entry.value);
    let b_locked = before.is_some_and(|entry| entry.locked);
    let a_locked = after.is_some_and(|entry| entry.locked);
    // `MT-96`: changing a choice in either direction OR adding a global lock on a choice (which can flip
    // narrower tenants' effective choice without compiling tenants) requires step-up.
    if b_val != a_val || (!b_locked && a_locked) {
        report.push(setting, pass, WeakeningKind::ChoiceChanged);
    }
    if b_locked && !a_locked {
        report.push(setting, pass, WeakeningKind::LockRemoved);
    }
}

fn compare_global_set(
    setting: &str,
    before: Option<&SetOverride>,
    after: Option<&SetOverride>,
    report: &mut WeakeningReport,
) {
    let pass = WeakeningPass::GlobalDocument;
    let empty = BTreeSet::new();
    let b_vals = before.map_or(&empty, |s| &s.values);
    let a_vals = after.map_or(&empty, |s| &s.values);
    if a_vals.iter().any(|item| !b_vals.contains(item)) {
        report.push(setting, pass, WeakeningKind::SetGainedMembers);
    }
    let b_locked = before.is_some_and(|s| s.locked);
    let a_locked = after.is_some_and(|s| s.locked);
    if b_locked && !a_locked {
        report.push(setting, pass, WeakeningKind::LockRemoved);
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn mt_117_before_overflow_allows_stepped_up_recovery_while_after_overflow_errors() {
        let global_paths: BTreeSet<String> = (0..40).map(|i| format!(r"C:\Global\Path{i}")).collect();
        let tenant_paths_before: BTreeSet<String> = (0..30).map(|i| format!(r"C:\Tenant\Path{i}")).collect();
        let tenant_paths_after: BTreeSet<String> = (0..20).map(|i| format!(r"C:\Tenant\Path{i}")).collect();

        let global_doc = DefenderPolicyDocument {
            exclusion_paths: Some(SetOverride { values: global_paths, locked: false }),
            ..DefenderPolicyDocument::default()
        };
        let tenant_before = DefenderPolicyDocument {
            exclusion_paths: Some(SetOverride { values: tenant_paths_before, locked: false }),
            ..DefenderPolicyDocument::default()
        };
        let tenant_after = DefenderPolicyDocument {
            exclusion_paths: Some(SetOverride { values: tenant_paths_after, locked: false }),
            ..DefenderPolicyDocument::default()
        };

        let dev_id = Id::from_bytes([1; 16]);
        let tenant_id = Id::from_bytes([2; 16]);
        let before = DefenderCompileInput {
            device_id: dev_id.clone(),
            builtin_version: 1,
            layers: vec![
                DefenderLayer::global(Id::from_bytes([3; 16]), 1, global_doc.clone()),
                DefenderLayer::tenant(&tenant_id, Id::from_bytes([4; 16]), 1, tenant_before.clone()),
            ],
        };
        let after_ok = DefenderCompileInput {
            device_id: dev_id.clone(),
            builtin_version: 1,
            layers: vec![
                DefenderLayer::global(Id::from_bytes([3; 16]), 1, global_doc.clone()),
                DefenderLayer::tenant(&tenant_id, Id::from_bytes([4; 16]), 2, tenant_after),
            ],
        };

        // 40 + 30 = 70 (> 64) before, 40 + 20 = 60 (<= 64) after: succeeds and fails safe to weakening.
        let cmp = compare_defender_device_with_output(&before, &after_ok).expect("recovery succeeds");
        assert!(cmp.before_sha256.is_none());
        assert!(cmp.report.is_weakening());
        assert_eq!(
            cmp.report.findings,
            vec![WeakeningFinding {
                setting: "*".to_owned(),
                pass: WeakeningPass::Effective,
                kind: WeakeningKind::UnknownSettingChanged,
            }]
        );

        // If `after` still overflows (70 > 64), strictly refused with `SetLimitExceeded`.
        let err = compare_defender_device_with_output(&after_ok, &before).expect_err("after overflow refused");
        assert!(matches!(err, CompileError::SetLimitExceeded { setting: "exclusion_paths", count: 70, limit: 64, .. }));
    }
}
