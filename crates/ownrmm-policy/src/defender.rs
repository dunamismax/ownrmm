//! Defender policy compilation (`docs/spec/multi-tenancy.md`, MT-49 to MT-62, MT-85;
//! `docs/spec/protocol.md`, PR-92 to PR-96, PR-168 to PR-172; `docs/spec/defender-baseline.md`,
//! sections 4 to 6 and DF-61).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::PolicySet;
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::POLICY_BYTES;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CLOUD_EXTENDED_TIMEOUT_BUILTIN_S, CloudBlockLevel, CompiledDefenderSettings,
    CompiledFamily, CompiledPolicyDocument, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0,
    DRIFT_INTERVAL_BUILTIN_MINUTES, DefenderPolicyDocument, MAX_EFFECTIVE_EXCLUSIONS, POLICY_DOCUMENT_FORMAT_V1,
    PolicyLevel, PolicySource, ProtectionMode, ProvenanceSource, SIGNATURE_MAX_AGE_BUILTIN_HOURS, SampleSubmission,
    ScalarOverride, ServerPrimaryAntivirus, SetOverride, Toggle,
};

use crate::CompileError;
use crate::fold::{FoldMode, SetGrowth, fold_choice, fold_graded, fold_map_graded, fold_map_set, fold_set};

/// One assigned Defender policy layer at a specific cascade level (`MT-50` to `MT-52`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderLayer {
    /// Cascade level, target, optional tag priority, policy ID and version.
    pub source: ProvenanceSource,
    /// The source policy document (`PR-170`).
    pub document: DefenderPolicyDocument,
}

impl DefenderLayer {
    /// Builds a `global` policy layer.
    #[must_use]
    pub const fn global(policy_id: Id, policy_version: u64, document: DefenderPolicyDocument) -> Self {
        Self { source: ProvenanceSource::global(policy_id, policy_version), document }
    }

    /// Builds a `tenant` policy layer.
    #[must_use]
    pub fn tenant(tenant_id: &Id, policy_id: Id, policy_version: u64, document: DefenderPolicyDocument) -> Self {
        Self { source: ProvenanceSource::tenant(tenant_id, policy_id, policy_version), document }
    }

    /// Builds a `site` policy layer.
    #[must_use]
    pub fn site(site_id: &Id, policy_id: Id, policy_version: u64, document: DefenderPolicyDocument) -> Self {
        Self { source: ProvenanceSource::site(site_id, policy_id, policy_version), document }
    }

    /// Builds a `ring` policy layer.
    #[must_use]
    pub fn ring(ring: DeviceRing, policy_id: Id, policy_version: u64, document: DefenderPolicyDocument) -> Self {
        Self { source: ProvenanceSource::ring(ring, policy_id, policy_version), document }
    }

    /// Builds a `tag` policy layer with its unique tenant tag priority (`MT-52`).
    #[must_use]
    pub fn tag(
        tag_id: &Id,
        tag_priority: i32,
        policy_id: Id,
        policy_version: u64,
        document: DefenderPolicyDocument,
    ) -> Self {
        Self { source: ProvenanceSource::tag(tag_id, tag_priority, policy_id, policy_version), document }
    }

    /// Builds a `device` policy layer.
    #[must_use]
    pub fn device(device_id: &Id, policy_id: Id, policy_version: u64, document: DefenderPolicyDocument) -> Self {
        Self { source: ProvenanceSource::device(device_id, policy_id, policy_version), document }
    }
}

/// Complete inputs for compiling one device's Defender policy (`MT-50` to `MT-62`, `PR-172`).
///
/// Device capabilities are deliberately excluded (`MT-59`): changing capabilities never changes the compiled
/// bytes. `layers` may be supplied in any order; the compiler validates uniqueness and sorts strictly by
/// `(level_rank, tag_priority)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderCompileInput {
    /// Target device identifier (`PR-93`, `MT-61`).
    pub device_id: Id,
    /// Built-in defaults version (`>= 1`, default [`DEFENDER_BUILTIN_VERSION`]).
    pub builtin_version: u64,
    /// Assigned policy layers applying to this device, in any order.
    pub layers: Vec<DefenderLayer>,
}

impl DefenderCompileInput {
    /// Creates an input with the current [`DEFENDER_BUILTIN_VERSION`] and no assigned layers.
    #[must_use]
    pub const fn new(device_id: Id) -> Self {
        Self { device_id, builtin_version: DEFENDER_BUILTIN_VERSION, layers: Vec::new() }
    }
}

/// Result of compiling one device's effective policy (`MT-60`, `MT-61`, `PR-92`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicy {
    /// Structured effective policy document with full provenance.
    pub document: CompiledPolicyDocument,
    /// Deterministic canonical UTF-8 JSON bytes (`<= 262,144` bytes).
    pub canonical_bytes: Vec<u8>,
    /// Lowercase hex SHA-256 of `canonical_bytes`.
    pub sha256: Sha256Hex,
}

impl CompiledPolicy {
    /// Wraps this compiled policy in a `policy.set` frame with the per-device `version` counter (`PR-92`,
    /// `MT-62`).
    #[must_use]
    pub fn to_policy_set(&self, version: u64) -> PolicySet {
        PolicySet { version, sha256: self.sha256, document: Bytes(self.canonical_bytes.clone()) }
    }
}

/// Compiles the Defender family (`schema 1.0`) for one device (`PR-168` to `PR-172`, `MT-85`).
///
/// # Errors
///
/// [`CompileError`] on invalid inputs, duplicate cascade slots/priorities, set limit overflow (`> 64`), or
/// canonical document size overflow (`> 262,144` bytes).
pub fn compile_defender(input: &DefenderCompileInput) -> Result<CompiledPolicy, CompileError> {
    let supported = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major)]);
    compile_for_device(input, &supported)
}

/// Compiles a device's effective policy filtered by the family major versions the agent announced in
/// `hello.policy_schemas` (`PR-95`, `PR-168`).
///
/// If the agent did not list `defender` at major `>= 1`, `defender` is omitted from both `families` and
/// `sources` (`PR-95`), while input layers are still validated so invalid server state is never hidden.
///
/// # Errors
///
/// [`CompileError`] on invalid inputs, duplicate cascade slots/priorities, set limit overflow (`> 64`), or
/// canonical document size overflow (`> 262,144` bytes).
pub fn compile_for_device(
    input: &DefenderCompileInput,
    supported_schemas: &BTreeMap<String, u16>,
) -> Result<CompiledPolicy, CompileError> {
    let (builtin_source, ordered) = validate_and_order_layers(input)?;

    let include_defender = supported_schemas.get(DEFENDER_FAMILY).copied().unwrap_or(0) >= DEFENDER_SCHEMA_V1_0.major;

    let mut sources = Vec::new();
    let mut families = BTreeMap::new();

    if include_defender {
        sources.push(PolicySource { family: DEFENDER_FAMILY.to_owned(), provenance: builtin_source.clone() });
        for layer in &ordered {
            sources.push(PolicySource { family: DEFENDER_FAMILY.to_owned(), provenance: layer.source.clone() });
        }
        let settings = fold_defender_settings(&builtin_source, &ordered, FoldMode::EnforceLocks)?;
        families.insert(
            DEFENDER_FAMILY.to_owned(),
            CompiledFamily::Defender { schema_version: DEFENDER_SCHEMA_V1_0, settings },
        );
    }

    let document = CompiledPolicyDocument {
        format_version: POLICY_DOCUMENT_FORMAT_V1,
        device_id: input.device_id.clone(),
        sources,
        families,
    };

    let canonical_bytes =
        document.encode_canonical().map_err(|_| CompileError::DocumentTooLarge { limit: POLICY_BYTES })?;
    let sha256 = Sha256Hex::of(&canonical_bytes);

    Ok(CompiledPolicy { document, canonical_bytes, sha256 })
}

/// Folds the exact same validated Defender cascade with locks ignored (`MT-63`, `MT-96`, `PR-169` item 4).
///
/// Used by weakening detection so a weak value parked beneath an active lock is still detected. Never
/// serialized or delivered to an agent, and does not enforce effective set-size or document-size limits.
///
/// # Errors
///
/// [`CompileError`] if any input layer or provenance is invalid or duplicated.
pub fn compile_defender_unblocked(input: &DefenderCompileInput) -> Result<Box<CompiledDefenderSettings>, CompileError> {
    let (builtin_source, ordered) = validate_and_order_layers(input)?;
    fold_defender_settings(&builtin_source, &ordered, FoldMode::IgnoreLocks)
}

fn validate_and_order_layers(
    input: &DefenderCompileInput,
) -> Result<(ProvenanceSource, Vec<&DefenderLayer>), CompileError> {
    if input.builtin_version == 0 || input.builtin_version > MAX_INT as u64 {
        return Err(CompileError::InvalidBuiltinVersion);
    }
    let builtin_source = ProvenanceSource::builtin(input.builtin_version);

    let mut seen_non_tag: BTreeSet<PolicyLevel> = BTreeSet::new();
    let mut seen_tag_priorities: BTreeSet<i32> = BTreeSet::new();
    let mut seen_tag_ids: BTreeSet<&str> = BTreeSet::new();
    let mut ordered: Vec<&DefenderLayer> = Vec::with_capacity(input.layers.len());

    for layer in &input.layers {
        if layer.source.level == PolicyLevel::Builtin {
            return Err(CompileError::InvalidLayerSource(ownrmm_proto::DecodeError::Invalid));
        }
        layer.source.validate(Some(&input.device_id)).map_err(CompileError::InvalidLayerSource)?;
        layer
            .document
            .validate()
            .map_err(|error| CompileError::InvalidSourceDocument { source: layer.source.clone(), error })?;

        if layer.source.level == PolicyLevel::Tag {
            let priority = layer
                .source
                .tag_priority
                .ok_or(CompileError::InvalidLayerSource(ownrmm_proto::DecodeError::Invalid))?;
            if !seen_tag_priorities.insert(priority) {
                return Err(CompileError::DuplicateTagPriority(priority));
            }
            let tag_id = layer
                .source
                .target
                .as_deref()
                .ok_or(CompileError::InvalidLayerSource(ownrmm_proto::DecodeError::Invalid))?;
            if !seen_tag_ids.insert(tag_id) {
                return Err(CompileError::DuplicateTagId(tag_id.to_owned()));
            }
        } else if !seen_non_tag.insert(layer.source.level) {
            return Err(CompileError::DuplicateLevel(layer.source.level));
        }

        ordered.push(layer);
    }

    ordered.sort_by_key(|layer| layer.source.cascade_key());
    Ok((builtin_source, ordered))
}

fn collect_scalar<T: Copy>(
    ordered: &[&DefenderLayer],
    extract: impl Fn(&DefenderPolicyDocument) -> Option<&ScalarOverride<T>>,
) -> Vec<(ProvenanceSource, ScalarOverride<T>)> {
    ordered
        .iter()
        .filter_map(|layer| extract(&layer.document).map(|entry| (layer.source.clone(), entry.clone())))
        .collect()
}

fn collect_set<'a>(
    ordered: &[&'a DefenderLayer],
    extract: impl Fn(&'a DefenderPolicyDocument) -> Option<&'a SetOverride>,
) -> Vec<(ProvenanceSource, &'a SetOverride)> {
    ordered.iter().filter_map(|layer| extract(&layer.document).map(|entry| (layer.source.clone(), entry))).collect()
}

fn builtin_asr_rules() -> BTreeMap<Id, AsrRuleMode> {
    let mut map = BTreeMap::new();
    for rule in ASR_RULES {
        #[expect(clippy::expect_used, reason = "ASR_RULES contains 19 compile-time-constant canonical UUIDs")]
        let guid = Id::parse(rule.guid).expect("static canonical ASR GUID");
        map.insert(guid, rule.builtin_mode);
    }
    map
}

fn fold_defender_settings(
    builtin: &ProvenanceSource,
    ordered: &[&DefenderLayer],
    mode: FoldMode,
) -> Result<Box<CompiledDefenderSettings>, CompileError> {
    let asc = |a: &u64, b: &u64| a.cmp(b);
    let desc = |a: &u64, b: &u64| b.cmp(a);

    let asr_rule_layers: Vec<(ProvenanceSource, &BTreeMap<Id, ScalarOverride<AsrRuleMode>>)> =
        ordered.iter().map(|layer| (layer.source.clone(), &layer.document.asr_rules)).collect();
    let asr_excl_layers: Vec<(ProvenanceSource, &BTreeMap<Id, SetOverride>)> =
        ordered.iter().map(|layer| (layer.source.clone(), &layer.document.asr_rule_exclusions)).collect();

    Ok(Box::new(CompiledDefenderSettings {
        realtime_protection: fold_graded(
            Toggle::On,
            builtin,
            &collect_scalar(ordered, |d| d.realtime_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        behavior_monitoring: fold_graded(
            Toggle::On,
            builtin,
            &collect_scalar(ordered, |d| d.behavior_monitoring.as_ref()),
            Ord::cmp,
            mode,
        ),
        ioav_protection: fold_graded(
            Toggle::On,
            builtin,
            &collect_scalar(ordered, |d| d.ioav_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        script_scanning: fold_graded(
            Toggle::On,
            builtin,
            &collect_scalar(ordered, |d| d.script_scanning.as_ref()),
            Ord::cmp,
            mode,
        ),
        network_protection: fold_graded(
            ProtectionMode::Audit,
            builtin,
            &collect_scalar(ordered, |d| d.network_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        pua_protection: fold_graded(
            ProtectionMode::Audit,
            builtin,
            &collect_scalar(ordered, |d| d.pua_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        cloud_protection: fold_graded(
            Toggle::On,
            builtin,
            &collect_scalar(ordered, |d| d.cloud_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        block_at_first_sight: fold_graded(
            Toggle::On,
            builtin,
            &collect_scalar(ordered, |d| d.block_at_first_sight.as_ref()),
            Ord::cmp,
            mode,
        ),
        sample_submission: fold_graded(
            SampleSubmission::Safe,
            builtin,
            &collect_scalar(ordered, |d| d.sample_submission.as_ref()),
            Ord::cmp,
            mode,
        ),
        cloud_block_level: fold_graded(
            CloudBlockLevel::High,
            builtin,
            &collect_scalar(ordered, |d| d.cloud_block_level.as_ref()),
            Ord::cmp,
            mode,
        ),
        cloud_extended_timeout_s: fold_graded(
            CLOUD_EXTENDED_TIMEOUT_BUILTIN_S,
            builtin,
            &collect_scalar(ordered, |d| d.cloud_extended_timeout_s.as_ref()),
            asc,
            mode,
        ),
        asr_rules: fold_map_graded(&builtin_asr_rules(), builtin, &asr_rule_layers, Ord::cmp, mode),
        asr_exclusions: fold_set(
            &collect_set(ordered, |d| d.asr_exclusions.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "asr_exclusions",
            MAX_EFFECTIVE_EXCLUSIONS,
            mode,
        )?,
        asr_rule_exclusions: fold_map_set(
            &asr_excl_layers,
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "asr_rule_exclusions",
            MAX_EFFECTIVE_EXCLUSIONS,
            mode,
        )?,
        exclusion_paths: fold_set(
            &collect_set(ordered, |d| d.exclusion_paths.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "exclusion_paths",
            MAX_EFFECTIVE_EXCLUSIONS,
            mode,
        )?,
        exclusion_extensions: fold_set(
            &collect_set(ordered, |d| d.exclusion_extensions.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "exclusion_extensions",
            MAX_EFFECTIVE_EXCLUSIONS,
            mode,
        )?,
        exclusion_processes: fold_set(
            &collect_set(ordered, |d| d.exclusion_processes.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "exclusion_processes",
            MAX_EFFECTIVE_EXCLUSIONS,
            mode,
        )?,
        exclusion_ip_addresses: fold_set(
            &collect_set(ordered, |d| d.exclusion_ip_addresses.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "exclusion_ip_addresses",
            MAX_EFFECTIVE_EXCLUSIONS,
            mode,
        )?,
        remove_unlisted_exclusions: fold_graded(
            Toggle::Off,
            builtin,
            &collect_scalar(ordered, |d| d.remove_unlisted_exclusions.as_ref()),
            Ord::cmp,
            mode,
        ),
        server_primary_antivirus: fold_choice(
            ServerPrimaryAntivirus::Undeclared,
            builtin,
            &collect_scalar(ordered, |d| d.server_primary_antivirus.as_ref()),
            mode,
        ),
        expect_tamper_protection: fold_graded(
            Toggle::On,
            builtin,
            &collect_scalar(ordered, |d| d.expect_tamper_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        signature_max_age_hours: fold_graded(
            SIGNATURE_MAX_AGE_BUILTIN_HOURS,
            builtin,
            &collect_scalar(ordered, |d| d.signature_max_age_hours.as_ref()),
            desc,
            mode,
        ),
        drift_interval_minutes: fold_graded(
            DRIFT_INTERVAL_BUILTIN_MINUTES,
            builtin,
            &collect_scalar(ordered, |d| d.drift_interval_minutes.as_ref()),
            desc,
            mode,
        ),
        unknown_settings: BTreeMap::new(),
    }))
}

// Keep `Ordering` in use for future diff/strength helpers in `P2.1`.
const _: Ordering = Ordering::Equal;
