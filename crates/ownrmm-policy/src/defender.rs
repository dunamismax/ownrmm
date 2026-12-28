//! Defender policy compilation (`docs/spec/multi-tenancy.md`, MT-49 to MT-62, MT-85;
//! `docs/spec/protocol.md`, PR-92 to PR-96, PR-168 to PR-172; `docs/spec/defender-baseline.md`,
//! sections 4 to 6 and DF-61).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::DecodeError;
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::PolicySet;
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::POLICY_BYTES;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CLOUD_EXTENDED_TIMEOUT_BUILTIN_S, CLOUD_EXTENDED_TIMEOUT_MAX_S,
    CLOUD_EXTENDED_TIMEOUT_MIN_S, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily, CompiledPolicyDocument,
    DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, DRIFT_INTERVAL_BUILTIN_MINUTES,
    DRIFT_INTERVAL_MAX_MINUTES, DRIFT_INTERVAL_MIN_MINUTES, DefenderPolicyDocument, EnforcementMode,
    MAX_EFFECTIVE_EXCLUSIONS, POLICY_DOCUMENT_FORMAT_V1, PolicyLevel, PolicySource, ProtectionMode, ProvenanceSource,
    SIGNATURE_MAX_AGE_BUILTIN_HOURS, SIGNATURE_MAX_AGE_MAX_HOURS, SIGNATURE_MAX_AGE_MIN_HOURS, SampleSubmission,
    ScalarOverride, ServerPrimaryAntivirus, SetOverride, Toggle, WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0,
};

use crate::CompileError;
use crate::fold::{FoldMode, SetGrowth, fold_choice, fold_graded, fold_map_graded, fold_map_set, fold_set};
use crate::updates::{WindowsUpdateInput, fold_windows_update};

/// Compiled-in Defender built-in defaults for one baseline version (`MT-86`, `MT-121`, `DF-61`).
///
/// Production builds use [`DefenderBuiltins::v1`]. Every setting resolved from `builtin` retains
/// `source.level = "builtin"` and `source.policy_version = builtins.version` (`PR-168`, `PR-169`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderBuiltins {
    /// Monotonic built-in defaults version (`1..=2^53 - 1`).
    pub version: u64,
    /// Built-in real-time protection toggle.
    pub realtime_protection: Toggle,
    /// Built-in behaviour monitoring toggle.
    pub behavior_monitoring: Toggle,
    /// Built-in IOAV protection toggle.
    pub ioav_protection: Toggle,
    /// Built-in script scanning toggle.
    pub script_scanning: Toggle,
    /// Built-in network protection mode (`Q-30`: `audit` in v1).
    pub network_protection: ProtectionMode,
    /// Built-in PUA protection mode (`Q-30`: `audit` in v1).
    pub pua_protection: ProtectionMode,
    /// Built-in cloud protection toggle.
    pub cloud_protection: Toggle,
    /// Built-in block at first sight toggle.
    pub block_at_first_sight: Toggle,
    /// Built-in sample submission mode.
    pub sample_submission: SampleSubmission,
    /// Built-in cloud block level.
    pub cloud_block_level: CloudBlockLevel,
    /// Built-in cloud extended timeout in seconds (`0..=50`).
    pub cloud_extended_timeout_s: u64,
    /// Built-in ASR rule modes for all 19 schema `1.0` rules (`DF-22`).
    pub asr_rules: BTreeMap<Id, AsrRuleMode>,
    /// Built-in unlisted-exclusion removal toggle.
    pub remove_unlisted_exclusions: Toggle,
    /// Built-in Windows Server primary antivirus declaration (`Q-31`: `undeclared` in v1).
    pub server_primary_antivirus: ServerPrimaryAntivirus,
    /// Built-in enforcement mode (`DF-64`: `enforce` in v1).
    pub enforcement_mode: EnforcementMode,
    /// Built-in Tamper Protection expectation toggle.
    pub expect_tamper_protection: Toggle,
    /// Built-in signature max age threshold in hours (`12..=168`).
    pub signature_max_age_hours: u64,
    /// Built-in offline drift check interval in minutes (`15..=60`).
    pub drift_interval_minutes: u64,
}

impl DefenderBuiltins {
    /// Canonical v1 Defender built-in baseline (`DEFENDER_BUILTIN_VERSION = 1`, `defender-baseline.md`).
    #[must_use]
    pub fn v1() -> Self {
        Self {
            version: DEFENDER_BUILTIN_VERSION,
            realtime_protection: Toggle::On,
            behavior_monitoring: Toggle::On,
            ioav_protection: Toggle::On,
            script_scanning: Toggle::On,
            network_protection: ProtectionMode::Audit,
            pua_protection: ProtectionMode::Audit,
            cloud_protection: Toggle::On,
            block_at_first_sight: Toggle::On,
            sample_submission: SampleSubmission::Safe,
            cloud_block_level: CloudBlockLevel::High,
            cloud_extended_timeout_s: CLOUD_EXTENDED_TIMEOUT_BUILTIN_S,
            asr_rules: builtin_asr_rules(),
            remove_unlisted_exclusions: Toggle::Off,
            server_primary_antivirus: ServerPrimaryAntivirus::Undeclared,
            enforcement_mode: EnforcementMode::Enforce,
            expect_tamper_protection: Toggle::On,
            signature_max_age_hours: SIGNATURE_MAX_AGE_BUILTIN_HOURS,
            drift_interval_minutes: DRIFT_INTERVAL_BUILTIN_MINUTES,
        }
    }

    /// Validates version range, `PR-170` integer bounds, and exact 19-rule ASR map (`MT-121.1`).
    ///
    /// # Errors
    ///
    /// [`CompileError::InvalidBuiltinVersion`] if `version` is `0` or `> MAX_INT`, or
    /// [`CompileError::InvalidBuiltins`] if any setting or ASR rule violates `PR-170`.
    pub fn validate(&self) -> Result<(), CompileError> {
        if self.version == 0 || self.version > MAX_INT as u64 {
            return Err(CompileError::InvalidBuiltinVersion);
        }
        if !(CLOUD_EXTENDED_TIMEOUT_MIN_S..=CLOUD_EXTENDED_TIMEOUT_MAX_S).contains(&self.cloud_extended_timeout_s)
            || !(SIGNATURE_MAX_AGE_MIN_HOURS..=SIGNATURE_MAX_AGE_MAX_HOURS).contains(&self.signature_max_age_hours)
            || !(DRIFT_INTERVAL_MIN_MINUTES..=DRIFT_INTERVAL_MAX_MINUTES).contains(&self.drift_interval_minutes)
        {
            return Err(CompileError::InvalidBuiltins);
        }
        if self.asr_rules.len() != ASR_RULES.len() {
            return Err(CompileError::InvalidBuiltins);
        }
        for rule in ASR_RULES {
            #[expect(clippy::expect_used, reason = "ASR_RULES contains 19 compile-time-constant canonical UUIDs")]
            let guid = Id::parse(rule.guid).expect("static canonical ASR GUID");
            let Some(&mode) = self.asr_rules.get(&guid) else {
                return Err(CompileError::InvalidBuiltins);
            };
            if mode == AsrRuleMode::Warn && !rule.supports_warn {
                return Err(CompileError::InvalidBuiltins);
            }
        }
        Ok(())
    }
}

impl Default for DefenderBuiltins {
    fn default() -> Self {
        Self::v1()
    }
}

/// A policy document that can check itself.
pub trait SourceDocument {
    /// Checks a document that was made in memory.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if the family's rules do not allow it.
    fn check(&self) -> Result<(), DecodeError>;
}

impl SourceDocument for DefenderPolicyDocument {
    fn check(&self) -> Result<(), DecodeError> {
        self.validate()
    }
}

/// One assigned policy layer at a specific cascade level (`MT-50` to `MT-52`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyLayer<D> {
    /// Cascade level, target, optional tag priority, policy ID and version.
    pub source: ProvenanceSource,
    /// The source policy document.
    pub document: D,
}

/// One assigned Defender policy layer (`PR-170`).
pub type DefenderLayer = PolicyLayer<DefenderPolicyDocument>;

impl<D> PolicyLayer<D> {
    /// Builds a `global` policy layer.
    #[must_use]
    pub const fn global(policy_id: Id, policy_version: u64, document: D) -> Self {
        Self { source: ProvenanceSource::global(policy_id, policy_version), document }
    }

    /// Builds a `tenant` policy layer.
    #[must_use]
    pub fn tenant(tenant_id: &Id, policy_id: Id, policy_version: u64, document: D) -> Self {
        Self { source: ProvenanceSource::tenant(tenant_id, policy_id, policy_version), document }
    }

    /// Builds a `site` policy layer.
    #[must_use]
    pub fn site(site_id: &Id, policy_id: Id, policy_version: u64, document: D) -> Self {
        Self { source: ProvenanceSource::site(site_id, policy_id, policy_version), document }
    }

    /// Builds a `ring` policy layer.
    #[must_use]
    pub fn ring(ring: DeviceRing, policy_id: Id, policy_version: u64, document: D) -> Self {
        Self { source: ProvenanceSource::ring(ring, policy_id, policy_version), document }
    }

    /// Builds a `tag` policy layer with its unique tenant tag priority (`MT-52`).
    #[must_use]
    pub fn tag(tag_id: &Id, tag_priority: i32, policy_id: Id, policy_version: u64, document: D) -> Self {
        Self { source: ProvenanceSource::tag(tag_id, tag_priority, policy_id, policy_version), document }
    }

    /// Builds a `device` policy layer.
    #[must_use]
    pub fn device(device_id: &Id, policy_id: Id, policy_version: u64, document: D) -> Self {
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
        PolicySet { version, sha256: self.sha256, document: Bytes(self.canonical_bytes.clone()), statement: None }
    }
}

/// A compiled policy for every device that has the same input but for its identifier. Such devices get the same document but
/// for its member `device_id`, so nothing has to be folded again for each of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedPolicy {
    bytes: Vec<u8>,
    /// Where the identifier stands.
    at: usize,
}

impl SharedPolicy {
    /// `None` if the device's identifier stands anywhere else in the document too, as it does with a policy or a decision
    /// for that one device.
    #[must_use]
    pub fn of(policy: &CompiledPolicy) -> Option<Self> {
        let own = policy.document.device_id.as_str().as_bytes();
        let mut found = policy.canonical_bytes.windows(own.len()).enumerate().filter(|(_, text)| *text == own);
        let (Some((at, _)), None) = (found.next(), found.next()) else { return None };
        Some(Self { bytes: policy.canonical_bytes.clone(), at })
    }

    /// The canonical bytes for a device, and their hash.
    #[must_use]
    pub fn for_device(&self, device_id: &Id) -> (Vec<u8>, Sha256Hex) {
        let mut bytes = self.bytes.clone();
        // Every identifier has the same length.
        for (byte, own) in bytes.iter_mut().skip(self.at).zip(device_id.as_str().bytes()) {
            *byte = own;
        }
        let sha256 = Sha256Hex::of(&bytes);
        (bytes, sha256)
    }
}

/// Compiles the Defender family (`schema 1.0`) for one device using [`DefenderBuiltins::v1`] defaults
/// (`PR-168` to `PR-172`, `MT-85`).
///
/// # Errors
///
/// [`CompileError`] on invalid inputs, duplicate cascade slots/priorities, set limit overflow (`> 64`), or
/// canonical document size overflow (`> 262,144` bytes).
pub fn compile_defender(input: &DefenderCompileInput) -> Result<CompiledPolicy, CompileError> {
    let mut builtins = DefenderBuiltins::v1();
    builtins.version = input.builtin_version;
    compile_defender_with_builtins(input, &builtins)
}

/// Compiles the Defender family (`schema 1.0`) for one device using explicit [`DefenderBuiltins`] (`MT-121`).
///
/// # Errors
///
/// [`CompileError`] on invalid built-ins, mismatched `builtin_version`, duplicate cascade slots/priorities,
/// set limit overflow (`> 64`), or canonical document size overflow (`> 262,144` bytes).
pub fn compile_defender_with_builtins(
    input: &DefenderCompileInput,
    builtins: &DefenderBuiltins,
) -> Result<CompiledPolicy, CompileError> {
    let supported = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major)]);
    compile_for_device_with_builtins(input, &supported, builtins)
}

/// Compiles a device's effective policy filtered by the family major versions the agent announced in
/// `hello.policy_schemas` using [`DefenderBuiltins::v1`] defaults (`PR-95`, `PR-168`).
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
    let mut builtins = DefenderBuiltins::v1();
    builtins.version = input.builtin_version;
    compile_for_device_with_builtins(input, supported_schemas, &builtins)
}

/// Compiles a device's effective policy filtered by `supported_schemas` against explicit [`DefenderBuiltins`]
/// (`PR-95`, `PR-168`, `MT-121`).
///
/// # Errors
///
/// [`CompileError`] on invalid built-ins, mismatched `builtin_version`, duplicate cascade slots/priorities,
/// set limit overflow (`> 64`), or canonical document size overflow (`> 262,144` bytes).
pub fn compile_for_device_with_builtins(
    input: &DefenderCompileInput,
    supported_schemas: &BTreeMap<String, u16>,
    builtins: &DefenderBuiltins,
) -> Result<CompiledPolicy, CompileError> {
    compile_families(input, None, supported_schemas, builtins)
}

/// Compiles every family of one device's policy (`PR-95`, `PR-168`, `PR-194`). A family that the agent did not list is left
/// out. The input of `windows_update` is then not looked at, so nothing in it can keep such a device from its Defender policy
/// (`MT-186`, item 1).
///
/// # Errors
///
/// [`CompileError`], as [`compile_for_device_with_builtins`], for either family.
pub fn compile_families(
    input: &DefenderCompileInput,
    updates: Option<&WindowsUpdateInput>,
    supported_schemas: &BTreeMap<String, u16>,
    builtins: &DefenderBuiltins,
) -> Result<CompiledPolicy, CompileError> {
    let document = assemble(input, updates, supported_schemas, builtins, Sets::Bounded)?;
    let canonical_bytes =
        document.encode_canonical().map_err(|_| CompileError::DocumentTooLarge { limit: POLICY_BYTES })?;
    let sha256 = Sha256Hex::of(&canonical_bytes);
    Ok(CompiledPolicy { document, canonical_bytes, sha256 })
}

/// Whether a set past its limit is an error (`MT-55`, `WU-97`), or is only measured (`WU-126`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sets {
    Bounded,
    Unbounded,
}

/// The document of [`compile_families`], however long it is.
pub(crate) fn assemble(
    input: &DefenderCompileInput,
    updates: Option<&WindowsUpdateInput>,
    supported_schemas: &BTreeMap<String, u16>,
    builtins: &DefenderBuiltins,
    sets: Sets,
) -> Result<CompiledPolicyDocument, CompileError> {
    let lists = |family: &str, major: u16| supported_schemas.get(family).is_some_and(|listed| *listed >= major);
    let (builtin_source, ordered) = validate_and_order_layers(input, builtins)?;
    let mut sources = Vec::new();
    let mut families = BTreeMap::new();
    if lists(DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0.major) {
        sources.push(PolicySource { family: DEFENDER_FAMILY.to_owned(), provenance: builtin_source.clone() });
        for layer in &ordered {
            sources.push(PolicySource { family: DEFENDER_FAMILY.to_owned(), provenance: layer.source.clone() });
        }
        let settings = fold_defender_settings(&builtin_source, builtins, &ordered, FoldMode::EnforceLocks, sets)?;
        families.insert(
            DEFENDER_FAMILY.to_owned(),
            CompiledFamily::Defender { schema_version: DEFENDER_SCHEMA_V1_0, settings },
        );
    }
    if let Some(updates) = updates
        && lists(WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0.major)
    {
        let (settings, provenance) = fold_windows_update(&input.device_id, updates, FoldMode::EnforceLocks, sets)?;
        let family = WINDOWS_UPDATE_FAMILY.to_owned();
        sources.extend(provenance.into_iter().map(|provenance| PolicySource { family: family.clone(), provenance }));
        families.insert(family, CompiledFamily::WindowsUpdate { schema_version: WINDOWS_UPDATE_SCHEMA_V1_0, settings });
    }
    Ok(CompiledPolicyDocument {
        format_version: POLICY_DOCUMENT_FORMAT_V1,
        device_id: input.device_id.clone(),
        sources,
        families,
    })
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
    let mut builtins = DefenderBuiltins::v1();
    builtins.version = input.builtin_version;
    compile_defender_unblocked_with_builtins(input, &builtins)
}

/// Folds the validated Defender cascade with locks ignored against explicit [`DefenderBuiltins`] (`MT-121`).
///
/// # Errors
///
/// [`CompileError`] if built-ins, `builtin_version`, or any input layer/provenance is invalid or duplicated.
pub fn compile_defender_unblocked_with_builtins(
    input: &DefenderCompileInput,
    builtins: &DefenderBuiltins,
) -> Result<Box<CompiledDefenderSettings>, CompileError> {
    let (builtin_source, ordered) = validate_and_order_layers(input, builtins)?;
    fold_defender_settings(&builtin_source, builtins, &ordered, FoldMode::IgnoreLocks, Sets::Bounded)
}

fn validate_and_order_layers<'a>(
    input: &'a DefenderCompileInput,
    builtins: &DefenderBuiltins,
) -> Result<(ProvenanceSource, Vec<&'a DefenderLayer>), CompileError> {
    builtins.validate()?;
    if input.builtin_version != builtins.version {
        return Err(CompileError::InvalidBuiltinVersion);
    }
    Ok((ProvenanceSource::builtin(builtins.version), order_layers(&input.layers, &input.device_id)?))
}

/// Checks the layers of one family and puts them in the order of the cascade (`MT-51`, `MT-52`).
pub(crate) fn order_layers<'a, D: SourceDocument>(
    layers: &'a [PolicyLayer<D>],
    device_id: &Id,
) -> Result<Vec<&'a PolicyLayer<D>>, CompileError> {
    let mut seen_non_tag: BTreeSet<PolicyLevel> = BTreeSet::new();
    let mut seen_tag_priorities: BTreeSet<i32> = BTreeSet::new();
    let mut seen_tag_ids: BTreeSet<&str> = BTreeSet::new();
    let mut ordered = Vec::with_capacity(layers.len());

    for layer in layers {
        if layer.source.level == PolicyLevel::Builtin {
            return Err(CompileError::InvalidLayerSource(DecodeError::Invalid));
        }
        layer.source.validate(Some(device_id)).map_err(CompileError::InvalidLayerSource)?;
        layer
            .document
            .check()
            .map_err(|error| CompileError::InvalidSourceDocument { source: layer.source.clone(), error })?;

        if layer.source.level == PolicyLevel::Tag {
            let priority = layer.source.tag_priority.ok_or(CompileError::InvalidLayerSource(DecodeError::Invalid))?;
            if !seen_tag_priorities.insert(priority) {
                return Err(CompileError::DuplicateTagPriority(priority));
            }
            let tag_id =
                layer.source.target.as_deref().ok_or(CompileError::InvalidLayerSource(DecodeError::Invalid))?;
            if !seen_tag_ids.insert(tag_id) {
                return Err(CompileError::DuplicateTagId(tag_id.to_owned()));
            }
        } else if !seen_non_tag.insert(layer.source.level) {
            return Err(CompileError::DuplicateLevel(layer.source.level));
        }

        ordered.push(layer);
    }

    ordered.sort_by_key(|layer| layer.source.cascade_key());
    Ok(ordered)
}

pub(crate) fn collect_scalar<D, T: Clone>(
    ordered: &[&PolicyLayer<D>],
    extract: impl Fn(&D) -> Option<&ScalarOverride<T>>,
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
    builtins: &DefenderBuiltins,
    ordered: &[&DefenderLayer],
    mode: FoldMode,
    sets: Sets,
) -> Result<Box<CompiledDefenderSettings>, CompileError> {
    let most_exclusions = if sets == Sets::Bounded { MAX_EFFECTIVE_EXCLUSIONS } else { usize::MAX };
    let asc = |a: &u64, b: &u64| a.cmp(b);
    let desc = |a: &u64, b: &u64| b.cmp(a);

    let asr_rule_layers: Vec<(ProvenanceSource, &BTreeMap<Id, ScalarOverride<AsrRuleMode>>)> =
        ordered.iter().map(|layer| (layer.source.clone(), &layer.document.asr_rules)).collect();
    let asr_excl_layers: Vec<(ProvenanceSource, &BTreeMap<Id, SetOverride>)> =
        ordered.iter().map(|layer| (layer.source.clone(), &layer.document.asr_rule_exclusions)).collect();

    Ok(Box::new(CompiledDefenderSettings {
        realtime_protection: fold_graded(
            builtins.realtime_protection,
            builtin,
            &collect_scalar(ordered, |d| d.realtime_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        behavior_monitoring: fold_graded(
            builtins.behavior_monitoring,
            builtin,
            &collect_scalar(ordered, |d| d.behavior_monitoring.as_ref()),
            Ord::cmp,
            mode,
        ),
        ioav_protection: fold_graded(
            builtins.ioav_protection,
            builtin,
            &collect_scalar(ordered, |d| d.ioav_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        script_scanning: fold_graded(
            builtins.script_scanning,
            builtin,
            &collect_scalar(ordered, |d| d.script_scanning.as_ref()),
            Ord::cmp,
            mode,
        ),
        network_protection: fold_graded(
            builtins.network_protection,
            builtin,
            &collect_scalar(ordered, |d| d.network_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        pua_protection: fold_graded(
            builtins.pua_protection,
            builtin,
            &collect_scalar(ordered, |d| d.pua_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        cloud_protection: fold_graded(
            builtins.cloud_protection,
            builtin,
            &collect_scalar(ordered, |d| d.cloud_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        block_at_first_sight: fold_graded(
            builtins.block_at_first_sight,
            builtin,
            &collect_scalar(ordered, |d| d.block_at_first_sight.as_ref()),
            Ord::cmp,
            mode,
        ),
        sample_submission: fold_graded(
            builtins.sample_submission,
            builtin,
            &collect_scalar(ordered, |d| d.sample_submission.as_ref()),
            Ord::cmp,
            mode,
        ),
        cloud_block_level: fold_graded(
            builtins.cloud_block_level,
            builtin,
            &collect_scalar(ordered, |d| d.cloud_block_level.as_ref()),
            Ord::cmp,
            mode,
        ),
        cloud_extended_timeout_s: fold_graded(
            builtins.cloud_extended_timeout_s,
            builtin,
            &collect_scalar(ordered, |d| d.cloud_extended_timeout_s.as_ref()),
            asc,
            mode,
        ),
        asr_rules: fold_map_graded(&builtins.asr_rules, builtin, &asr_rule_layers, Ord::cmp, mode),
        asr_exclusions: fold_set(
            &collect_set(ordered, |d| d.asr_exclusions.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "asr_exclusions",
            most_exclusions,
            mode,
        )?,
        asr_rule_exclusions: fold_map_set(
            &asr_excl_layers,
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "asr_rule_exclusions",
            most_exclusions,
            mode,
        )?,
        exclusion_paths: fold_set(
            &collect_set(ordered, |d| d.exclusion_paths.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "exclusion_paths",
            most_exclusions,
            mode,
        )?,
        exclusion_extensions: fold_set(
            &collect_set(ordered, |d| d.exclusion_extensions.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "exclusion_extensions",
            most_exclusions,
            mode,
        )?,
        exclusion_processes: fold_set(
            &collect_set(ordered, |d| d.exclusion_processes.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "exclusion_processes",
            most_exclusions,
            mode,
        )?,
        exclusion_ip_addresses: fold_set(
            &collect_set(ordered, |d| d.exclusion_ip_addresses.as_ref()),
            SetGrowth::LargerIsWeaker,
            DEFENDER_FAMILY,
            "exclusion_ip_addresses",
            most_exclusions,
            mode,
        )?,
        remove_unlisted_exclusions: fold_graded(
            builtins.remove_unlisted_exclusions,
            builtin,
            &collect_scalar(ordered, |d| d.remove_unlisted_exclusions.as_ref()),
            Ord::cmp,
            mode,
        ),
        server_primary_antivirus: fold_choice(
            builtins.server_primary_antivirus,
            builtin,
            &collect_scalar(ordered, |d| d.server_primary_antivirus.as_ref()),
            mode,
        ),
        enforcement_mode: fold_choice(
            builtins.enforcement_mode,
            builtin,
            &collect_scalar(ordered, |d| d.enforcement_mode.as_ref()),
            mode,
        ),
        expect_tamper_protection: fold_graded(
            builtins.expect_tamper_protection,
            builtin,
            &collect_scalar(ordered, |d| d.expect_tamper_protection.as_ref()),
            Ord::cmp,
            mode,
        ),
        signature_max_age_hours: fold_graded(
            builtins.signature_max_age_hours,
            builtin,
            &collect_scalar(ordered, |d| d.signature_max_age_hours.as_ref()),
            desc,
            mode,
        ),
        drift_interval_minutes: fold_graded(
            builtins.drift_interval_minutes,
            builtin,
            &collect_scalar(ordered, |d| d.drift_interval_minutes.as_ref()),
            desc,
            mode,
        ),
        unknown_settings: BTreeMap::new(),
    }))
}
