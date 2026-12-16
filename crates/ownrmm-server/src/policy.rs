//! Server-side policy compilation, delivery evaluation, and report semantic validation (`P2.4a`;
//! `docs/spec/protocol.md`, `PR-92` to `PR-96`, `PR-168` to `PR-177`; `docs/spec/multi-tenancy.md`,
//! `MT-50` to `MT-63`, `MT-86`, `MT-95`, `MT-113` to `MT-115`).

use ownrmm_db::{
    DevicePolicyCascade, DevicePolicyDeliveryState, Error as DbError, Hold, PolicyTarget, SaveCompiledPolicyInput,
    SaveCompiledPolicyOutcome, TenantScope, TenantTx,
};
use ownrmm_policy::{CompileError, CompiledPolicy, DefenderCompileInput, DefenderLayer, compile_for_device};
use ownrmm_proto::channel::PolicySet;
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::POLICY_BYTES;
use ownrmm_proto::policy::{DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, DefenderPolicyDocument};
use ownrmm_proto::policy_report::{PolicyReport, PolicyReportRejectReason, is_valid_defender_v1_0_setting_key};

use crate::entropy::{EntropyError, new_id};
use crate::state::Shared;

/// Errors returned by server policy compilation and persistence helpers.
#[derive(Debug)]
pub enum PolicyServiceError {
    /// Failed to read or write PostgreSQL.
    Db(DbError),
    /// Stored source policy JSON failed `PR-170` decoding.
    InvalidStoredDocument,
    /// `ownrmm-policy` rejected the cascade (`MT-51`, `MT-52`, `MT-55`, `PR-92`).
    Compile(CompileError),
    /// Tenant does not exist or is archived (`MT-7`).
    TenantArchived,
    /// Operating system random source failed while generating row identifiers.
    Entropy(EntropyError),
}

impl From<DbError> for PolicyServiceError {
    fn from(err: DbError) -> Self {
        Self::Db(err)
    }
}

impl From<CompileError> for PolicyServiceError {
    fn from(err: CompileError) -> Self {
        Self::Compile(err)
    }
}

impl From<EntropyError> for PolicyServiceError {
    fn from(err: EntropyError) -> Self {
        Self::Entropy(err)
    }
}

/// Output of compiling one device's cascade against its announced `policy_schemas`.
#[derive(Debug, Clone)]
pub struct CompiledDeviceOutput {
    /// Canonical compiled effective policy (`MT-60`, `PR-168`).
    pub compiled: CompiledPolicy,
    /// Server-supported families omitted because the agent does not list a compatible major version (`PR-95`).
    pub unsupported_families: Vec<String>,
    /// Snapshot `platform_state.global_policy_version`.
    pub global_policy_version: u64,
    /// Snapshot `platform_state.builtin_policy_version`.
    pub builtin_policy_version: u64,
}

/// Summary of assigning or updating a policy and compiling all affected active devices (`MT-62`, `MT-114`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyMutationSummary {
    /// Active devices compiled inside the transaction.
    pub compiled_devices: Vec<Id>,
    /// Subset of `compiled_devices` whose `compiled_policies.sha256` changed and whose live channels were woken.
    pub changed_devices: Vec<Id>,
}

/// Compiles one device's effective policy from raw database cascade inputs (`MT-50` to `MT-62`, `PR-95`,
/// `PR-168` to `PR-172`).
///
/// # Errors
///
/// [`PolicyServiceError::InvalidStoredDocument`] if a stored source policy document fails `PR-170`, or
/// [`PolicyServiceError::Compile`] if folding hits a set/document limit or cascade invariant error.
pub fn compile_from_cascade(
    cascade: &DevicePolicyCascade,
    tenant_id: &Id,
) -> Result<CompiledDeviceOutput, PolicyServiceError> {
    let mut layers = Vec::new();
    if let Some(layer) = &cascade.global_defender {
        let doc = DefenderPolicyDocument::decode(layer.document_json.as_bytes())
            .map_err(|_| PolicyServiceError::InvalidStoredDocument)?;
        layers.push(DefenderLayer::global(layer.policy_id.clone(), layer.policy_version, doc));
    }
    if let Some(layer) = &cascade.tenant_defender {
        let doc = DefenderPolicyDocument::decode(layer.document_json.as_bytes())
            .map_err(|_| PolicyServiceError::InvalidStoredDocument)?;
        layers.push(DefenderLayer::tenant(tenant_id, layer.policy_id.clone(), layer.policy_version, doc));
    }
    if let Some(layer) = &cascade.site_defender {
        let doc = DefenderPolicyDocument::decode(layer.document_json.as_bytes())
            .map_err(|_| PolicyServiceError::InvalidStoredDocument)?;
        layers.push(DefenderLayer::site(&cascade.site_id, layer.policy_id.clone(), layer.policy_version, doc));
    }
    if let Some(layer) = &cascade.ring_defender {
        let doc = DefenderPolicyDocument::decode(layer.document_json.as_bytes())
            .map_err(|_| PolicyServiceError::InvalidStoredDocument)?;
        layers.push(DefenderLayer::ring(cascade.ring, layer.policy_id.clone(), layer.policy_version, doc));
    }
    for tag_layer in &cascade.tag_defenders {
        let doc = DefenderPolicyDocument::decode(tag_layer.document_json.as_bytes())
            .map_err(|_| PolicyServiceError::InvalidStoredDocument)?;
        layers.push(DefenderLayer::tag(
            &tag_layer.tag_id,
            tag_layer.tag_priority,
            tag_layer.policy_id.clone(),
            tag_layer.policy_version,
            doc,
        ));
    }
    if let Some(layer) = &cascade.device_defender {
        let doc = DefenderPolicyDocument::decode(layer.document_json.as_bytes())
            .map_err(|_| PolicyServiceError::InvalidStoredDocument)?;
        layers.push(DefenderLayer::device(&cascade.device_id, layer.policy_id.clone(), layer.policy_version, doc));
    }

    let input = DefenderCompileInput {
        device_id: cascade.device_id.clone(),
        builtin_version: cascade.builtin_policy_version,
        layers,
    };
    let compiled = compile_for_device(&input, &cascade.policy_schemas)?;

    let mut unsupported_families = Vec::new();
    if !compiled.document.families.contains_key(DEFENDER_FAMILY) {
        unsupported_families.push(DEFENDER_FAMILY.to_owned());
    }

    Ok(CompiledDeviceOutput {
        compiled,
        unsupported_families,
        global_policy_version: cascade.global_policy_version,
        builtin_policy_version: cascade.builtin_policy_version,
    })
}

/// Loads one already-locked device's cascade inside `tx`, compiles it, and persists `app.compiled_policies`
/// (`MT-62`, `MT-114` item 1 & 2, `PR-175` item 2).
///
/// # Errors
///
/// [`PolicyServiceError`] on DB, decode, compile, or entropy failure.
pub async fn compile_and_save_device(
    tx: &mut TenantTx,
    tenant_id: &Id,
    device_id: &Id,
    now_ms: u64,
) -> Result<Option<SaveCompiledPolicyOutcome>, PolicyServiceError> {
    let Some(cascade) = tx.load_device_policy_cascade(device_id).await? else {
        return Ok(None);
    };
    let output = compile_from_cascade(&cascade, tenant_id)?;
    let row_id = new_id()?;
    let saved = tx
        .save_compiled_policy(&SaveCompiledPolicyInput {
            row_id,
            device_id: device_id.clone(),
            sha256: output.compiled.sha256.0,
            document: &output.compiled.canonical_bytes,
            unsupported_families: &output.unsupported_families,
            global_policy_version: output.global_policy_version,
            builtin_policy_version: output.builtin_policy_version,
            compiled_ms: now_ms,
        })
        .await?;
    Ok(Some(saved))
}

/// Assigns a policy to `target`, compiles every affected active device in `MT-114` item 2 lock order, commits,
/// and wakes every connected device whose compiled hash changed (`MT-62`, `MT-114`, `MT-115`).
///
/// # Errors
///
/// [`PolicyServiceError`] on archived tenant, DB failure, invalid policy, or compile failure.
#[cfg_attr(not(test), expect(dead_code, reason = "P2.5a operator policy routes call these service entry points"))]
pub(crate) async fn assign_policy_and_compile(
    state: &Shared,
    scope: &TenantScope,
    policy_id: &Id,
    family: &str,
    target: &PolicyTarget,
    assigned_by: &Id,
) -> Result<PolicyMutationSummary, PolicyServiceError> {
    if scope.is_read_only() {
        return Err(PolicyServiceError::TenantArchived);
    }
    let assignment_id = new_id()?;
    let mut tx = scope.begin(&state.db).await?;
    match tx.lock_tenant(Hold::Exclusive).await? {
        Some(false) => {}
        Some(true) | None => {
            let _ = tx.rollback().await;
            return Err(PolicyServiceError::TenantArchived);
        }
    }

    // MT-114 item 2: lock active affected devices in ascending ID order at place 11 before place 13 writes.
    let device_ids = tx.lock_active_devices_for_policy_target(target).await?;
    let now_ms = state.wall.now_ms();
    tx.assign_policy(&assignment_id, policy_id, family, target, assigned_by, now_ms).await?;

    let mut changed_devices = Vec::new();
    for device_id in &device_ids {
        if let Some(saved) = compile_and_save_device(&mut tx, scope.tenant(), device_id, now_ms).await?
            && saved.hash_changed
        {
            changed_devices.push(device_id.clone());
        }
    }
    tx.commit().await?;

    // MT-115: non-blocking post-commit live wakeup.
    for device_id in &changed_devices {
        state.channels.wake_policy(device_id);
    }
    Ok(PolicyMutationSummary { compiled_devices: device_ids, changed_devices })
}

/// Updates an existing tenant policy's document, recompiles every active device in the tenant in `MT-114`
/// item 2 lock order, commits, and wakes every connected device whose hash changed (`MT-62`, `MT-114`,
/// `MT-115`).
///
/// # Errors
///
/// [`PolicyServiceError`] on archived tenant, invalid document, DB failure, or compile failure.
#[cfg_attr(not(test), expect(dead_code, reason = "P2.5a operator policy routes call these service entry points"))]
pub(crate) async fn update_policy_and_compile(
    state: &Shared,
    scope: &TenantScope,
    policy_id: &Id,
    document: &DefenderPolicyDocument,
    updated_by: &Id,
) -> Result<Option<PolicyMutationSummary>, PolicyServiceError> {
    if scope.is_read_only() {
        return Err(PolicyServiceError::TenantArchived);
    }
    let doc_bytes = document.encode_canonical().map_err(|_| PolicyServiceError::InvalidStoredDocument)?;
    let doc_json = String::from_utf8(doc_bytes).map_err(|_| PolicyServiceError::InvalidStoredDocument)?;

    let mut tx = scope.begin(&state.db).await?;
    match tx.lock_tenant(Hold::Exclusive).await? {
        Some(false) => {}
        Some(true) | None => {
            let _ = tx.rollback().await;
            return Err(PolicyServiceError::TenantArchived);
        }
    }

    let device_ids = tx.lock_active_devices_for_policy_target(&PolicyTarget::Tenant).await?;
    let now_ms = state.wall.now_ms();
    let Some(_new_version) = tx.update_policy_document(policy_id, &doc_json, updated_by, now_ms).await? else {
        let _ = tx.rollback().await;
        return Ok(None);
    };

    let mut changed_devices = Vec::new();
    for device_id in &device_ids {
        if let Some(saved) = compile_and_save_device(&mut tx, scope.tenant(), device_id, now_ms).await?
            && saved.hash_changed
        {
            changed_devices.push(device_id.clone());
        }
    }
    tx.commit().await?;

    for device_id in &changed_devices {
        state.channels.wake_policy(device_id);
    }
    Ok(Some(PolicyMutationSummary { compiled_devices: device_ids, changed_devices }))
}

/// Returns `true` if the compiled canonical JSON document carries at least one policy family in `families`.
fn compiled_document_has_families(document: &[u8]) -> bool {
    let Ok(Value::Object(root)) = json::parse(document, POLICY_BYTES) else {
        return false;
    };
    matches!(root.get("families"), Some(Value::Object(families)) if !families.is_empty())
}

/// Decides whether `policy.set` should be delivered to a device given its persisted delivery state (`PR-95`,
/// `PR-108`, `PR-149`, `PR-175` item 3). Rate limiting (`policy_set_min_interval`) is checked separately by
/// the channel via [`crate::registry::ChannelRegistry`].
#[must_use]
pub fn pending_policy_set(delivery: &DevicePolicyDeliveryState) -> Option<PolicySet> {
    if delivery.revoked {
        return None;
    }
    let compiled = delivery.compiled.as_ref()?;
    // PR-108, PR-149, PR-175 item 3: never push an empty `families: {}` document to an incompatible agent.
    if !compiled_document_has_families(&compiled.document) {
        return None;
    }
    // Already holding this exact hash.
    if delivery.reported_policy_sha256 == Some(compiled.sha256) {
        return None;
    }
    // PR-95: suppress resending a refused document until either the document or `policy_hello_sha256` changes.
    let refused_this_doc = delivery.policy_refused_sha256 == Some(compiled.sha256);
    let same_hello =
        delivery.policy_hello_sha256.is_some() && delivery.policy_refused_hello_sha256 == delivery.policy_hello_sha256;
    if refused_this_doc && same_hello {
        return None;
    }
    Some(PolicySet {
        version: compiled.version,
        sha256: Sha256Hex(compiled.sha256),
        document: Bytes(compiled.document.clone()),
    })
}

/// Semantic checks applied to a structurally valid `policy.report` frame before committing (`PR-174`).
///
/// # Errors
///
/// [`PolicyReportRejectReason`] when the family, major schema version, or `1.0` setting keys are unsupported.
pub fn validate_policy_report_semantics(report: &PolicyReport) -> Result<(), PolicyReportRejectReason> {
    if report.family != DEFENDER_FAMILY {
        return Err(PolicyReportRejectReason::UnsupportedFamily);
    }
    if report.schema_version.major != DEFENDER_SCHEMA_V1_0.major {
        return Err(PolicyReportRejectReason::UnsupportedSchema);
    }
    if report.schema_version.minor == 0 {
        for key in report.settings.keys() {
            if !is_valid_defender_v1_0_setting_key(key) {
                return Err(PolicyReportRejectReason::InvalidReport);
            }
        }
    }
    Ok(())
}
