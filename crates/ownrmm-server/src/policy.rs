//! Server-side policy compilation, delivery evaluation, and report semantic validation (`P2.4a`;
//! `docs/spec/protocol.md`, `PR-92` to `PR-96`, `PR-168` to `PR-177`; `docs/spec/multi-tenancy.md`,
//! `MT-50` to `MT-63`, `MT-86`, `MT-95`, `MT-113` to `MT-115`).

use ownrmm_db::{
    DevicePolicyCascade, DevicePolicyDeliveryState, Error as DbError, Hold, PolicyCompileLimitDetail, PolicyTarget,
    SaveCompiledPolicyInput, SaveCompiledPolicyOutcome, TenantScope, TenantTx,
};
use ownrmm_policy::floor::{Floor, Values, covers_refused_settings};
use ownrmm_policy::{CompileError, CompiledPolicy, DefenderBuiltins};
use ownrmm_proto::channel::PolicySet;
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex, hex_encode};
use ownrmm_proto::intent::Clocks;
use ownrmm_proto::intent::protection::{EXCEPTIONS_BYTES, Exception};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::POLICY_BYTES;
use ownrmm_proto::policy::{CompiledPolicyDocument, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, DefenderPolicyDocument};
use ownrmm_proto::policy_report::{PolicyReport, PolicyReportRejectReason, is_valid_defender_v1_0_setting_key};
use ownrmm_proto::sign::Envelope;

use crate::entropy::{EntropyError, new_id};
use crate::policy_input::{Unreadable, compile_for_delivery, input_of};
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
    /// `app.platform_state.builtin_policy_version` did not match the running server's `DefenderBuiltins::version`
    /// (`MT-121.3`).
    BuiltinVersionMismatch {
        /// Version stored in `app.platform_state.builtin_policy_version`.
        db_version: u64,
        /// Version compiled into this running server binary.
        server_version: u64,
    },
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

/// Result of compiling and persisting one device's effective policy (`MT-62`, `MT-123.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompileSaveResult {
    /// Stored per-device document version and hash-changed flag.
    pub saved: SaveCompiledPolicyOutcome,
    /// `true` iff `"defender"` was compiled into `families` (not omitted into `unsupported_families`, `MT-123.2`).
    pub defender_compiled: bool,
}

/// Maps `MT-55` (`SetLimitExceeded`) or `PR-92` (`DocumentTooLarge`) compile errors into a structured
/// `policy_compile_limit` alert detail (`MT-123.1`, `PR-144`). Returns `None` for any other error.
#[must_use]
pub fn limit_detail_from_compile_error(
    err: &CompileError,
    global_policy_version: u64,
    builtin_policy_version: u64,
) -> Option<PolicyCompileLimitDetail> {
    match err {
        CompileError::SetLimitExceeded { family, setting, count, limit } => {
            Some(PolicyCompileLimitDetail::SetLimitExceeded {
                family: (*family).to_owned(),
                setting: (*setting).to_owned(),
                count: *count,
                limit: *limit,
                global_policy_version,
                builtin_policy_version,
            })
        }
        CompileError::DocumentTooLarge { limit } => Some(PolicyCompileLimitDetail::DocumentTooLarge {
            limit: *limit,
            global_policy_version,
            builtin_policy_version,
        }),
        _ => None,
    }
}

/// Compiles one device's effective policy from raw database cascade inputs using [`DefenderBuiltins::v1`]
/// (`MT-50` to `MT-62`, `PR-95`, `PR-168` to `PR-172`).
///
/// # Errors
///
/// [`PolicyServiceError::InvalidStoredDocument`], [`PolicyServiceError::BuiltinVersionMismatch`], or
/// [`PolicyServiceError::Compile`].
pub fn compile_from_cascade(
    cascade: &DevicePolicyCascade,
    tenant_id: &Id,
) -> Result<CompiledDeviceOutput, PolicyServiceError> {
    compile_from_cascade_with_builtins(cascade, tenant_id, &DefenderBuiltins::v1())
}

/// Compiles one device's effective policy from raw database cascade inputs against `builtins` (`MT-50` to
/// `MT-62`, `MT-121`, `PR-95`, `PR-168` to `PR-172`).
///
/// # Errors
///
/// [`PolicyServiceError::BuiltinVersionMismatch`] if `cascade.global.builtin_policy_version != builtins.version`,
/// [`PolicyServiceError::InvalidStoredDocument`] if a stored source policy document fails `PR-170`, or
/// [`PolicyServiceError::Compile`] if folding hits a set/document limit or cascade invariant error.
pub fn compile_from_cascade_with_builtins(
    cascade: &DevicePolicyCascade,
    tenant_id: &Id,
    builtins: &DefenderBuiltins,
) -> Result<CompiledDeviceOutput, PolicyServiceError> {
    if cascade.global.builtin_policy_version != builtins.version {
        return Err(PolicyServiceError::BuiltinVersionMismatch {
            db_version: cascade.global.builtin_policy_version,
            server_version: builtins.version,
        });
    }
    let input = input_of(cascade, tenant_id).map_err(|Unreadable| PolicyServiceError::InvalidStoredDocument)?;
    let (compiled, unsupported_families) = compile_for_delivery(&input, &cascade.policy_schemas, builtins)?;
    Ok(CompiledDeviceOutput {
        compiled,
        unsupported_families,
        global_policy_version: cascade.global.global_policy_version,
        builtin_policy_version: builtins.version,
    })
}

/// Loads one already-locked device's cascade inside `tx`, compiles it with [`DefenderBuiltins::v1`], and
/// persists `app.compiled_policies` (`MT-62`, `MT-114` item 1 & 2, `PR-175` item 2).
///
/// # Errors
///
/// [`PolicyServiceError`] on DB, version mismatch, decode, compile, or entropy failure.
pub async fn compile_and_save_device(
    tx: &mut TenantTx,
    tenant_id: &Id,
    device_id: &Id,
    now_ms: u64,
) -> Result<Option<SaveCompiledPolicyOutcome>, PolicyServiceError> {
    Ok(compile_and_save_device_with_builtins(tx, tenant_id, device_id, now_ms, &DefenderBuiltins::v1())
        .await?
        .map(|r| r.saved))
}

/// Loads one already-locked device's cascade inside `tx`, compiles it against `builtins`, and persists
/// `app.compiled_policies` (`MT-62`, `MT-114`, `MT-121`, `MT-123`).
///
/// # Errors
///
/// [`PolicyServiceError`] on DB, version mismatch, decode, compile, or entropy failure.
pub async fn compile_and_save_device_with_builtins(
    tx: &mut TenantTx,
    tenant_id: &Id,
    device_id: &Id,
    now_ms: u64,
    builtins: &DefenderBuiltins,
) -> Result<Option<CompileSaveResult>, PolicyServiceError> {
    let Some(cascade) = tx.load_device_policy_cascade(device_id).await? else {
        return Ok(None);
    };
    let output = compile_from_cascade_with_builtins(&cascade, tenant_id, builtins)?;
    let defender_compiled = !output.unsupported_families.iter().any(|f| f == DEFENDER_FAMILY);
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
    Ok(Some(CompileSaveResult { saved, defender_compiled }))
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
    let mut defender_compiled_devices = Vec::new();
    for device_id in &device_ids {
        if let Some(res) =
            compile_and_save_device_with_builtins(&mut tx, scope.tenant(), device_id, now_ms, &state.builtins).await?
        {
            if res.saved.hash_changed {
                changed_devices.push(device_id.clone());
            }
            if res.defender_compiled {
                defender_compiled_devices.push(device_id.clone());
            }
        }
    }
    tx.resolve_policy_compile_limit_alerts(&defender_compiled_devices, now_ms).await?;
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
    let mut defender_compiled_devices = Vec::new();
    for device_id in &device_ids {
        if let Some(res) =
            compile_and_save_device_with_builtins(&mut tx, scope.tenant(), device_id, now_ms, &state.builtins).await?
        {
            if res.saved.hash_changed {
                changed_devices.push(device_id.clone());
            }
            if res.defender_compiled {
                defender_compiled_devices.push(device_id.clone());
            }
        }
    }
    tx.resolve_policy_compile_limit_alerts(&defender_compiled_devices, now_ms).await?;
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

/// Policy delivery decision for the live agent channel (`PR-95`, `MT-281` item 2, `PR-272`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPolicy {
    /// Frame to transmit.
    pub frame: PolicySet,
    /// `true` when this send overrides `PR-95` suppression and `policy_set_min_interval` for a `below_floor` refusal.
    pub below_floor_repush: bool,
    /// Accepted tenant exceptions `signed_ms` observed for this `below_floor` re-push (persisted on send).
    pub repush_exceptions_signed_ms: Option<u64>,
    /// Matching per-PC statement ID observed for this `below_floor` re-push (persisted on send).
    pub repush_statement_id: Option<String>,
}

/// Verified tenant and per-PC protection context for honest-server `policy.set` gating (`MT-287` item 2).
#[derive(Debug)]
pub struct ProtectionDeliveryGate<'a> {
    /// Whether the tenant is currently in signed-script mode.
    pub signed_script_mode: bool,
    /// Verified, unexpired tenant `protection_exceptions` items (empty when missing, expired, or signer key removed).
    pub tenant_exceptions: &'a [Exception],
    /// Verified, unexpired per-PC `policy_statement` matching `compiled.sha256` and this device's target, if any.
    pub verified_statement: Option<(Envelope, Vec<Exception>)>,
    /// Server wall-clock timestamp in milliseconds.
    pub now_ms: u64,
}

/// Decides whether `policy.set` should be delivered to a device given its persisted delivery state (`PR-95`,
/// `PR-108`, `PR-149`, `PR-175` item 3). Rate limiting (`policy_set_min_interval`) is checked separately by
/// the channel via [`crate::registry::ChannelRegistry`].
#[must_use]
pub fn pending_policy_set(delivery: &DevicePolicyDeliveryState) -> Option<PolicySet> {
    pending_policy_set_for_channel(delivery, false, None).map(|pending| pending.frame)
}

/// Channel-aware policy delivery decision incorporating `protection-floor.v1` statement attachment and the
/// `MT-281` item 2 `PR-95` re-push override for `below_floor` refusals.
#[must_use]
pub fn pending_policy_set_for_channel(
    delivery: &DevicePolicyDeliveryState,
    protection_floor_negotiated: bool,
    accepted_exceptions_signed_ms: Option<u64>,
) -> Option<PendingPolicy> {
    pending_policy_set_for_channel_with_gate(delivery, protection_floor_negotiated, accepted_exceptions_signed_ms, None)
}

/// Channel-aware policy delivery decision with `MT-287` item 2 honest-server gating and statement verification.
#[must_use]
pub fn pending_policy_set_for_channel_with_gate(
    delivery: &DevicePolicyDeliveryState,
    protection_floor_negotiated: bool,
    accepted_exceptions_signed_ms: Option<u64>,
    gate: Option<ProtectionDeliveryGate<'_>>,
) -> Option<PendingPolicy> {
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

    let compiled_hex = hex_encode(&compiled.sha256);
    let statement_matches_doc = delivery.policy_statement_sha256.as_deref() == Some(compiled_hex.as_str());
    let statement_verified = gate.as_ref().map_or(statement_matches_doc, |g| g.verified_statement.is_some());
    let matching_statement_id =
        delivery.policy_statement_id.as_deref().filter(|_| statement_matches_doc && statement_verified);

    let refused_this_doc = delivery.policy_refused_sha256 == Some(compiled.sha256);
    let same_hello =
        delivery.policy_hello_sha256.is_some() && delivery.policy_refused_hello_sha256 == delivery.policy_hello_sha256;
    let is_below_floor = delivery.policy_refused_settings.is_some();

    let mut below_floor_repush = false;
    let mut repush_exceptions_signed_ms = None;
    let mut repush_statement_id = None;

    if refused_this_doc && same_hello {
        if !protection_floor_negotiated || !is_below_floor {
            return None;
        }
        // MT-281 item 2: override PR-95 suppression and rate limit when newer exceptions were accepted on this
        // device or a different matching per-PC statement was attached.
        let newer_exceptions = accepted_exceptions_signed_ms
            .filter(|ms| delivery.policy_refused_exceptions_signed_ms.is_none_or(|prev| *ms > prev));
        let newer_statement =
            matching_statement_id.filter(|id| delivery.policy_refused_statement_id.as_deref() != Some(*id));
        if newer_exceptions.is_none() && newer_statement.is_none() {
            return None;
        }
        below_floor_repush = true;
        repush_exceptions_signed_ms = accepted_exceptions_signed_ms;
        repush_statement_id = matching_statement_id.map(str::to_owned);
    } else if refused_this_doc && is_below_floor && protection_floor_negotiated {
        repush_exceptions_signed_ms = accepted_exceptions_signed_ms;
        repush_statement_id = matching_statement_id.map(str::to_owned);
    }

    // MT-287 item 2: when `protection-floor.v1` is negotiated in signed-script mode, withhold `policy.set`
    // for new PCs (`reported_policy_sha256.is_none()`) below `Floor::start` and for uncovered `below_floor`
    // re-pushes. Already-enrolled PCs not refusing this document are never falsely withheld.
    if protection_floor_negotiated
        && let Some(ref gate) = gate
        && gate.signed_script_mode
        && let Ok(compiled_doc) = CompiledPolicyDocument::decode_canonical_bytes(
            &compiled.document,
            &Sha256Hex(compiled.sha256),
            &delivery.device_id,
            &delivery.policy_schemas,
        )
    {
        let mut combined: Vec<Exception> = gate.tenant_exceptions.to_vec();
        if let Some((_, pc_items)) = &gate.verified_statement {
            combined.extend(pc_items.iter().cloned());
        }
        let clocks = Clocks { signed_floor_ms: gate.now_ms, server_ms: Some(gate.now_ms), wall_ms: gate.now_ms };
        let values = Values::of(&compiled_doc);
        if delivery.reported_policy_sha256.is_none() {
            let present: Vec<&str> = compiled_doc.families.keys().map(String::as_str).collect();
            let floor = Floor::start(&present);
            if floor.judge(&values, &combined, &clocks).is_err() {
                return None;
            }
        }
        if refused_this_doc
            && is_below_floor
            && let Some(refused) = delivery.policy_refused_settings.as_deref()
            && !refused.is_empty()
            && !covers_refused_settings(&values, refused, &combined, &clocks)
        {
            return None;
        }
    }

    let statement: Option<Envelope> = if !protection_floor_negotiated {
        None
    } else if let Some(gate) = gate {
        gate.verified_statement.map(|(envelope, _)| envelope)
    } else if statement_matches_doc {
        delivery.policy_statement.as_deref().and_then(|text| json::decode(text.as_bytes(), EXCEPTIONS_BYTES * 2).ok())
    } else {
        None
    };

    Some(PendingPolicy {
        frame: PolicySet {
            version: compiled.version,
            sha256: Sha256Hex(compiled.sha256),
            document: Bytes(compiled.document.clone()),
            statement,
        },
        below_floor_repush,
        repush_exceptions_signed_ms,
        repush_statement_id,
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
