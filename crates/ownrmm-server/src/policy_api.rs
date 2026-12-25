//! Policy authoring, preview, assignments, tenant tags, device placement, and global policy routes (`P2.5a`;
//! `docs/spec/multi-tenancy.md`, `MT-63`, `MT-95`, `MT-96`, `MT-116` to `MT-120`; `docs/spec/threat-model.md`,
//! `TM-20`, `TM-23`, `TM-24`).

use std::collections::{BTreeMap, BTreeSet};

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    ActiveDevicePolicyInput, AuditRecord, CreatedPolicy, CreatedTag, ErrorKind, GlobalPolicySnapshot, Hold,
    PolicyAssignmentRow, PolicyRow, PolicyTarget, SaveCompiledPolicyInput, TagRow, TenantDefenderState, UpdatedPolicy,
    UpdatedTag,
};
use ownrmm_policy::{
    CompileError, CompiledPolicy, DefenderBuiltins, DefenderCompileInput, DefenderLayer, IMAGINED_DEVICE_ID_BYTES,
    WeakeningKind, WeakeningPass, compare_defender_device_with_builtins, compare_defender_global_policy_with_builtins,
    compare_defender_target_with_builtins, compile_defender_with_builtins, compile_for_device_with_builtins,
};
use ownrmm_proto::api::{
    ApiPolicyTarget, AssignPolicyRequest, CreatePolicyRequest, CreateTagRequest, DeviceEffectivePolicy,
    DevicePlacementInfo, DevicePlacementResponse, DevicePolicyPreview, DeviceRing, GlobalPolicyInfo,
    GlobalPolicyPreviewFinding, GlobalPolicyPreviewResponse, GlobalPolicyUpdateResponse, POLICY_REQUEST_BYTES, Page,
    PolicyAssignmentInfo, PolicyAssignmentResponse, PolicyCompileErrorKind, PolicyInfo, PolicyPreviewFinding,
    PolicyPreviewRequest, PolicyPreviewResponse, PolicySummary, PolicyUpdateResponse, PolicyWeakeningKind,
    PolicyWeakeningPass, PreviewGlobalPolicyRequest, SMALL_REQUEST_BYTES, TagInfo, TagUpdateResponse,
    TargetPolicyPreview, UpdateDevicePlacementRequest, UpdateGlobalPolicyRequest, UpdatePolicyRequest,
    UpdateTagRequest,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, b64_decode, b64_encode, hex_encode};
use ownrmm_proto::json::{MAX_INT, Value};
use ownrmm_proto::policy::{DEFENDER_FAMILY, DefenderPolicyDocument};

use crate::access::Granted;
use crate::authz::{Action, Condition, Facts};
use crate::entropy::new_id;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Bounds, Listener, Shared};
use crate::tenants::is_entity_name;

/// Path parameter naming a policy.
pub const POLICY_PARAMETER: &str = "policy_id";
/// Path parameter naming a policy assignment.
pub const ASSIGNMENT_PARAMETER: &str = "assignment_id";
/// Path parameter naming a tag.
pub const TAG_PARAMETER: &str = "tag_id";
/// Path parameter naming a device.
pub const DEVICE_PARAMETER: &str = "device_id";
/// Path parameter naming a global policy family.
pub const FAMILY_PARAMETER: &str = "family";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn named_id(parameters: &RawPathParams, key: &str) -> Result<Id, Refusal> {
    parameters.iter().find(|(name, _)| *name == key).and_then(|(_, v)| Id::parse(v).ok()).ok_or(Refusal::NotFound)
}

fn named_global_family(parameters: &RawPathParams) -> Result<&'static str, Refusal> {
    match parameters.iter().find(|(name, _)| *name == FAMILY_PARAMETER).map(|(_, v)| v) {
        Some(DEFENDER_FAMILY) => Ok(DEFENDER_FAMILY),
        _ => Err(Refusal::NotFound),
    }
}

fn is_valid_family(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..].iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn is_tag_name(text: &str) -> bool {
    (1..=64).contains(&text.len()) && text.trim() == text && !text.chars().any(char::is_control)
}

/// Strict `PR-17` unsigned integer query parser: `"0"` or `[1-9][0-9]*` bounded to `min..=MAX_INT`.
fn parse_u64_query(raw: &str, min: u64) -> Result<u64, Refusal> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refusal::BadRequest);
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(Refusal::BadRequest);
    }
    let parsed: u64 = raw.parse().map_err(|_| Refusal::BadRequest)?;
    if parsed < min || parsed > u64::try_from(MAX_INT).unwrap_or(u64::MAX) {
        return Err(Refusal::BadRequest);
    }
    Ok(parsed)
}

/// Strict signed 32-bit decimal query parser (`"0"` or `"-?[1-9][0-9]*"`).
fn parse_i32_query(raw: &str) -> Result<i32, Refusal> {
    if raw.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refusal::BadRequest);
    }
    if raw == "-0" || (digits.len() > 1 && digits.starts_with('0')) {
        return Err(Refusal::BadRequest);
    }
    raw.parse::<i32>().map_err(|_| Refusal::BadRequest)
}

fn parse_policy_cursor(cursor: &str) -> Result<(String, String), Refusal> {
    if cursor.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let bytes = b64_decode(cursor, 161).map_err(|_| Refusal::BadRequest)?;
    let text = String::from_utf8(bytes).map_err(|_| Refusal::BadRequest)?;
    let (family, name) = text.split_once(':').ok_or(Refusal::BadRequest)?;
    if !is_valid_family(family) || !is_entity_name(name) {
        return Err(Refusal::BadRequest);
    }
    Ok((family.to_owned(), name.to_owned()))
}

fn encode_policy_cursor(family: &str, name: &str) -> String {
    b64_encode(format!("{family}:{name}").as_bytes())
}

pub(crate) fn to_api_target(target: &PolicyTarget) -> ApiPolicyTarget {
    match target {
        PolicyTarget::Tenant => ApiPolicyTarget::Tenant {},
        PolicyTarget::Site(site_id) => ApiPolicyTarget::Site { site_id: site_id.clone() },
        PolicyTarget::Ring(ring) => ApiPolicyTarget::Ring { ring: *ring },
        PolicyTarget::Tag(tag_id) => ApiPolicyTarget::Tag { tag_id: tag_id.clone() },
        PolicyTarget::Device(device_id) => ApiPolicyTarget::Device { device_id: device_id.clone() },
    }
}

pub(crate) fn from_api_target(target: &ApiPolicyTarget) -> PolicyTarget {
    match target {
        ApiPolicyTarget::Tenant {} => PolicyTarget::Tenant,
        ApiPolicyTarget::Site { site_id } => PolicyTarget::Site(site_id.clone()),
        ApiPolicyTarget::Ring { ring } => PolicyTarget::Ring(*ring),
        ApiPolicyTarget::Tag { tag_id } => PolicyTarget::Tag(tag_id.clone()),
        ApiPolicyTarget::Device { device_id } => PolicyTarget::Device(device_id.clone()),
    }
}

fn ring_str(ring: DeviceRing) -> &'static str {
    match ring {
        DeviceRing::Canary => "canary",
        DeviceRing::Standard => "standard",
        DeviceRing::Critical => "critical",
    }
}

pub(crate) fn audit_target_fields(target: &PolicyTarget) -> (&'static str, Value) {
    match target {
        PolicyTarget::Tenant => ("tenant", Value::Null),
        PolicyTarget::Site(id) => ("site", Value::Str(id.as_str().to_owned())),
        PolicyTarget::Ring(r) => ("ring", Value::Str(ring_str(*r).to_owned())),
        PolicyTarget::Tag(id) => ("tag", Value::Str(id.as_str().to_owned())),
        PolicyTarget::Device(id) => ("device", Value::Str(id.as_str().to_owned())),
    }
}

fn map_pass(pass: WeakeningPass) -> PolicyWeakeningPass {
    match pass {
        WeakeningPass::Effective => PolicyWeakeningPass::Effective,
        WeakeningPass::LocksIgnored => PolicyWeakeningPass::LocksIgnored,
        WeakeningPass::GlobalDocument => PolicyWeakeningPass::GlobalDocument,
    }
}

fn map_kind(kind: WeakeningKind) -> PolicyWeakeningKind {
    match kind {
        WeakeningKind::ValueWeakened => PolicyWeakeningKind::ValueWeakened,
        WeakeningKind::BuiltinFloorToExplicit => PolicyWeakeningKind::BuiltinFloorToExplicit,
        WeakeningKind::EnforcementScopeRelaxed => PolicyWeakeningKind::EnforcementScopeRelaxed,
        WeakeningKind::ChoiceChanged => PolicyWeakeningKind::ChoiceChanged,
        WeakeningKind::SetGainedMembers => PolicyWeakeningKind::SetGainedMembers,
        WeakeningKind::LockRemoved => PolicyWeakeningKind::LockRemoved,
        WeakeningKind::LockWeakened => PolicyWeakeningKind::LockWeakened,
        WeakeningKind::LockScopeNarrowed => PolicyWeakeningKind::LockScopeNarrowed,
        WeakeningKind::UnknownSettingChanged => PolicyWeakeningKind::UnknownSettingChanged,
    }
}

fn doc_to_serde(doc: &DefenderPolicyDocument) -> serde_json::Value {
    doc.to_json_value().into()
}

fn doc_to_canonical_string(doc: &DefenderPolicyDocument) -> Result<String, Refusal> {
    let bytes = doc.encode_canonical().map_err(|_| Refusal::BadRequest)?;
    String::from_utf8(bytes).map_err(|_| Refusal::Internal)
}

fn parse_stored_defender(json_text: &str) -> Result<DefenderPolicyDocument, Refusal> {
    DefenderPolicyDocument::decode(json_text.as_bytes()).map_err(|_| Refusal::Internal)
}

fn tag_info(row: TagRow) -> TagInfo {
    TagInfo { id: row.id, name: row.name, priority: row.priority, created_ms: row.created_ms }
}

fn policy_info(row: PolicyRow, tenant_revision: u64) -> Result<PolicyInfo, Refusal> {
    let doc = parse_stored_defender(&row.document_json)?;
    Ok(PolicyInfo {
        id: row.id,
        family: row.family,
        name: row.name,
        version: row.version,
        document: doc_to_serde(&doc),
        updated_by: row.updated_by,
        updated_ms: row.updated_ms,
        tenant_revision,
    })
}

fn assignment_info(row: PolicyAssignmentRow) -> PolicyAssignmentInfo {
    PolicyAssignmentInfo {
        id: row.id,
        policy_id: row.policy_id,
        family: row.family,
        target: to_api_target(&row.target),
        assigned_by: row.assigned_by,
        assigned_ms: row.assigned_ms,
    }
}

fn global_policy_info(family: &str, snap: &GlobalPolicySnapshot) -> Result<GlobalPolicyInfo, Refusal> {
    match &snap.policy {
        Some(row) => {
            let doc = parse_stored_defender(&row.document_json)?;
            Ok(GlobalPolicyInfo {
                id: Some(row.id.clone()),
                family: row.family.clone(),
                version: row.version,
                global_policy_version: snap.global_policy_version,
                builtin_policy_version: snap.builtin_policy_version,
                document: doc_to_serde(&doc),
                updated_by: Some(row.updated_by.clone()),
                updated_ms: Some(row.updated_ms),
            })
        }
        None => Ok(GlobalPolicyInfo {
            id: None,
            family: family.to_owned(),
            version: 0,
            global_policy_version: snap.global_policy_version,
            builtin_policy_version: snap.builtin_policy_version,
            document: serde_json::Value::Object(serde_json::Map::new()),
            updated_by: None,
            updated_ms: None,
        }),
    }
}

fn check_optional_revisions(
    base_tenant_revision: Option<u64>,
    current_tenant_revision: u64,
    base_global_version: Option<u64>,
    current_global_version: u64,
) -> Result<(), Refusal> {
    if let Some(expected) = base_tenant_revision
        && expected != current_tenant_revision
    {
        return Err(Refusal::Conflict);
    }
    if let Some(expected) = base_global_version
        && expected != current_global_version
    {
        return Err(Refusal::Conflict);
    }
    Ok(())
}

// ------------------------------------------------------------------- shared cascade simulation engine

/// Enforces `MT-121.3` fail-closed exact built-in version match on every operator compile, preview, and
/// weakening-judgement path (`503 unavailable` when `db_builtin_version != server.builtins.version`).
fn check_builtin_version(state: &Shared, db_builtin_version: u64) -> Result<(), Refusal> {
    if db_builtin_version == state.builtins.version {
        return Ok(());
    }
    if db_builtin_version < state.builtins.version {
        state.recompiler.request_sweep();
        state.log.warn(
            "policy_builtin_version_unsynced",
            &[
                ("db_version", crate::log::Value::Number(db_builtin_version)),
                ("server_version", crate::log::Value::Number(state.builtins.version)),
            ],
        );
    } else {
        state.log.error(
            "policy_builtin_version_ahead",
            &[
                ("db_version", crate::log::Value::Number(db_builtin_version)),
                ("server_version", crate::log::Value::Number(state.builtins.version)),
            ],
        );
    }
    Err(Refusal::Unavailable)
}

#[derive(Clone)]
struct ParsedGlobalSnapshot {
    global_policy_version: u64,
    builtin_policy_version: u64,
    builtins: DefenderBuiltins,
    defender: Option<(Id, u64, DefenderPolicyDocument)>,
}

impl ParsedGlobalSnapshot {
    fn from_raw(state: &Shared, raw: &GlobalPolicySnapshot) -> Result<Self, Refusal> {
        check_builtin_version(state, raw.builtin_policy_version)?;
        let defender = match &raw.policy {
            Some(row) => Some((row.id.clone(), row.version, parse_stored_defender(&row.document_json)?)),
            None => None,
        };
        Ok(Self {
            global_policy_version: raw.global_policy_version,
            builtin_policy_version: raw.builtin_policy_version,
            builtins: state.builtins.clone(),
            defender,
        })
    }
}

#[derive(Clone)]
struct ParsedTenantState {
    policies: BTreeMap<Id, (u64, DefenderPolicyDocument)>,
    assignments: Vec<(PolicyTarget, Id)>,
    tags: BTreeMap<Id, i32>,
}

impl ParsedTenantState {
    fn from_raw(raw: &TenantDefenderState) -> Result<Self, Refusal> {
        let mut policies = BTreeMap::new();
        for (id, row) in &raw.policies {
            policies.insert(id.clone(), (row.version, parse_stored_defender(&row.document_json)?));
        }
        let assignments = raw.assignments.iter().map(|a| (a.target.clone(), a.policy_id.clone())).collect();
        let tags = raw.tags.iter().map(|(id, row)| (id.clone(), row.priority)).collect();
        Ok(Self { policies, assignments, tags })
    }

    fn policy_for(&self, target: &PolicyTarget) -> Option<(&Id, u64, &DefenderPolicyDocument)> {
        let (_, policy_id) = self.assignments.iter().find(|(t, _)| t == target)?;
        let (ver, doc) = self.policies.get(policy_id)?;
        Some((policy_id, *ver, doc))
    }

    fn build_device_input(
        &self,
        tenant_id: &Id,
        global: &ParsedGlobalSnapshot,
        device_id: &Id,
        site_id: &Id,
        ring: DeviceRing,
        tag_ids: &[Id],
    ) -> DefenderCompileInput {
        let mut layers = Vec::new();
        if let Some((pid, ver, doc)) = &global.defender {
            layers.push(DefenderLayer::global(pid.clone(), *ver, doc.clone()));
        }
        if let Some((pid, ver, doc)) = self.policy_for(&PolicyTarget::Tenant) {
            layers.push(DefenderLayer::tenant(tenant_id, pid.clone(), ver, doc.clone()));
        }
        if let Some((pid, ver, doc)) = self.policy_for(&PolicyTarget::Site(site_id.clone())) {
            layers.push(DefenderLayer::site(site_id, pid.clone(), ver, doc.clone()));
        }
        if let Some((pid, ver, doc)) = self.policy_for(&PolicyTarget::Ring(ring)) {
            layers.push(DefenderLayer::ring(ring, pid.clone(), ver, doc.clone()));
        }
        for tag_id in tag_ids {
            if let Some(&priority) = self.tags.get(tag_id)
                && let Some((pid, ver, doc)) = self.policy_for(&PolicyTarget::Tag(tag_id.clone()))
            {
                layers.push(DefenderLayer::tag(tag_id, priority, pid.clone(), ver, doc.clone()));
            }
        }
        if let Some((pid, ver, doc)) = self.policy_for(&PolicyTarget::Device(device_id.clone())) {
            layers.push(DefenderLayer::device(device_id, pid.clone(), ver, doc.clone()));
        }
        DefenderCompileInput { device_id: device_id.clone(), builtin_version: global.builtin_policy_version, layers }
    }

    fn build_target_layers(
        &self,
        tenant_id: &Id,
        global: &ParsedGlobalSnapshot,
        target: &PolicyTarget,
    ) -> (Id, Vec<DefenderLayer>) {
        let mut layers = Vec::new();
        if let Some((pid, ver, doc)) = &global.defender {
            layers.push(DefenderLayer::global(pid.clone(), *ver, doc.clone()));
        }
        if let Some((pid, ver, doc)) = self.policy_for(&PolicyTarget::Tenant) {
            layers.push(DefenderLayer::tenant(tenant_id, pid.clone(), ver, doc.clone()));
        }
        let dev_id = match target {
            PolicyTarget::Tenant => Id::from_bytes(IMAGINED_DEVICE_ID_BYTES),
            PolicyTarget::Site(site_id) => {
                if let Some((pid, ver, doc)) = self.policy_for(target) {
                    layers.push(DefenderLayer::site(site_id, pid.clone(), ver, doc.clone()));
                }
                Id::from_bytes(IMAGINED_DEVICE_ID_BYTES)
            }
            PolicyTarget::Ring(ring) => {
                if let Some((pid, ver, doc)) = self.policy_for(target) {
                    layers.push(DefenderLayer::ring(*ring, pid.clone(), ver, doc.clone()));
                }
                Id::from_bytes(IMAGINED_DEVICE_ID_BYTES)
            }
            PolicyTarget::Tag(tag_id) => {
                if let Some(&priority) = self.tags.get(tag_id)
                    && let Some((pid, ver, doc)) = self.policy_for(target)
                {
                    layers.push(DefenderLayer::tag(tag_id, priority, pid.clone(), ver, doc.clone()));
                }
                Id::from_bytes(IMAGINED_DEVICE_ID_BYTES)
            }
            PolicyTarget::Device(device_id) => {
                if let Some((pid, ver, doc)) = self.policy_for(target) {
                    layers.push(DefenderLayer::device(device_id, pid.clone(), ver, doc.clone()));
                }
                device_id.clone()
            }
        };
        (dev_id, layers)
    }
}

fn device_matches_target(dev: &ActiveDevicePolicyInput, tags: &[Id], target: &PolicyTarget) -> bool {
    match target {
        PolicyTarget::Tenant => true,
        PolicyTarget::Site(site_id) => &dev.site_id == site_id,
        PolicyTarget::Ring(ring) => dev.ring == *ring,
        PolicyTarget::Tag(tag_id) => tags.contains(tag_id),
        PolicyTarget::Device(device_id) => &dev.device_id == device_id,
    }
}

struct DeliveryCompile {
    device_id: Id,
    compiled: CompiledPolicy,
    unsupported_families: Vec<String>,
}

struct EvaluatedChange {
    weakens_defender: bool,
    affected_device_count: u64,
    changed_device_count: u64,
    weakened_device_count: u64,
    empty_target_evaluated: bool,
    empty_target_weakened: bool,
    findings: Vec<PolicyPreviewFinding>,
    findings_truncated: bool,
    sample_devices: Vec<DevicePolicyPreview>,
    sample_devices_truncated: bool,
    target_previews: Vec<TargetPolicyPreview>,
    target_previews_truncated: bool,
    delivery_compiles: Vec<DeliveryCompile>,
}

fn map_compile_err(err: CompileError) -> Refusal {
    match err {
        CompileError::SetLimitExceeded { .. } | CompileError::DocumentTooLarge { .. } => Refusal::Conflict,
        _ => Refusal::Internal,
    }
}

#[expect(clippy::too_many_arguments, reason = "pure evaluation helper shared between preview and commit")]
fn evaluate_tenant_change(
    tenant_id: &Id,
    global: &ParsedGlobalSnapshot,
    before_state: &ParsedTenantState,
    after_state: &ParsedTenantState,
    affected_devices: &[ActiveDevicePolicyInput],
    before_device_tags: &BTreeMap<Id, Vec<Id>>,
    placement_override: Option<(&Id, &Id, DeviceRing, &[Id])>,
    affected_targets: &[PolicyTarget],
    build_preview: bool,
    bounds: &Bounds,
) -> Result<EvaluatedChange, Refusal> {
    let mut findings_map: BTreeMap<(String, PolicyWeakeningPass, PolicyWeakeningKind), (u64, bool)> = BTreeMap::new();
    let mut changed_device_count: u64 = 0;
    let mut weakened_device_count: u64 = 0;
    let mut sample_devices = Vec::new();
    let mut sample_devices_truncated = false;
    let mut delivery_compiles = Vec::with_capacity(if build_preview { 0 } else { affected_devices.len() });

    for dev in affected_devices {
        let before_tags = before_device_tags.get(&dev.device_id).map_or(&[][..], Vec::as_slice);
        let (after_site, after_ring, after_tags) = match placement_override {
            Some((ov_dev, ov_site, ov_ring, ov_tags)) if ov_dev == &dev.device_id => (ov_site, ov_ring, ov_tags),
            _ => (&dev.site_id, dev.ring, before_tags),
        };

        let before_input =
            before_state.build_device_input(tenant_id, global, &dev.device_id, &dev.site_id, dev.ring, before_tags);
        let after_input =
            after_state.build_device_input(tenant_id, global, &dev.device_id, after_site, after_ring, after_tags);

        let cmp = compare_defender_device_with_builtins(&before_input, &after_input, &global.builtins)
            .map_err(map_compile_err)?;
        let hash_changed = cmp.before_sha256.as_ref() != Some(&cmp.after.sha256);
        let weakens = cmp.report.is_weakening();
        if hash_changed {
            changed_device_count += 1;
        }
        if weakens {
            weakened_device_count += 1;
            let mut seen_this_device = BTreeSet::new();
            for f in &cmp.report.findings {
                let key = (f.setting.clone(), map_pass(f.pass), map_kind(f.kind));
                if seen_this_device.insert(key.clone()) {
                    findings_map.entry(key).or_insert((0, false)).0 += 1;
                }
            }
        }

        if build_preview {
            if sample_devices.len() < bounds.policy_preview_sample_devices_max {
                sample_devices.push(DevicePolicyPreview {
                    device_id: dev.device_id.clone(),
                    before_sha256: cmp.before_sha256.map(|h| h.to_string()),
                    after_sha256: cmp.after.sha256.to_string(),
                    hash_changed,
                    weakens,
                    after_document: cmp.after.document.to_json_value().into(),
                });
            } else {
                sample_devices_truncated = true;
            }
        } else {
            let compiled = compile_for_device_with_builtins(&after_input, &dev.policy_schemas, &global.builtins)
                .map_err(map_compile_err)?;
            let mut unsupported_families = Vec::new();
            if !compiled.document.families.contains_key(DEFENDER_FAMILY) {
                unsupported_families.push(DEFENDER_FAMILY.to_owned());
            }
            delivery_compiles.push(DeliveryCompile {
                device_id: dev.device_id.clone(),
                compiled,
                unsupported_families,
            });
        }
    }

    // Deduplicate and deterministically sort affected targets for target-baseline evaluation (`MT-117.3`).
    let mut unique_targets: BTreeMap<ApiPolicyTarget, PolicyTarget> = BTreeMap::new();
    for t in affected_targets {
        unique_targets.insert(to_api_target(t), t.clone());
    }

    let mut empty_target_evaluated = false;
    let mut empty_target_weakened = false;
    let mut any_target_weakened = false;
    let mut target_previews = Vec::new();
    let mut target_previews_truncated = false;

    for (api_target, target) in unique_targets {
        let matched_any = affected_devices.iter().any(|dev| {
            let tags = before_device_tags.get(&dev.device_id).map_or(&[][..], Vec::as_slice);
            device_matches_target(dev, tags, &target)
        });
        let empty_scope = !matched_any;
        // Skip synthetic target baseline ONLY for active `Device` targets (already evaluated in full above).
        if matches!(target, PolicyTarget::Device(_)) && !empty_scope {
            continue;
        }
        let (before_dev_id, before_layers) = before_state.build_target_layers(tenant_id, global, &target);
        let (_after_dev_id, after_layers) = after_state.build_target_layers(tenant_id, global, &target);
        let cmp = compare_defender_target_with_builtins(before_dev_id, before_layers, after_layers, &global.builtins)
            .map_err(map_compile_err)?;
        let hash_changed = cmp.before_sha256.as_ref() != Some(&cmp.after.sha256);
        let weakens = cmp.report.is_weakening();
        if empty_scope {
            empty_target_evaluated = true;
            if weakens {
                empty_target_weakened = true;
            }
        }
        if weakens {
            any_target_weakened = true;
            for f in &cmp.report.findings {
                let key = (f.setting.clone(), map_pass(f.pass), map_kind(f.kind));
                findings_map.entry(key).or_insert((0, false)).1 = true;
            }
        }
        if build_preview {
            if target_previews.len() < bounds.policy_preview_targets_max {
                target_previews.push(TargetPolicyPreview {
                    target: api_target,
                    empty_scope,
                    before_sha256: cmp.before_sha256.map(|h| h.to_string()),
                    after_sha256: cmp.after.sha256.to_string(),
                    hash_changed,
                    weakens,
                    after_document: cmp.after.document.to_json_value().into(),
                });
            } else {
                target_previews_truncated = true;
            }
        }
    }

    let findings_truncated = findings_map.len() > bounds.policy_preview_findings_max;
    let findings = findings_map
        .into_iter()
        .take(bounds.policy_preview_findings_max)
        .map(|((setting, pass, kind), (device_count, includes_target_baseline))| PolicyPreviewFinding {
            setting,
            pass,
            kind,
            device_count,
            includes_target_baseline,
        })
        .collect();

    Ok(EvaluatedChange {
        weakens_defender: weakened_device_count > 0 || any_target_weakened,
        affected_device_count: u64::try_from(affected_devices.len()).unwrap_or(u64::MAX),
        changed_device_count,
        weakened_device_count,
        empty_target_evaluated,
        empty_target_weakened,
        findings,
        findings_truncated,
        sample_devices,
        sample_devices_truncated,
        target_previews,
        target_previews_truncated,
        delivery_compiles,
    })
}

async fn persist_delivery_compiles(
    tx: &mut ownrmm_db::TenantTx,
    compiles: &[DeliveryCompile],
    global: &ParsedGlobalSnapshot,
    now_ms: u64,
    state: &Shared,
) -> Result<(u64, Vec<Id>, Option<(u64, String)>), Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut changed_devices = Vec::new();
    let mut defender_compiled_devices = Vec::new();
    let mut last_saved = None;
    for item in compiles {
        let row_id = new_id().map_err(|_| Refusal::Internal)?;
        let saved = tx
            .save_compiled_policy(&SaveCompiledPolicyInput {
                row_id,
                device_id: item.device_id.clone(),
                sha256: item.compiled.sha256.0,
                document: &item.compiled.canonical_bytes,
                unsupported_families: &item.unsupported_families,
                global_policy_version: global.global_policy_version,
                builtin_policy_version: global.builtin_policy_version,
                compiled_ms: now_ms,
            })
            .await
            .map_err(failed)?;
        if saved.hash_changed {
            changed_devices.push(item.device_id.clone());
        }
        if !item.unsupported_families.iter().any(|f| f == DEFENDER_FAMILY) {
            defender_compiled_devices.push(item.device_id.clone());
        }
        last_saved = Some((saved.version, item.compiled.sha256.to_string()));
    }
    // MT-119, MT-123.2: single ascending-ID batch resolution at Place::Alert strictly AFTER all
    // Place::CompiledPolicy upserts complete and before TenantHead (place 14).
    tx.resolve_policy_compile_limit_alerts(&defender_compiled_devices, now_ms).await.map_err(failed)?;
    let compiled_count = u64::try_from(compiles.len()).unwrap_or(u64::MAX);
    Ok((compiled_count, changed_devices, last_saved))
}

fn wake_devices(channels: &crate::registry::ChannelRegistry, devices: &[Id]) {
    for device_id in devices {
        channels.wake_policy(device_id);
    }
}

// ------------------------------------------------------------------- tenant policy routes

#[derive(Default)]
struct PoliciesListQuery {
    family: Option<String>,
    after: Option<(String, String)>,
}

fn parse_policies_list_query(query: Option<&str>) -> Result<PoliciesListQuery, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(PoliciesListQuery::default());
    };
    let mut parsed = PoliciesListQuery::default();
    for pair in query.split('&') {
        let (key, val) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if val.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "family" => {
                if parsed.family.is_some() || !is_valid_family(val) {
                    return Err(Refusal::BadRequest);
                }
                parsed.family = Some(val.to_owned());
            }
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.after = Some(parse_policy_cursor(val)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(parsed)
}

/// `GET /api/v1/tenants/{tenant_id}/policies` (`MT-116`, `MT-118`).
pub async fn list_policies(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_list_policies(&state.0, granted, request.uri().query()).await)
}

async fn try_list_policies(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_policies_list_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.policies_page;
    let mut reading = cleared.tenant_read(state).await?;
    let after_ref = query.after.as_ref().map(|(f, n)| (f.as_str(), n.as_str()));
    let found = reading.tx.policies_page(query.family.as_deref(), after_ref, page).await.map_err(failed)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| encode_policy_cursor(&last.family, &last.name));
    let items: Vec<PolicySummary> = found
        .into_iter()
        .map(|row| PolicySummary {
            id: row.id,
            family: row.family,
            name: row.name,
            version: row.version,
            updated_by: row.updated_by,
            updated_ms: row.updated_ms,
        })
        .collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `POST /api/v1/tenants/{tenant_id}/policies` (`MT-116`, `MT-118`, `MT-119`, `MT-120`).
pub async fn create_policy(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_create_policy(&state.0, granted, request_body).await)
}

async fn try_create_policy(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::WeakensDefender))?;
    let req: CreatePolicyRequest = respond::read_json(request_body, POLICY_REQUEST_BYTES).await?;
    if req.family != DEFENDER_FAMILY || !is_entity_name(&req.name) {
        return Err(Refusal::BadRequest);
    }
    let doc = DefenderPolicyDocument::from_serde_value(&req.document).map_err(|_| Refusal::BadRequest)?;
    let canonical_json = doc_to_canonical_string(&doc)?;
    let policy_id = new_id().map_err(|_| Refusal::Internal)?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let tenant_revision = change.tx.tenant_policy_revision().await.map_err(failed)?;
    let created = match change
        .tx
        .create_policy_bounded(
            &policy_id,
            &req.family,
            &req.name,
            &canonical_json,
            &actor,
            now_ms,
            state.bounds.policies_per_tenant,
        )
        .await
        .map_err(failed)?
    {
        CreatedPolicy::Created(row) => row,
        CreatedPolicy::DuplicateName | CreatedPolicy::LimitReached => return Err(Refusal::Conflict),
    };
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "policy.create".to_owned(),
        target: Some(("policy".to_owned(), Some(created.id.clone()))),
        detail: BTreeMap::from([
            ("family".to_owned(), Value::Str(created.family.clone())),
            ("name".to_owned(), Value::Str(created.name.clone())),
            ("version".to_owned(), Value::Int(i64::try_from(created.version).unwrap_or(i64::MAX))),
        ]),
    });
    change.commit(state).await?;
    Ok(respond::body(StatusCode::CREATED, &policy_info(created, tenant_revision)?))
}

/// `GET /api/v1/tenants/{tenant_id}/policies/{policy_id}` (`MT-116`, `MT-118`).
pub async fn show_policy(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show_policy(&state.0, granted, &parameters).await)
}

async fn try_show_policy(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let policy_id = named_id(parameters, POLICY_PARAMETER)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let rev = reading.tx.tenant_policy_revision().await.map_err(failed)?;
    let row = reading.tx.policy_by_id(&policy_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &policy_info(row, rev)?))
}

/// `PUT /api/v1/tenants/{tenant_id}/policies/{policy_id}` (`MT-116` to `MT-120`).
pub async fn update_policy(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_update_policy(&state.0, granted, &parameters, request_body).await)
}

async fn try_update_policy(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::WeakensDefender))?;
    let policy_id = named_id(parameters, POLICY_PARAMETER)?;
    let req: UpdatePolicyRequest = respond::read_json(request_body, POLICY_REQUEST_BYTES).await?;
    if !is_entity_name(&req.name) || req.base_version == 0 {
        return Err(Refusal::BadRequest);
    }
    let after_doc = DefenderPolicyDocument::from_serde_value(&req.document).map_err(|_| Refusal::BadRequest)?;
    let after_canonical = doc_to_canonical_string(&after_doc)?;
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let raw_global = change.tx.load_global_policy_snapshot(DEFENDER_FAMILY).await.map_err(failed)?;
    let global = ParsedGlobalSnapshot::from_raw(state, &raw_global)?;
    let raw_tenant = change.tx.load_tenant_defender_state().await.map_err(failed)?;
    let existing = raw_tenant.policies.get(&policy_id).cloned().ok_or(Refusal::NotFound)?;

    if existing.version != req.base_version {
        return Err(Refusal::Conflict);
    }
    check_optional_revisions(
        req.base_tenant_revision,
        raw_tenant.policy_revision,
        req.base_global_version,
        global.global_policy_version,
    )?;

    let before_doc = parse_stored_defender(&existing.document_json)?;
    let doc_changed = before_doc != after_doc;
    let name_changed = existing.name != req.name;
    if !doc_changed && !name_changed {
        let info = policy_info(existing, raw_tenant.policy_revision)?;
        change.commit(state).await?;
        return Ok(respond::body(
            StatusCode::OK,
            &PolicyUpdateResponse { policy: info, weakened: false, compiled_devices: 0, changed_devices: 0 },
        ));
    }

    if !doc_changed {
        // Cosmetic name-only rename: keeps `version` and `tenants.policy_revision` unchanged (`MT-117.1`).
        let updated = match change
            .tx
            .update_policy_row(&policy_id, &existing.family, &req.name, &after_canonical, false, &actor, now_ms)
            .await
            .map_err(failed)?
        {
            UpdatedPolicy::Updated(row) => row,
            UpdatedPolicy::DuplicateName => return Err(Refusal::Conflict),
        };
        change.tx.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(actor),
            action: "policy.update".to_owned(),
            target: Some(("policy".to_owned(), Some(updated.id.clone()))),
            detail: BTreeMap::from([
                ("changed_devices".to_owned(), Value::Int(0)),
                ("compiled_devices".to_owned(), Value::Int(0)),
                ("family".to_owned(), Value::Str(updated.family.clone())),
                ("name".to_owned(), Value::Str(updated.name.clone())),
                ("previous_name".to_owned(), Value::Str(existing.name)),
                ("previous_version".to_owned(), Value::Int(i64::try_from(existing.version).unwrap_or(i64::MAX))),
                ("version".to_owned(), Value::Int(i64::try_from(updated.version).unwrap_or(i64::MAX))),
                ("weakened".to_owned(), Value::Bool(false)),
            ]),
        });
        let info = policy_info(updated, raw_tenant.policy_revision)?;
        change.commit(state).await?;
        return Ok(respond::body(
            StatusCode::OK,
            &PolicyUpdateResponse { policy: info, weakened: false, compiled_devices: 0, changed_devices: 0 },
        ));
    }

    let targets: Vec<PolicyTarget> =
        raw_tenant.assignments.iter().filter(|a| a.policy_id == policy_id).map(|a| a.target.clone()).collect();
    let affected_devices = change.tx.lock_active_devices_for_targets(&targets).await.map_err(failed)?;
    let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
    let device_tags = change.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;

    let before_state = ParsedTenantState::from_raw(&raw_tenant)?;
    let mut after_state = before_state.clone();
    after_state.policies.insert(policy_id.clone(), (existing.version + 1, after_doc));

    let eval = evaluate_tenant_change(
        &tenant_id,
        &global,
        &before_state,
        &after_state,
        &affected_devices,
        &device_tags,
        None,
        &targets,
        false,
        &state.bounds,
    )?;

    let facts = if eval.weakens_defender {
        Facts::none().holds(Condition::WeakensDefender)
    } else {
        Facts::none().rules_out(Condition::WeakensDefender)
    };
    change.rejudge(Action::EditPolicy, facts, state)?;

    let updated = match change
        .tx
        .update_policy_row(&policy_id, &existing.family, &req.name, &after_canonical, true, &actor, now_ms)
        .await
        .map_err(failed)?
    {
        UpdatedPolicy::Updated(row) => row,
        UpdatedPolicy::DuplicateName => return Err(Refusal::Conflict),
    };
    let new_rev = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, &eval.delivery_compiles, &global, now_ms, state).await?;
    let changed_devices = u64::try_from(changed_ids.len()).unwrap_or(u64::MAX);

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "policy.update".to_owned(),
        target: Some(("policy".to_owned(), Some(updated.id.clone()))),
        detail: BTreeMap::from([
            ("changed_devices".to_owned(), Value::Int(i64::try_from(changed_devices).unwrap_or(i64::MAX))),
            ("compiled_devices".to_owned(), Value::Int(i64::try_from(compiled_devices).unwrap_or(i64::MAX))),
            ("family".to_owned(), Value::Str(updated.family.clone())),
            ("name".to_owned(), Value::Str(updated.name.clone())),
            ("previous_name".to_owned(), Value::Str(existing.name)),
            ("previous_version".to_owned(), Value::Int(i64::try_from(existing.version).unwrap_or(i64::MAX))),
            ("version".to_owned(), Value::Int(i64::try_from(updated.version).unwrap_or(i64::MAX))),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
        ]),
    });

    let info = policy_info(updated, new_rev)?;
    let channels = state.channels.clone();
    change
        .commit_then(state, move || {
            wake_devices(&channels, &changed_ids);
        })
        .await?;
    Ok(respond::body(
        StatusCode::OK,
        &PolicyUpdateResponse { policy: info, weakened: eval.weakens_defender, compiled_devices, changed_devices },
    ))
}

#[derive(Default)]
struct DeletePolicyQuery {
    base_version: Option<u64>,
    base_tenant_revision: Option<u64>,
    base_global_version: Option<u64>,
}

fn parse_delete_policy_query(query: Option<&str>) -> Result<DeletePolicyQuery, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Err(Refusal::BadRequest);
    };
    let mut parsed = DeletePolicyQuery::default();
    for pair in query.split('&') {
        let (key, val) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        match key {
            "base_version" => {
                if parsed.base_version.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.base_version = Some(parse_u64_query(val, 1)?);
            }
            "base_tenant_revision" => {
                if parsed.base_tenant_revision.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.base_tenant_revision = Some(parse_u64_query(val, 0)?);
            }
            "base_global_version" => {
                if parsed.base_global_version.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.base_global_version = Some(parse_u64_query(val, 0)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    if parsed.base_version.is_none() {
        return Err(Refusal::BadRequest);
    }
    Ok(parsed)
}

/// `DELETE /api/v1/tenants/{tenant_id}/policies/{policy_id}` (`MT-116` to `MT-120`).
pub async fn delete_policy(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_delete_policy(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_delete_policy(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::WeakensDefender))?;
    let policy_id = named_id(parameters, POLICY_PARAMETER)?;
    let query = parse_delete_policy_query(query)?;
    let expected_version = query.base_version.ok_or(Refusal::BadRequest)?;
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let raw_global = change.tx.load_global_policy_snapshot(DEFENDER_FAMILY).await.map_err(failed)?;
    let global = ParsedGlobalSnapshot::from_raw(state, &raw_global)?;
    let raw_tenant = change.tx.load_tenant_defender_state().await.map_err(failed)?;
    let existing = raw_tenant.policies.get(&policy_id).cloned().ok_or(Refusal::NotFound)?;

    if existing.version != expected_version {
        return Err(Refusal::Conflict);
    }
    check_optional_revisions(
        query.base_tenant_revision,
        raw_tenant.policy_revision,
        query.base_global_version,
        global.global_policy_version,
    )?;

    let targets: Vec<PolicyTarget> =
        raw_tenant.assignments.iter().filter(|a| a.policy_id == policy_id).map(|a| a.target.clone()).collect();
    let affected_devices = change.tx.lock_active_devices_for_targets(&targets).await.map_err(failed)?;
    let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
    let device_tags = change.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;

    let before_state = ParsedTenantState::from_raw(&raw_tenant)?;
    let mut after_state = before_state.clone();
    after_state.policies.remove(&policy_id);
    after_state.assignments.retain(|(_, pid)| pid != &policy_id);

    let eval = evaluate_tenant_change(
        &tenant_id,
        &global,
        &before_state,
        &after_state,
        &affected_devices,
        &device_tags,
        None,
        &targets,
        false,
        &state.bounds,
    )?;

    let facts = if eval.weakens_defender {
        Facts::none().holds(Condition::WeakensDefender)
    } else {
        Facts::none().rules_out(Condition::WeakensDefender)
    };
    change.rejudge(Action::EditPolicy, facts, state)?;

    let (deleted, assignments_removed) =
        change.tx.delete_policy_with_assignments(&policy_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let _ = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, &eval.delivery_compiles, &global, now_ms, state).await?;
    let changed_devices = u64::try_from(changed_ids.len()).unwrap_or(u64::MAX);

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "policy.delete".to_owned(),
        target: Some(("policy".to_owned(), Some(deleted.id))),
        detail: BTreeMap::from([
            ("assignments_removed".to_owned(), Value::Int(i64::try_from(assignments_removed).unwrap_or(i64::MAX))),
            ("changed_devices".to_owned(), Value::Int(i64::try_from(changed_devices).unwrap_or(i64::MAX))),
            ("compiled_devices".to_owned(), Value::Int(i64::try_from(compiled_devices).unwrap_or(i64::MAX))),
            ("family".to_owned(), Value::Str(deleted.family)),
            ("name".to_owned(), Value::Str(deleted.name)),
            ("version".to_owned(), Value::Int(i64::try_from(deleted.version).unwrap_or(i64::MAX))),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
        ]),
    });

    let channels = state.channels.clone();
    change
        .commit_then(state, move || {
            wake_devices(&channels, &changed_ids);
        })
        .await?;
    Ok(respond::no_content())
}

// ------------------------------------------------------------------- tenant policy assignment routes

#[derive(Default)]
struct AssignmentsListQuery {
    family: Option<String>,
    policy_id: Option<Id>,
    level: Option<String>,
    after: Option<Id>,
}

fn parse_assignments_list_query(query: Option<&str>) -> Result<AssignmentsListQuery, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(AssignmentsListQuery::default());
    };
    let mut parsed = AssignmentsListQuery::default();
    for pair in query.split('&') {
        let (key, val) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if val.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "family" => {
                if parsed.family.is_some() || !is_valid_family(val) {
                    return Err(Refusal::BadRequest);
                }
                parsed.family = Some(val.to_owned());
            }
            "policy_id" => {
                if parsed.policy_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.policy_id = Some(Id::parse(val).map_err(|_| Refusal::BadRequest)?);
            }
            "level" => {
                if parsed.level.is_some() || !matches!(val, "tenant" | "site" | "ring" | "tag" | "device") {
                    return Err(Refusal::BadRequest);
                }
                parsed.level = Some(val.to_owned());
            }
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.after = Some(Id::parse(val).map_err(|_| Refusal::BadRequest)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(parsed)
}

/// `GET /api/v1/tenants/{tenant_id}/policy-assignments` (`MT-116`, `MT-118`).
pub async fn list_assignments(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_list_assignments(&state.0, granted, request.uri().query()).await)
}

async fn try_list_assignments(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_assignments_list_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.policy_assignments_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading
        .tx
        .policy_assignments_page(
            query.family.as_deref(),
            query.policy_id.as_ref(),
            query.level.as_deref(),
            query.after.as_ref(),
            page,
        )
        .await
        .map_err(failed)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| last.id.as_str().to_owned());
    let items: Vec<PolicyAssignmentInfo> = found.into_iter().map(assignment_info).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

async fn validate_assignment_target(
    tx: &mut ownrmm_db::TenantTx,
    target: &PolicyTarget,
    state: &Shared,
) -> Result<(), Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    match target {
        PolicyTarget::Tenant | PolicyTarget::Ring(_) => Ok(()),
        PolicyTarget::Site(site_id) => {
            if !tx.site_exists(site_id).await.map_err(failed)? {
                return Err(Refusal::NotFound);
            }
            Ok(())
        }
        PolicyTarget::Tag(tag_id) => {
            if tx.tag_by_id(tag_id).await.map_err(failed)?.is_none() {
                return Err(Refusal::NotFound);
            }
            Ok(())
        }
        PolicyTarget::Device(device_id) => match tx.device_revoked_status(device_id).await.map_err(failed)? {
            None => Err(Refusal::NotFound),
            Some(true) => Err(Refusal::Conflict),
            Some(false) => Ok(()),
        },
    }
}

/// `PUT /api/v1/tenants/{tenant_id}/policy-assignments` (`MT-116` to `MT-120`).
pub async fn assign_policy(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_assign_policy(&state.0, granted, request_body).await)
}

async fn try_assign_policy(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::WeakensDefender))?;
    let req: AssignPolicyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    if req.base_policy_version == 0 {
        return Err(Refusal::BadRequest);
    }
    let target = from_api_target(&req.target);
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let raw_global = change.tx.load_global_policy_snapshot(DEFENDER_FAMILY).await.map_err(failed)?;
    let global = ParsedGlobalSnapshot::from_raw(state, &raw_global)?;
    let raw_tenant = change.tx.load_tenant_defender_state().await.map_err(failed)?;

    let policy = raw_tenant.policies.get(&req.policy_id).cloned().ok_or(Refusal::NotFound)?;
    validate_assignment_target(&mut change.tx, &target, state).await?;

    if policy.version != req.base_policy_version {
        return Err(Refusal::Conflict);
    }
    check_optional_revisions(
        req.base_tenant_revision,
        raw_tenant.policy_revision,
        req.base_global_version,
        global.global_policy_version,
    )?;

    if let Some(existing) = raw_tenant.assignments.iter().find(|a| a.target == target && a.policy_id == req.policy_id) {
        let info = assignment_info(existing.clone());
        change.commit(state).await?;
        return Ok(respond::body(
            StatusCode::OK,
            &PolicyAssignmentResponse {
                assignment: info,
                tenant_revision: raw_tenant.policy_revision,
                weakened: false,
                compiled_devices: 0,
                changed_devices: 0,
            },
        ));
    }

    let targets = [target.clone()];
    let affected_devices = change.tx.lock_active_devices_for_targets(&targets).await.map_err(failed)?;
    let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
    let device_tags = change.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;

    let before_state = ParsedTenantState::from_raw(&raw_tenant)?;
    let mut after_state = before_state.clone();
    after_state.assignments.retain(|(t, _)| t != &target);
    after_state.assignments.push((target.clone(), req.policy_id.clone()));

    let eval = evaluate_tenant_change(
        &tenant_id,
        &global,
        &before_state,
        &after_state,
        &affected_devices,
        &device_tags,
        None,
        &targets,
        false,
        &state.bounds,
    )?;

    let facts = if eval.weakens_defender {
        Facts::none().holds(Condition::WeakensDefender)
    } else {
        Facts::none().rules_out(Condition::WeakensDefender)
    };
    change.rejudge(Action::EditPolicy, facts, state)?;

    let assign_id = new_id().map_err(|_| Refusal::Internal)?;
    let (created, replaced_policy_id) = change
        .tx
        .set_policy_assignment(&assign_id, &req.policy_id, &policy.family, &target, &actor, now_ms)
        .await
        .map_err(failed)?;
    let new_rev = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, &eval.delivery_compiles, &global, now_ms, state).await?;
    let changed_devices = u64::try_from(changed_ids.len()).unwrap_or(u64::MAX);

    let (level_str, target_val) = audit_target_fields(&target);
    let replaced_val = replaced_policy_id.map_or(Value::Null, |id| Value::Str(id.as_str().to_owned()));
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "policy_assignment.set".to_owned(),
        target: Some(("policy_assignment".to_owned(), Some(created.id.clone()))),
        detail: BTreeMap::from([
            ("changed_devices".to_owned(), Value::Int(i64::try_from(changed_devices).unwrap_or(i64::MAX))),
            ("compiled_devices".to_owned(), Value::Int(i64::try_from(compiled_devices).unwrap_or(i64::MAX))),
            ("family".to_owned(), Value::Str(created.family.clone())),
            ("level".to_owned(), Value::Str(level_str.to_owned())),
            ("policy_id".to_owned(), Value::Str(created.policy_id.as_str().to_owned())),
            ("policy_version".to_owned(), Value::Int(i64::try_from(policy.version).unwrap_or(i64::MAX))),
            ("replaced_policy_id".to_owned(), replaced_val),
            ("target".to_owned(), target_val),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
        ]),
    });

    let info = assignment_info(created);
    let channels = state.channels.clone();
    change
        .commit_then(state, move || {
            wake_devices(&channels, &changed_ids);
        })
        .await?;
    Ok(respond::body(
        StatusCode::OK,
        &PolicyAssignmentResponse {
            assignment: info,
            tenant_revision: new_rev,
            weakened: eval.weakens_defender,
            compiled_devices,
            changed_devices,
        },
    ))
}

#[derive(Default)]
struct OptionalRevisionQuery {
    base_tenant_revision: Option<u64>,
    base_global_version: Option<u64>,
}

fn parse_optional_revision_query(query: Option<&str>) -> Result<OptionalRevisionQuery, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(OptionalRevisionQuery::default());
    };
    let mut parsed = OptionalRevisionQuery::default();
    for pair in query.split('&') {
        let (key, val) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        match key {
            "base_tenant_revision" => {
                if parsed.base_tenant_revision.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.base_tenant_revision = Some(parse_u64_query(val, 0)?);
            }
            "base_global_version" => {
                if parsed.base_global_version.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.base_global_version = Some(parse_u64_query(val, 0)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(parsed)
}

/// `DELETE /api/v1/tenants/{tenant_id}/policy-assignments/{assignment_id}` (`MT-116` to `MT-120`).
pub async fn delete_assignment(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_delete_assignment(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_delete_assignment(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::WeakensDefender))?;
    let assignment_id = named_id(parameters, ASSIGNMENT_PARAMETER)?;
    let query = parse_optional_revision_query(query)?;
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let raw_global = change.tx.load_global_policy_snapshot(DEFENDER_FAMILY).await.map_err(failed)?;
    let global = ParsedGlobalSnapshot::from_raw(state, &raw_global)?;
    let raw_tenant = change.tx.load_tenant_defender_state().await.map_err(failed)?;
    let existing = raw_tenant.assignments.iter().find(|a| a.id == assignment_id).cloned().ok_or(Refusal::NotFound)?;

    check_optional_revisions(
        query.base_tenant_revision,
        raw_tenant.policy_revision,
        query.base_global_version,
        global.global_policy_version,
    )?;

    let targets = [existing.target.clone()];
    let affected_devices = change.tx.lock_active_devices_for_targets(&targets).await.map_err(failed)?;
    let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
    let device_tags = change.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;

    let before_state = ParsedTenantState::from_raw(&raw_tenant)?;
    let mut after_state = before_state.clone();
    after_state.assignments.retain(|(t, _)| t != &existing.target);

    let eval = evaluate_tenant_change(
        &tenant_id,
        &global,
        &before_state,
        &after_state,
        &affected_devices,
        &device_tags,
        None,
        &targets,
        false,
        &state.bounds,
    )?;

    let facts = if eval.weakens_defender {
        Facts::none().holds(Condition::WeakensDefender)
    } else {
        Facts::none().rules_out(Condition::WeakensDefender)
    };
    change.rejudge(Action::EditPolicy, facts, state)?;

    let deleted = change.tx.delete_policy_assignment(&assignment_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let _ = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, &eval.delivery_compiles, &global, now_ms, state).await?;
    let changed_devices = u64::try_from(changed_ids.len()).unwrap_or(u64::MAX);

    let (level_str, target_val) = audit_target_fields(&deleted.target);
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "policy_assignment.delete".to_owned(),
        target: Some(("policy_assignment".to_owned(), Some(deleted.id))),
        detail: BTreeMap::from([
            ("changed_devices".to_owned(), Value::Int(i64::try_from(changed_devices).unwrap_or(i64::MAX))),
            ("compiled_devices".to_owned(), Value::Int(i64::try_from(compiled_devices).unwrap_or(i64::MAX))),
            ("family".to_owned(), Value::Str(deleted.family)),
            ("level".to_owned(), Value::Str(level_str.to_owned())),
            ("policy_id".to_owned(), Value::Str(deleted.policy_id.as_str().to_owned())),
            ("target".to_owned(), target_val),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
        ]),
    });

    let channels = state.channels.clone();
    change
        .commit_then(state, move || {
            wake_devices(&channels, &changed_ids);
        })
        .await?;
    Ok(respond::no_content())
}

// ------------------------------------------------------------------- tenant policy preview & effective policy

/// `POST /api/v1/tenants/{tenant_id}/policies/preview` (`MT-116`, `MT-117`, `MT-118`).
pub async fn preview_policy_change(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_preview_policy_change(&state.0, granted, request_body).await)
}

async fn try_preview_policy_change(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::WeakensDefender))?;
    let req: PolicyPreviewRequest = respond::read_json(request_body, POLICY_REQUEST_BYTES).await?;
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    // Pre-validate body shapes before touching DB.
    let parsed_update_doc = match &req {
        PolicyPreviewRequest::UpdatePolicy { document, .. } => {
            Some(DefenderPolicyDocument::from_serde_value(document).map_err(|_| Refusal::BadRequest)?)
        }
        PolicyPreviewRequest::PlaceDevice { tag_ids, .. } => {
            if tag_ids.len() > state.bounds.tags_per_device {
                return Err(Refusal::BadRequest);
            }
            let unique: BTreeSet<&Id> = tag_ids.iter().collect();
            if unique.len() != tag_ids.len() {
                return Err(Refusal::BadRequest);
            }
            None
        }
        _ => None,
    };

    let mut reading = cleared.tenant_read(state).await?;
    if reading.tenant_archived {
        return Err(Refusal::Conflict);
    }

    let raw_global = reading.tx.load_global_policy_snapshot(DEFENDER_FAMILY).await.map_err(failed)?;
    let global = ParsedGlobalSnapshot::from_raw(state, &raw_global)?;
    let raw_tenant = reading.tx.load_tenant_defender_state().await.map_err(failed)?;
    let before_state = ParsedTenantState::from_raw(&raw_tenant)?;

    let (policy_version, eval) = match req {
        PolicyPreviewRequest::UpdatePolicy { policy_id, .. } => {
            let existing = raw_tenant.policies.get(&policy_id).ok_or(Refusal::NotFound)?;
            let after_doc = parsed_update_doc.ok_or(Refusal::Internal)?;
            let targets: Vec<PolicyTarget> =
                raw_tenant.assignments.iter().filter(|a| a.policy_id == policy_id).map(|a| a.target.clone()).collect();
            let affected_devices = reading.tx.read_active_devices_for_targets(&targets).await.map_err(failed)?;
            let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
            let device_tags = reading.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;
            let mut after_state = before_state.clone();
            let before_doc = parse_stored_defender(&existing.document_json)?;
            let next_ver = if before_doc == after_doc { existing.version } else { existing.version + 1 };
            after_state.policies.insert(policy_id, (next_ver, after_doc));
            let eval = evaluate_tenant_change(
                &tenant_id,
                &global,
                &before_state,
                &after_state,
                &affected_devices,
                &device_tags,
                None,
                &targets,
                true,
                &state.bounds,
            )?;
            (Some(existing.version), eval)
        }
        PolicyPreviewRequest::DeletePolicy { policy_id } => {
            let existing = raw_tenant.policies.get(&policy_id).ok_or(Refusal::NotFound)?;
            let targets: Vec<PolicyTarget> =
                raw_tenant.assignments.iter().filter(|a| a.policy_id == policy_id).map(|a| a.target.clone()).collect();
            let affected_devices = reading.tx.read_active_devices_for_targets(&targets).await.map_err(failed)?;
            let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
            let device_tags = reading.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;
            let mut after_state = before_state.clone();
            after_state.policies.remove(&policy_id);
            after_state.assignments.retain(|(_, pid)| pid != &policy_id);
            let eval = evaluate_tenant_change(
                &tenant_id,
                &global,
                &before_state,
                &after_state,
                &affected_devices,
                &device_tags,
                None,
                &targets,
                true,
                &state.bounds,
            )?;
            (Some(existing.version), eval)
        }
        PolicyPreviewRequest::AssignPolicy { policy_id, target } => {
            let existing = raw_tenant.policies.get(&policy_id).ok_or(Refusal::NotFound)?;
            let target = from_api_target(&target);
            validate_assignment_target(&mut reading.tx, &target, state).await?;
            let targets = [target.clone()];
            let affected_devices = reading.tx.read_active_devices_for_targets(&targets).await.map_err(failed)?;
            let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
            let device_tags = reading.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;
            let mut after_state = before_state.clone();
            after_state.assignments.retain(|(t, _)| t != &target);
            after_state.assignments.push((target, policy_id));
            let eval = evaluate_tenant_change(
                &tenant_id,
                &global,
                &before_state,
                &after_state,
                &affected_devices,
                &device_tags,
                None,
                &targets,
                true,
                &state.bounds,
            )?;
            (Some(existing.version), eval)
        }
        PolicyPreviewRequest::UnassignPolicy { assignment_id } => {
            let existing =
                raw_tenant.assignments.iter().find(|a| a.id == assignment_id).cloned().ok_or(Refusal::NotFound)?;
            let targets = [existing.target.clone()];
            let affected_devices = reading.tx.read_active_devices_for_targets(&targets).await.map_err(failed)?;
            let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
            let device_tags = reading.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;
            let mut after_state = before_state.clone();
            after_state.assignments.retain(|(t, _)| t != &existing.target);
            let eval = evaluate_tenant_change(
                &tenant_id,
                &global,
                &before_state,
                &after_state,
                &affected_devices,
                &device_tags,
                None,
                &targets,
                true,
                &state.bounds,
            )?;
            (None, eval)
        }
        PolicyPreviewRequest::PlaceDevice { device_id, site_id, ring, tag_ids } => {
            let placement =
                reading.tx.read_device_placement(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
            if placement.revoked {
                return Err(Refusal::Conflict);
            }
            if !reading.tx.site_exists(&site_id).await.map_err(failed)? {
                return Err(Refusal::NotFound);
            }
            if !reading.tx.tags_exist_all(&tag_ids).await.map_err(failed)? {
                return Err(Refusal::NotFound);
            }
            let affected_devices = [ActiveDevicePolicyInput {
                device_id: placement.device_id.clone(),
                site_id: placement.site_id,
                ring: placement.ring,
                policy_schemas: placement.policy_schemas,
            }];
            let before_tag_ids: Vec<Id> = placement.tags.into_iter().map(|t| t.id).collect();
            let device_tags = BTreeMap::from([(device_id.clone(), before_tag_ids)]);
            let eval = evaluate_tenant_change(
                &tenant_id,
                &global,
                &before_state,
                &before_state,
                &affected_devices,
                &device_tags,
                Some((&device_id, &site_id, ring, &tag_ids)),
                &[],
                true,
                &state.bounds,
            )?;
            (None, eval)
        }
        PolicyPreviewRequest::UpdateTag { tag_id, priority } => {
            let _existing = raw_tenant.tags.get(&tag_id).ok_or(Refusal::NotFound)?;
            if raw_tenant.tags.values().any(|t| t.id != tag_id && t.priority == priority) {
                return Err(Refusal::Conflict);
            }
            let target = PolicyTarget::Tag(tag_id.clone());
            let has_assignment = raw_tenant.assignments.iter().any(|a| a.target == target);
            let targets = if has_assignment { vec![target] } else { Vec::new() };
            let affected_devices = reading.tx.read_active_devices_for_targets(&targets).await.map_err(failed)?;
            let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
            let device_tags = reading.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;
            let mut after_state = before_state.clone();
            after_state.tags.insert(tag_id, priority);
            let eval = evaluate_tenant_change(
                &tenant_id,
                &global,
                &before_state,
                &after_state,
                &affected_devices,
                &device_tags,
                None,
                &targets,
                true,
                &state.bounds,
            )?;
            (None, eval)
        }
        PolicyPreviewRequest::DeleteTag { tag_id } => {
            let _existing = raw_tenant.tags.get(&tag_id).ok_or(Refusal::NotFound)?;
            let target = PolicyTarget::Tag(tag_id.clone());
            let has_assignment = raw_tenant.assignments.iter().any(|a| a.target == target);
            let targets = if has_assignment { vec![target.clone()] } else { Vec::new() };
            let affected_devices = reading.tx.read_active_devices_for_targets(&targets).await.map_err(failed)?;
            let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
            let device_tags = reading.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;
            let mut after_state = before_state.clone();
            after_state.tags.remove(&tag_id);
            after_state.assignments.retain(|(t, _)| t != &target);
            let eval = evaluate_tenant_change(
                &tenant_id,
                &global,
                &before_state,
                &after_state,
                &affected_devices,
                &device_tags,
                None,
                &targets,
                true,
                &state.bounds,
            )?;
            (None, eval)
        }
    };

    Ok(respond::body(
        StatusCode::OK,
        &PolicyPreviewResponse {
            tenant_revision: raw_tenant.policy_revision,
            global_policy_version: global.global_policy_version,
            builtin_policy_version: global.builtin_policy_version,
            policy_version,
            weakens_defender: eval.weakens_defender,
            requires_step_up: eval.weakens_defender,
            affected_device_count: eval.affected_device_count,
            changed_device_count: eval.changed_device_count,
            weakened_device_count: eval.weakened_device_count,
            empty_target_evaluated: eval.empty_target_evaluated,
            empty_target_weakened: eval.empty_target_weakened,
            findings: eval.findings,
            findings_truncated: eval.findings_truncated,
            sample_devices: eval.sample_devices,
            sample_devices_truncated: eval.sample_devices_truncated,
            target_previews: eval.target_previews,
            target_previews_truncated: eval.target_previews_truncated,
        },
    ))
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/policy` (`MT-116`, `MT-117`, `MT-118`).
pub async fn show_device_policy(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show_device_policy(&state.0, granted, &parameters).await)
}

async fn try_show_device_policy(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = named_id(parameters, DEVICE_PARAMETER)?;
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let placement = reading.tx.read_device_placement(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let delivery =
        reading.tx.device_policy_delivery_state(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let raw_global = reading.tx.load_global_policy_snapshot(DEFENDER_FAMILY).await.map_err(failed)?;
    let global = ParsedGlobalSnapshot::from_raw(state, &raw_global)?;
    let raw_tenant = reading.tx.load_tenant_defender_state().await.map_err(failed)?;
    let tenant_state = ParsedTenantState::from_raw(&raw_tenant)?;
    let tag_ids: Vec<Id> = placement.tags.iter().map(|t| t.id.clone()).collect();
    let input =
        tenant_state.build_device_input(&tenant_id, &global, &device_id, &placement.site_id, placement.ring, &tag_ids);

    let (effective_document, effective_sha256, compile_error) =
        match compile_defender_with_builtins(&input, &global.builtins) {
            Ok(compiled) => (Some(compiled.document.to_json_value().into()), Some(compiled.sha256.to_string()), None),
            Err(CompileError::SetLimitExceeded { .. }) => (None, None, Some(PolicyCompileErrorKind::SetLimitExceeded)),
            Err(CompileError::DocumentTooLarge { .. }) => (None, None, Some(PolicyCompileErrorKind::DocumentTooLarge)),
            Err(_) => return Err(Refusal::Internal),
        };

    let (compiled_version, compiled_sha256, compiled_ms, unsupported_families) = match delivery.compiled {
        Some(c) => (Some(c.version), Some(hex_encode(&c.sha256)), Some(c.compiled_ms), c.unsupported_families),
        None => (None, None, None, Vec::new()),
    };

    Ok(respond::body(
        StatusCode::OK,
        &DeviceEffectivePolicy {
            device_id,
            effective_document,
            effective_sha256,
            compile_error,
            compiled_version,
            compiled_sha256,
            compiled_ms,
            unsupported_families,
            global_policy_version: global.global_policy_version,
            builtin_policy_version: global.builtin_policy_version,
            tenant_revision: raw_tenant.policy_revision,
            reported_policy_sha256: delivery.reported_policy_sha256.map(|b| hex_encode(&b)),
            policy_refused_sha256: delivery.policy_refused_sha256.map(|b| hex_encode(&b)),
            policy_refused_reason: delivery.policy_refused_reason,
        },
    ))
}

// ------------------------------------------------------------------- device placement routes

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/placement` (`MT-116`, `MT-118`).
pub async fn show_device_placement(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show_device_placement(&state.0, granted, &parameters).await)
}

async fn try_show_device_placement(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = named_id(parameters, DEVICE_PARAMETER)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let rev = reading.tx.tenant_policy_revision().await.map_err(failed)?;
    let placement = reading.tx.read_device_placement(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(
        StatusCode::OK,
        &DevicePlacementInfo {
            device_id: placement.device_id,
            site_id: placement.site_id,
            ring: placement.ring,
            tags: placement.tags.into_iter().map(tag_info).collect(),
            tenant_revision: rev,
        },
    ))
}

/// `PUT /api/v1/tenants/{tenant_id}/devices/{device_id}/placement` (`MT-116` to `MT-120`).
pub async fn update_device_placement(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_update_device_placement(&state.0, granted, &parameters, request_body).await)
}

async fn try_update_device_placement(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::WeakensDefender))?;
    let device_id = named_id(parameters, DEVICE_PARAMETER)?;
    let req: UpdateDevicePlacementRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    if req.tag_ids.len() > state.bounds.tags_per_device {
        return Err(Refusal::BadRequest);
    }
    let unique_tags: BTreeSet<&Id> = req.tag_ids.iter().collect();
    if unique_tags.len() != req.tag_ids.len() {
        return Err(Refusal::BadRequest);
    }

    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let raw_global = change.tx.load_global_policy_snapshot(DEFENDER_FAMILY).await.map_err(failed)?;
    let global = ParsedGlobalSnapshot::from_raw(state, &raw_global)?;
    let raw_tenant = change.tx.load_tenant_defender_state().await.map_err(failed)?;

    let placement = change.tx.lock_device_for_placement(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    if placement.revoked {
        return Err(Refusal::Conflict);
    }
    if !change.tx.site_exists(&req.site_id).await.map_err(failed)? {
        return Err(Refusal::NotFound);
    }
    if !change.tx.tags_exist_all(&req.tag_ids).await.map_err(failed)? {
        return Err(Refusal::NotFound);
    }

    check_optional_revisions(
        req.base_tenant_revision,
        raw_tenant.policy_revision,
        req.base_global_version,
        global.global_policy_version,
    )?;

    let before_tag_set: BTreeSet<Id> = placement.tags.iter().map(|t| t.id.clone()).collect();
    let after_tag_set: BTreeSet<Id> = req.tag_ids.iter().cloned().collect();
    if placement.site_id == req.site_id && placement.ring == req.ring && before_tag_set == after_tag_set {
        let delivery = change.tx.device_policy_delivery_state(&device_id).await.map_err(failed)?;
        let (compiled_version, compiled_sha256) =
            delivery.and_then(|d| d.compiled).map_or((None, None), |c| (Some(c.version), Some(hex_encode(&c.sha256))));
        let resp = DevicePlacementResponse {
            placement: DevicePlacementInfo {
                device_id: placement.device_id,
                site_id: placement.site_id,
                ring: placement.ring,
                tags: placement.tags.into_iter().map(tag_info).collect(),
                tenant_revision: raw_tenant.policy_revision,
            },
            weakened: false,
            hash_changed: false,
            compiled_version,
            compiled_sha256,
        };
        change.commit(state).await?;
        return Ok(respond::body(StatusCode::OK, &resp));
    }

    let before_tag_ids: Vec<Id> = placement.tags.iter().map(|t| t.id.clone()).collect();
    let affected_devices = [ActiveDevicePolicyInput {
        device_id: placement.device_id.clone(),
        site_id: placement.site_id.clone(),
        ring: placement.ring,
        policy_schemas: placement.policy_schemas.clone(),
    }];
    let device_tags = BTreeMap::from([(device_id.clone(), before_tag_ids)]);
    let tenant_state = ParsedTenantState::from_raw(&raw_tenant)?;

    let eval = evaluate_tenant_change(
        &tenant_id,
        &global,
        &tenant_state,
        &tenant_state,
        &affected_devices,
        &device_tags,
        Some((&device_id, &req.site_id, req.ring, &req.tag_ids)),
        &[],
        false,
        &state.bounds,
    )?;

    let facts = if eval.weakens_defender {
        Facts::none().holds(Condition::WeakensDefender)
    } else {
        Facts::none().rules_out(Condition::WeakensDefender)
    };
    change.rejudge(Action::PlaceDevice, facts, state)?;

    let mut new_tag_rows = Vec::with_capacity(req.tag_ids.len());
    for tag_id in &req.tag_ids {
        new_tag_rows.push((new_id().map_err(|_| Refusal::Internal)?, tag_id.clone()));
    }
    change.tx.update_device_placement(&device_id, &req.site_id, req.ring, &new_tag_rows).await.map_err(failed)?;
    let new_rev = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (_compiled_count, changed_ids, last_saved) =
        persist_delivery_compiles(&mut change.tx, &eval.delivery_compiles, &global, now_ms, state).await?;
    let hash_changed = !changed_ids.is_empty();

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "device.placement".to_owned(),
        target: Some(("device".to_owned(), Some(device_id.clone()))),
        detail: BTreeMap::from([
            ("hash_changed".to_owned(), Value::Bool(hash_changed)),
            ("previous_ring".to_owned(), Value::Str(ring_str(placement.ring).to_owned())),
            ("previous_site_id".to_owned(), Value::Str(placement.site_id.as_str().to_owned())),
            ("previous_tag_count".to_owned(), Value::Int(i64::try_from(placement.tags.len()).unwrap_or(i64::MAX))),
            ("ring".to_owned(), Value::Str(ring_str(req.ring).to_owned())),
            ("site_id".to_owned(), Value::Str(req.site_id.as_str().to_owned())),
            ("tag_count".to_owned(), Value::Int(i64::try_from(req.tag_ids.len()).unwrap_or(i64::MAX))),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
        ]),
    });

    let mut ordered_tags: Vec<TagInfo> =
        req.tag_ids.iter().filter_map(|id| raw_tenant.tags.get(id).cloned().map(tag_info)).collect();
    ordered_tags.sort_by_key(|t| t.priority);
    let (compiled_version, compiled_sha256) = match last_saved {
        Some((v, h)) => (Some(v), Some(h)),
        None => (None, None),
    };

    let site_changed = placement.site_id != req.site_id;
    let channels = state.channels.clone();
    let site_offline = state.site_offline.clone();
    change
        .commit_then(state, move || {
            wake_devices(&channels, &changed_ids);
            if site_changed {
                site_offline.request_sweep();
            }
        })
        .await?;
    Ok(respond::body(
        StatusCode::OK,
        &DevicePlacementResponse {
            placement: DevicePlacementInfo {
                device_id,
                site_id: req.site_id,
                ring: req.ring,
                tags: ordered_tags,
                tenant_revision: new_rev,
            },
            weakened: eval.weakens_defender,
            hash_changed,
            compiled_version,
            compiled_sha256,
        },
    ))
}

// ------------------------------------------------------------------- tenant tag routes

fn parse_tags_list_query(query: Option<&str>) -> Result<Option<i32>, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(None);
    };
    let val = query.strip_prefix("after=").ok_or(Refusal::BadRequest)?;
    if val.contains('&') {
        return Err(Refusal::BadRequest);
    }
    Ok(Some(parse_i32_query(val)?))
}

/// `GET /api/v1/tenants/{tenant_id}/tags` (`MT-116`, `MT-118`).
pub async fn list_tags(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_list_tags(&state.0, granted, request.uri().query()).await)
}

async fn try_list_tags(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let after = parse_tags_list_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.tags_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading.tx.tags_page(after, page).await.map_err(failed)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| last.priority.to_string());
    let items: Vec<TagInfo> = found.into_iter().map(tag_info).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `POST /api/v1/tenants/{tenant_id}/tags` (`MT-116`, `MT-118`, `MT-119`, `MT-120`).
pub async fn create_tag(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_create_tag(&state.0, granted, request_body).await)
}

async fn try_create_tag(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    let req: CreateTagRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    if !is_tag_name(&req.name) {
        return Err(Refusal::BadRequest);
    }
    let tag_id = new_id().map_err(|_| Refusal::Internal)?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let created = match change
        .tx
        .create_tag(&tag_id, &req.name, req.priority, now_ms, state.bounds.tags_per_tenant)
        .await
        .map_err(failed)?
    {
        CreatedTag::Created(row) => row,
        CreatedTag::DuplicateName | CreatedTag::DuplicatePriority | CreatedTag::LimitReached => {
            return Err(Refusal::Conflict);
        }
    };
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "tag.create".to_owned(),
        target: Some(("tag".to_owned(), Some(created.id.clone()))),
        detail: BTreeMap::from([
            ("name".to_owned(), Value::Str(created.name.clone())),
            ("priority".to_owned(), Value::Int(i64::from(created.priority))),
        ]),
    });
    change.commit(state).await?;
    Ok(respond::body(StatusCode::CREATED, &tag_info(created)))
}

/// `GET /api/v1/tenants/{tenant_id}/tags/{tag_id}` (`MT-116`, `MT-118`).
pub async fn show_tag(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show_tag(&state.0, granted, &parameters).await)
}

async fn try_show_tag(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let tag_id = named_id(parameters, TAG_PARAMETER)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let tag = reading.tx.tag_by_id(&tag_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &tag_info(tag)))
}

/// `PUT /api/v1/tenants/{tenant_id}/tags/{tag_id}` (`MT-116` to `MT-120`).
pub async fn update_tag(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_update_tag(&state.0, granted, &parameters, request_body).await)
}

async fn try_update_tag(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    let tag_id = named_id(parameters, TAG_PARAMETER)?;
    let req: UpdateTagRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    if !is_tag_name(&req.name) {
        return Err(Refusal::BadRequest);
    }
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let raw_tenant = change.tx.load_tenant_defender_state().await.map_err(failed)?;
    let existing = raw_tenant.tags.get(&tag_id).cloned().ok_or(Refusal::NotFound)?;

    let priority_changed = existing.priority != req.priority;
    let name_changed = existing.name != req.name;

    // Unconditionally check base_tenant_revision and base_global_version before no-op (`MT-117.2`, `MT-119.7`).
    let global_opt = if priority_changed || req.base_global_version.is_some() {
        let raw_global = change.tx.load_global_policy_snapshot(DEFENDER_FAMILY).await.map_err(failed)?;
        let global = ParsedGlobalSnapshot::from_raw(state, &raw_global)?;
        check_optional_revisions(
            req.base_tenant_revision,
            raw_tenant.policy_revision,
            req.base_global_version,
            global.global_policy_version,
        )?;
        Some(global)
    } else {
        check_optional_revisions(req.base_tenant_revision, raw_tenant.policy_revision, None, 0)?;
        None
    };

    if !priority_changed && !name_changed {
        let resp = TagUpdateResponse {
            tag: tag_info(existing),
            tenant_revision: raw_tenant.policy_revision,
            weakened: false,
            compiled_devices: 0,
            changed_devices: 0,
        };
        change.commit(state).await?;
        return Ok(respond::body(StatusCode::OK, &resp));
    }

    // Check duplicate name / duplicate priority early before locking devices or evaluating cascade (`MT-118`).
    if raw_tenant.tags.values().any(|t| t.id != tag_id && t.name == req.name)
        || raw_tenant.tags.values().any(|t| t.id != tag_id && t.priority == req.priority)
    {
        return Err(Refusal::Conflict);
    }

    let target = PolicyTarget::Tag(tag_id.clone());
    let has_assignment = raw_tenant.assignments.iter().any(|a| a.target == target);

    let (weakened, delivery_compiles) = if priority_changed && has_assignment {
        let global = global_opt.as_ref().ok_or(Refusal::Internal)?;
        let targets = [target];
        let affected_devices = change.tx.lock_active_devices_for_targets(&targets).await.map_err(failed)?;
        let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
        let device_tags = change.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;

        let before_state = ParsedTenantState::from_raw(&raw_tenant)?;
        let mut after_state = before_state.clone();
        after_state.tags.insert(tag_id.clone(), req.priority);

        let eval = evaluate_tenant_change(
            &tenant_id,
            global,
            &before_state,
            &after_state,
            &affected_devices,
            &device_tags,
            None,
            &targets,
            false,
            &state.bounds,
        )?;
        let facts = if eval.weakens_defender {
            Facts::none().holds(Condition::TagChangeWeakensDefender)
        } else {
            Facts::none().rules_out(Condition::TagChangeWeakensDefender)
        };
        change.rejudge(Action::ManageTenantObjects, facts, state)?;
        (eval.weakens_defender, eval.delivery_compiles)
    } else {
        (false, Vec::new())
    };

    let updated = match change.tx.update_tag(&tag_id, &req.name, req.priority).await.map_err(failed)? {
        UpdatedTag::Updated(row) => row,
        UpdatedTag::DuplicateName | UpdatedTag::DuplicatePriority => return Err(Refusal::Conflict),
    };
    let new_rev = if priority_changed {
        change.tx.bump_tenant_policy_revision().await.map_err(failed)?
    } else {
        raw_tenant.policy_revision
    };
    let (compiled_devices, changed_ids) = if let Some(global) = &global_opt
        && !delivery_compiles.is_empty()
    {
        let (c, ids, _) = persist_delivery_compiles(&mut change.tx, &delivery_compiles, global, now_ms, state).await?;
        (c, ids)
    } else {
        (0, Vec::new())
    };
    let changed_devices = u64::try_from(changed_ids.len()).unwrap_or(u64::MAX);

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "tag.update".to_owned(),
        target: Some(("tag".to_owned(), Some(updated.id.clone()))),
        detail: BTreeMap::from([
            ("changed_devices".to_owned(), Value::Int(i64::try_from(changed_devices).unwrap_or(i64::MAX))),
            ("compiled_devices".to_owned(), Value::Int(i64::try_from(compiled_devices).unwrap_or(i64::MAX))),
            ("name".to_owned(), Value::Str(updated.name.clone())),
            ("previous_name".to_owned(), Value::Str(existing.name)),
            ("previous_priority".to_owned(), Value::Int(i64::from(existing.priority))),
            ("priority".to_owned(), Value::Int(i64::from(updated.priority))),
            ("weakened".to_owned(), Value::Bool(weakened)),
        ]),
    });

    let channels = state.channels.clone();
    change
        .commit_then(state, move || {
            wake_devices(&channels, &changed_ids);
        })
        .await?;
    Ok(respond::body(
        StatusCode::OK,
        &TagUpdateResponse {
            tag: tag_info(updated),
            tenant_revision: new_rev,
            weakened,
            compiled_devices,
            changed_devices,
        },
    ))
}

/// `DELETE /api/v1/tenants/{tenant_id}/tags/{tag_id}` (`MT-116` to `MT-120`).
pub async fn delete_tag(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_delete_tag(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_delete_tag(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    let tag_id = named_id(parameters, TAG_PARAMETER)?;
    let query = parse_optional_revision_query(query)?;
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let raw_global = change.tx.load_global_policy_snapshot(DEFENDER_FAMILY).await.map_err(failed)?;
    let global = ParsedGlobalSnapshot::from_raw(state, &raw_global)?;
    let raw_tenant = change.tx.load_tenant_defender_state().await.map_err(failed)?;
    let _existing = raw_tenant.tags.get(&tag_id).ok_or(Refusal::NotFound)?;

    check_optional_revisions(
        query.base_tenant_revision,
        raw_tenant.policy_revision,
        query.base_global_version,
        global.global_policy_version,
    )?;

    let target = PolicyTarget::Tag(tag_id.clone());
    let has_assignment = raw_tenant.assignments.iter().any(|a| a.target == target);
    let targets = if has_assignment { vec![target.clone()] } else { Vec::new() };

    let affected_devices = change.tx.lock_active_devices_for_targets(&targets).await.map_err(failed)?;
    let device_ids: Vec<Id> = affected_devices.iter().map(|d| d.device_id.clone()).collect();
    let device_tags = change.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;

    let before_state = ParsedTenantState::from_raw(&raw_tenant)?;
    let mut after_state = before_state.clone();
    after_state.tags.remove(&tag_id);
    after_state.assignments.retain(|(t, _)| t != &target);

    let eval = evaluate_tenant_change(
        &tenant_id,
        &global,
        &before_state,
        &after_state,
        &affected_devices,
        &device_tags,
        None,
        &targets,
        false,
        &state.bounds,
    )?;

    let facts = if eval.weakens_defender {
        Facts::none().holds(Condition::TagChangeWeakensDefender)
    } else {
        Facts::none().rules_out(Condition::TagChangeWeakensDefender)
    };
    change.rejudge(Action::ManageTenantObjects, facts, state)?;

    let deleted = match change.tx.delete_tag_cascade(&tag_id, &actor, now_ms).await {
        Ok(found) => found.ok_or(Refusal::NotFound)?,
        // MT-146: a rule still targets the tag.
        Err(error) if error.kind() == ErrorKind::ForeignKey => return Err(Refusal::Conflict),
        Err(error) => return Err(failed(error)),
    };
    let _ = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, &eval.delivery_compiles, &global, now_ms, state).await?;
    let changed_devices = u64::try_from(changed_ids.len()).unwrap_or(u64::MAX);

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "tag.delete".to_owned(),
        target: Some(("tag".to_owned(), Some(deleted.tag.id))),
        detail: BTreeMap::from([
            (
                "assignments_removed".to_owned(),
                Value::Int(i64::try_from(deleted.assignments_removed).unwrap_or(i64::MAX)),
            ),
            ("changed_devices".to_owned(), Value::Int(i64::try_from(changed_devices).unwrap_or(i64::MAX))),
            ("compiled_devices".to_owned(), Value::Int(i64::try_from(compiled_devices).unwrap_or(i64::MAX))),
            ("decisions_ended".to_owned(), Value::Int(i64::try_from(deleted.decisions_ended).unwrap_or(i64::MAX))),
            ("devices_untagged".to_owned(), Value::Int(i64::try_from(deleted.devices_untagged).unwrap_or(i64::MAX))),
            ("name".to_owned(), Value::Str(deleted.tag.name)),
            ("priority".to_owned(), Value::Int(i64::from(deleted.tag.priority))),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
        ]),
    });

    let channels = state.channels.clone();
    change
        .commit_then(state, move || {
            wake_devices(&channels, &changed_ids);
        })
        .await?;
    Ok(respond::no_content())
}

// ------------------------------------------------------------------- global policy routes

/// `GET /api/v1/policies/global/{family}` (`MT-116`, `MT-118`).
pub async fn show_global_policy(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show_global_policy(&state.0, granted, &parameters).await)
}

async fn try_show_global_policy(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::GlobalScriptOrWeakerPolicy))?;
    let family = named_global_family(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.platform_read(state).await?;
    let snap = reading.tx.read_global_policy(family).await.map_err(failed)?;
    Ok(respond::body(StatusCode::OK, &global_policy_info(family, &snap)?))
}

/// `POST /api/v1/policies/global/{family}/preview` (`MT-116`, `MT-117`, `MT-118`).
pub async fn preview_global_policy(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_preview_global_policy(&state.0, granted, &parameters, request_body).await)
}

async fn try_preview_global_policy(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::GlobalScriptOrWeakerPolicy))?;
    let family = named_global_family(parameters)?;
    let req: PreviewGlobalPolicyRequest = respond::read_json(request_body, POLICY_REQUEST_BYTES).await?;
    let after_doc = DefenderPolicyDocument::from_serde_value(&req.document).map_err(|_| Refusal::BadRequest)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.platform_read(state).await?;
    let snap = reading.tx.read_global_policy(family).await.map_err(failed)?;
    check_builtin_version(state, snap.builtin_policy_version)?;
    let before_doc = snap.policy.as_ref().map(|p| parse_stored_defender(&p.document_json)).transpose()?;
    let report = compare_defender_global_policy_with_builtins(before_doc.as_ref(), Some(&after_doc), &state.builtins)
        .map_err(map_compile_err)?;
    let weakens_defender = report.is_weakening();
    let findings = report
        .findings
        .into_iter()
        .map(|f| GlobalPolicyPreviewFinding { setting: f.setting, pass: map_pass(f.pass), kind: map_kind(f.kind) })
        .collect();

    Ok(respond::body(
        StatusCode::OK,
        &GlobalPolicyPreviewResponse {
            family: family.to_owned(),
            current_version: snap.policy.as_ref().map_or(0, |p| p.version),
            global_policy_version: snap.global_policy_version,
            builtin_policy_version: snap.builtin_policy_version,
            weakens_defender,
            requires_step_up: weakens_defender,
            findings,
        },
    ))
}

/// `PUT /api/v1/policies/global/{family}` (`MT-116` to `MT-120`, `P1.2m`).
pub async fn update_global_policy(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_update_global_policy(&state.0, granted, &parameters, request_body).await)
}

async fn try_update_global_policy(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::GlobalScriptOrWeakerPolicy))?;
    let family = named_global_family(parameters)?;
    let req: UpdateGlobalPolicyRequest = respond::read_json(request_body, POLICY_REQUEST_BYTES).await?;
    let after_doc = DefenderPolicyDocument::from_serde_value(&req.document).map_err(|_| Refusal::BadRequest)?;
    let after_canonical = doc_to_canonical_string(&after_doc)?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    // `MT-95` / `P1.2m`: takes place 1 (`platform_state`) FIRST by its route before actor (place 2) and session (place 3).
    let mut change = cleared.platform_change_under_state(state).await?;
    let now_ms = change.now_ms;
    let snap = change.tx.lock_global_policy(family).await.map_err(failed)?;
    check_builtin_version(state, snap.builtin_policy_version)?;
    let current_version = snap.policy.as_ref().map_or(0, |p| p.version);
    if req.base_version != current_version {
        return Err(Refusal::Conflict);
    }

    let before_doc = snap.policy.as_ref().map(|p| parse_stored_defender(&p.document_json)).transpose()?;
    let unchanged = match &before_doc {
        Some(b) => b == &after_doc,
        None => after_doc == DefenderPolicyDocument::default(),
    };
    if unchanged {
        let info = global_policy_info(family, &snap)?;
        change.commit(state).await?;
        return Ok(respond::body(StatusCode::OK, &GlobalPolicyUpdateResponse { policy: info, weakened: false }));
    }

    let report = compare_defender_global_policy_with_builtins(before_doc.as_ref(), Some(&after_doc), &state.builtins)
        .map_err(map_compile_err)?;
    let weakened = report.is_weakening();
    let facts = if weakened {
        Facts::none().holds(Condition::GlobalScriptOrWeakerPolicy)
    } else {
        Facts::none().rules_out(Condition::GlobalScriptOrWeakerPolicy)
    };
    change.rejudge(Action::EditGlobalLibraryAndPolicy, facts, state)?;

    let new_row_id = new_id().map_err(|_| Refusal::Internal)?;
    let (updated, new_global_version) =
        change.tx.upsert_global_policy(&new_row_id, family, &after_canonical, &actor, now_ms).await.map_err(failed)?;

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "global_policy.update".to_owned(),
        target: Some(("global_policy".to_owned(), Some(updated.id.clone()))),
        detail: BTreeMap::from([
            ("family".to_owned(), Value::Str(updated.family.clone())),
            ("global_policy_version".to_owned(), Value::Int(i64::try_from(new_global_version).unwrap_or(i64::MAX))),
            ("previous_version".to_owned(), Value::Int(i64::try_from(current_version).unwrap_or(i64::MAX))),
            ("version".to_owned(), Value::Int(i64::try_from(updated.version).unwrap_or(i64::MAX))),
            ("weakened".to_owned(), Value::Bool(weakened)),
        ]),
    });

    let updated_snap = GlobalPolicySnapshot {
        global_policy_version: new_global_version,
        builtin_policy_version: snap.builtin_policy_version,
        policy: Some(updated),
    };
    let info = global_policy_info(family, &updated_snap)?;
    let recompiler = state.recompiler.clone();
    change
        .commit_then(state, move || {
            recompiler.request_sweep();
        })
        .await?;
    Ok(respond::body(StatusCode::OK, &GlobalPolicyUpdateResponse { policy: info, weakened }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_118_strict_query_parsers_accept_valid_and_reject_malformed_inputs() {
        assert_eq!(parse_u64_query("0", 0), Ok(0));
        assert_eq!(parse_u64_query("1", 1), Ok(1));
        assert_eq!(parse_u64_query("9007199254740991", 0), Ok(9_007_199_254_740_991));
        for bad in ["", "00", "01", "+1", "-1", "9007199254740992", "abc"] {
            assert_eq!(parse_u64_query(bad, 0), Err(Refusal::BadRequest), "{bad}");
        }
        assert_eq!(parse_u64_query("0", 1), Err(Refusal::BadRequest));

        assert_eq!(parse_i32_query("0"), Ok(0));
        assert_eq!(parse_i32_query("-1"), Ok(-1));
        assert_eq!(parse_i32_query("-2147483648"), Ok(i32::MIN));
        assert_eq!(parse_i32_query("2147483647"), Ok(i32::MAX));
        for bad in ["", "-0", "+1", "01", "-01", "2147483648", "-2147483649", "abc"] {
            assert_eq!(parse_i32_query(bad), Err(Refusal::BadRequest), "{bad}");
        }

        let cursor = encode_policy_cursor("defender", "Clinic: Strict");
        assert_eq!(parse_policy_cursor(&cursor), Ok(("defender".to_owned(), "Clinic: Strict".to_owned())));
        assert_eq!(parse_policy_cursor(""), Err(Refusal::BadRequest));
        assert_eq!(parse_policy_cursor(&b64_encode(b"BAD:name")), Err(Refusal::BadRequest));
        assert_eq!(parse_policy_cursor(&b64_encode(b"defender:")), Err(Refusal::BadRequest));
    }
}
