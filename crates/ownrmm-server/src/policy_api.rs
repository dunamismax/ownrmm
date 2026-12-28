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
    POLICY_FAMILIES, PolicyAssignmentRow, PolicyRow, PolicyTarget, SaveCompiledPolicyInput, TagRow, TenantPolicies,
    UpdatedPolicy, UpdatedTag,
};
use ownrmm_policy::{
    CompileError, WeakeningReport, compare_defender_global_policy_with_builtins, global_changes_patching,
};
use ownrmm_proto::api::{
    ApiPolicyTarget, AssignPolicyRequest, CreatePolicyRequest, CreateTagRequest, DeviceEffectivePolicy,
    DevicePlacementInfo, DevicePlacementResponse, DeviceRing, GlobalPolicyInfo, GlobalPolicyPreviewFinding,
    GlobalPolicyPreviewResponse, GlobalPolicyUpdateResponse, POLICY_REQUEST_BYTES, Page, PolicyAssignmentInfo,
    PolicyAssignmentResponse, PolicyCompileErrorKind, PolicyInfo, PolicyPreviewRequest, PolicyPreviewResponse,
    PolicySummary, PolicyUpdateResponse, PreviewGlobalPolicyRequest, SMALL_REQUEST_BYTES, TagInfo, TagUpdateResponse,
    UpdateDevicePlacementRequest, UpdateGlobalPolicyRequest, UpdatePolicyRequest, UpdateTagRequest,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, b64_decode, b64_encode, hex_encode};
use ownrmm_proto::json::{MAX_INT, Value};
use ownrmm_proto::policy::DEFENDER_FAMILY;

use crate::access::Granted;
use crate::authz::{Action, Condition, Facts};
use crate::entropy::new_id;
use crate::policy_change::{Change, DeliveryCompile, Judged, Kind, Moved, findings_of, map_compile_err, takes_updates};
use crate::policy_input::{GlobalLevel, PolicyDocument, Spot, TenantLevels, Unreadable, family_named};
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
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
        Some(family) => family_named(family).ok_or(Refusal::NotFound),
        None => Err(Refusal::NotFound),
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

fn canonical_text(document: &PolicyDocument) -> Result<String, Refusal> {
    document.canonical().ok_or(Refusal::BadRequest)
}

fn stored_document(family: &str, json: &str) -> Result<PolicyDocument, Refusal> {
    PolicyDocument::from_stored(family, json).map_err(|Unreadable| Refusal::Internal)
}

fn requested_document(family: &str, value: &serde_json::Value) -> Result<PolicyDocument, Refusal> {
    PolicyDocument::from_request(family, value).ok_or(Refusal::BadRequest)
}

/// Whether a document could be one of some family, before anything is locked to learn of which.
fn is_a_document(value: &serde_json::Value) -> bool {
    POLICY_FAMILIES.iter().any(|family| PolicyDocument::from_request(family, value).is_some())
}

fn tag_info(row: TagRow) -> TagInfo {
    TagInfo { id: row.id, name: row.name, priority: row.priority, created_ms: row.created_ms }
}

fn policy_info(row: PolicyRow, tenant_revision: u64) -> Result<PolicyInfo, Refusal> {
    let doc = stored_document(&row.family, &row.document_json)?;
    Ok(PolicyInfo {
        id: row.id,
        family: row.family,
        name: row.name,
        version: row.version,
        document: doc.to_serde(),
        updated_by: row.updated_by,
        updated_ms: row.updated_ms,
        tenant_revision,
        warnings: doc.warnings_alone(),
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
            let doc = stored_document(&row.family, &row.document_json)?;
            Ok(GlobalPolicyInfo {
                id: Some(row.id.clone()),
                family: row.family.clone(),
                version: row.version,
                global_policy_version: snap.global_policy_version,
                builtin_policy_version: snap.builtin_policy_version,
                document: doc.to_serde(),
                updated_by: Some(row.updated_by.clone()),
                updated_ms: Some(row.updated_ms),
                warnings: doc.warnings_alone(),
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
            warnings: Vec::new(),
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
pub(crate) fn check_builtin_version(state: &Shared, db_builtin_version: u64) -> Result<(), Refusal> {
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

/// Reads the `global` level of every family (`MT-117`, item 3).
pub(crate) async fn load_global(tx: &mut ownrmm_db::TenantTx, state: &Shared) -> Result<GlobalLevel, Refusal> {
    let rows = tx.load_global_policies(&POLICY_FAMILIES).await.map_err(|error| database_refusal(state, &error))?;
    check_builtin_version(state, rows.builtin_policy_version)?;
    GlobalLevel::read(&rows).map_err(|Unreadable| Refusal::Internal)
}

/// The target of a change of a tag, if anything of any family is set at that tag (`MT-186`, item 4).
fn targets_of_tag(levels: &TenantLevels, tag_id: &Id) -> Vec<PolicyTarget> {
    let target = PolicyTarget::Tag(tag_id.clone());
    if levels.has_any_at(&target) { vec![target] } else { Vec::new() }
}

pub(crate) fn read_levels(tenant_id: &Id, rows: &TenantPolicies) -> Result<TenantLevels, Refusal> {
    TenantLevels::read(tenant_id, rows).map_err(|Unreadable| Refusal::Internal)
}

/// The targets of a policy's assignments.
fn targets_of(rows: &TenantPolicies, policy_id: &Id) -> Vec<PolicyTarget> {
    rows.assignments.iter().filter(|a| a.policy_id == *policy_id).map(|a| a.target.clone()).collect()
}

/// The active devices at `targets`, with the tags of each. A commit locks them (`MT-119`), and a preview only reads.
pub(crate) async fn reached(
    tx: &mut ownrmm_db::TenantTx,
    targets: &[PolicyTarget],
    is_preview: bool,
    state: &Shared,
) -> Result<(Vec<ActiveDevicePolicyInput>, BTreeMap<Id, Vec<Id>>), Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let devices = if is_preview {
        tx.read_active_devices_for_targets(targets).await.map_err(failed)?
    } else {
        tx.lock_active_devices_for_targets(targets).await.map_err(failed)?
    };
    let ids: Vec<Id> = devices.iter().map(|device| device.device_id.clone()).collect();
    let tags = tx.device_tags_for_devices(&ids).await.map_err(failed)?;
    Ok((devices, tags))
}

/// What the table is told about a judged change (`MT-63`, `WU-58`).
fn facts_of(condition: Condition, holds: bool) -> Facts {
    if holds { Facts::none().holds(condition) } else { Facts::none().rules_out(condition) }
}

pub(crate) async fn persist_delivery_compiles(
    tx: &mut ownrmm_db::TenantTx,
    compiles: Vec<DeliveryCompile>,
    global: &GlobalLevel,
    now_ms: u64,
    state: &Shared,
) -> Result<(u64, Vec<Id>, Option<(u64, String)>), Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut changed_devices = Vec::new();
    let mut defender_compiled_devices = Vec::new();
    let mut last_saved = None;
    let mut compiled_count: u64 = 0;
    for item in compiles {
        let device_id = item.device_id.clone();
        let unsupported_families = item.unsupported_families.clone();
        let Some((document, sha256)) = item.into_document() else {
            // It misses this change. Once it can be compiled again, it has to be (`MT-186`, item 8).
            tx.mark_policy_due(&device_id).await.map_err(failed)?;
            continue;
        };
        compiled_count += 1;
        let row_id = new_id().map_err(|_| Refusal::Internal)?;
        let saved = tx
            .save_compiled_policy(&SaveCompiledPolicyInput {
                row_id,
                device_id: device_id.clone(),
                sha256: sha256.0,
                document: &document,
                unsupported_families: &unsupported_families,
                global_policy_version: global.global_policy_version,
                builtin_policy_version: global.builtin_policy_version,
                compiled_ms: now_ms,
            })
            .await
            .map_err(failed)?;
        if saved.hash_changed {
            changed_devices.push(device_id.clone());
        }
        if !unsupported_families.iter().any(|f| f == DEFENDER_FAMILY) {
            defender_compiled_devices.push(device_id);
        }
        last_saved = Some((saved.version, sha256.to_string()));
    }
    // MT-119, MT-123.2: single ascending-ID batch resolution at Place::Alert strictly AFTER all
    // Place::CompiledPolicy upserts complete and before TenantHead (place 14).
    tx.resolve_policy_compile_limit_alerts(&defender_compiled_devices, now_ms).await.map_err(failed)?;
    Ok((compiled_count, changed_devices, last_saved))
}

pub(crate) fn wake_devices(channels: &crate::registry::ChannelRegistry, devices: &[Id]) {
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
    if !is_entity_name(&req.name) {
        return Err(Refusal::BadRequest);
    }
    let canonical_json = canonical_text(&requested_document(&req.family, &req.document)?)?;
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
    if !is_a_document(&req.document) {
        return Err(Refusal::BadRequest);
    }
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let global = load_global(&mut change.tx, state).await?;
    let (revision, rows) = change.tx.load_tenant_policies().await.map_err(failed)?;
    let existing = rows.policies.get(&policy_id).cloned().ok_or(Refusal::NotFound)?;
    let after_doc = requested_document(&existing.family, &req.document)?;
    let after_canonical = canonical_text(&after_doc)?;

    if existing.version != req.base_version {
        return Err(Refusal::Conflict);
    }
    check_optional_revisions(
        req.base_tenant_revision,
        revision,
        req.base_global_version,
        global.global_policy_version,
    )?;

    // A stored document that cannot be read is replaced like any other (`MT-186`, item 1).
    let doc_changed = stored_document(&existing.family, &existing.document_json).ok().as_ref() != Some(&after_doc);
    let name_changed = existing.name != req.name;
    if !doc_changed && !name_changed {
        let info = policy_info(existing, revision)?;
        change.commit(state).await?;
        return Ok(respond::body(
            StatusCode::OK,
            &PolicyUpdateResponse {
                policy: info,
                weakened: false,
                changes_patching: false,
                warnings: Vec::new(),
                compiled_devices: 0,
                kept_devices: 0,
                changed_devices: 0,
            },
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
                ("changes_patching".to_owned(), Value::Bool(false)),
            ]),
        });
        let info = policy_info(updated, revision)?;
        change.commit(state).await?;
        return Ok(respond::body(
            StatusCode::OK,
            &PolicyUpdateResponse {
                policy: info,
                weakened: false,
                changes_patching: false,
                warnings: Vec::new(),
                compiled_devices: 0,
                kept_devices: 0,
                changed_devices: 0,
            },
        ));
    }

    let targets = targets_of(&rows, &policy_id);
    let (devices, tags) = reached(&mut change.tx, &targets, false, state).await?;

    let before = read_levels(&tenant_id, &rows)?;
    let mut after = before.clone();
    after.put_policy(&policy_id, existing.version + 1, after_doc);

    let mut eval = Change {
        kind: Kind::of_family(&existing.family),
        global: global.clone(),
        before,
        after,
        devices,
        tags,
        moved: None,
        targets,
        is_preview: false,
    }
    .judge(state)
    .await?;

    let facts = facts_of(Condition::WeakensDefender, eval.requires_step_up());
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
        persist_delivery_compiles(&mut change.tx, std::mem::take(&mut eval.delivery_compiles), &global, now_ms, state)
            .await?;
    let changed_devices = u64::try_from(changed_ids.len()).unwrap_or(u64::MAX);

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "policy.update".to_owned(),
        target: Some(("policy".to_owned(), Some(updated.id.clone()))),
        detail: BTreeMap::from([
            ("changed_devices".to_owned(), Value::Int(i64::try_from(changed_devices).unwrap_or(i64::MAX))),
            ("compiled_devices".to_owned(), Value::Int(i64::try_from(compiled_devices).unwrap_or(i64::MAX))),
            ("kept_devices".to_owned(), Value::Int(i64::try_from(eval.kept_device_count).unwrap_or(i64::MAX))),
            ("family".to_owned(), Value::Str(updated.family.clone())),
            ("name".to_owned(), Value::Str(updated.name.clone())),
            ("previous_name".to_owned(), Value::Str(existing.name)),
            ("previous_version".to_owned(), Value::Int(i64::try_from(existing.version).unwrap_or(i64::MAX))),
            ("version".to_owned(), Value::Int(i64::try_from(updated.version).unwrap_or(i64::MAX))),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
            ("changes_patching".to_owned(), Value::Bool(eval.changes_patching)),
        ]),
    });

    let info = policy_info(updated, new_rev)?;
    let channels = state.channels.clone();
    change
        .commit_then_or_uncertain(state, move || {
            wake_devices(&channels, &changed_ids);
        })
        .await?;
    Ok(respond::body(
        StatusCode::OK,
        &PolicyUpdateResponse {
            policy: info,
            weakened: eval.weakens_defender,
            changes_patching: eval.changes_patching,
            warnings: eval.warnings,
            compiled_devices,
            kept_devices: eval.kept_device_count,
            changed_devices,
        },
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
    let global = load_global(&mut change.tx, state).await?;
    let (revision, rows) = change.tx.load_tenant_policies().await.map_err(failed)?;
    let existing = rows.policies.get(&policy_id).cloned().ok_or(Refusal::NotFound)?;

    if existing.version != expected_version {
        return Err(Refusal::Conflict);
    }
    check_optional_revisions(
        query.base_tenant_revision,
        revision,
        query.base_global_version,
        global.global_policy_version,
    )?;

    let targets = targets_of(&rows, &policy_id);
    let (devices, tags) = reached(&mut change.tx, &targets, false, state).await?;

    let before = read_levels(&tenant_id, &rows)?;
    let mut after = before.clone();
    after.remove_policy(&policy_id);

    let mut eval = Change {
        kind: Kind::of_family(&existing.family),
        global: global.clone(),
        before,
        after,
        devices,
        tags,
        moved: None,
        targets,
        is_preview: false,
    }
    .judge(state)
    .await?;

    let facts = facts_of(Condition::WeakensDefender, eval.requires_step_up());
    change.rejudge(Action::EditPolicy, facts, state)?;

    let (deleted, assignments_removed) =
        change.tx.delete_policy_with_assignments(&policy_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let _ = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, std::mem::take(&mut eval.delivery_compiles), &global, now_ms, state)
            .await?;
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
            ("kept_devices".to_owned(), Value::Int(i64::try_from(eval.kept_device_count).unwrap_or(i64::MAX))),
            ("family".to_owned(), Value::Str(deleted.family)),
            ("name".to_owned(), Value::Str(deleted.name)),
            ("version".to_owned(), Value::Int(i64::try_from(deleted.version).unwrap_or(i64::MAX))),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
            ("changes_patching".to_owned(), Value::Bool(eval.changes_patching)),
        ]),
    });

    let channels = state.channels.clone();
    change
        .commit_then_or_uncertain(state, move || {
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
    let global = load_global(&mut change.tx, state).await?;
    let (revision, rows) = change.tx.load_tenant_policies().await.map_err(failed)?;

    let policy = rows.policies.get(&req.policy_id).cloned().ok_or(Refusal::NotFound)?;
    validate_assignment_target(&mut change.tx, &target, state).await?;

    if policy.version != req.base_policy_version {
        return Err(Refusal::Conflict);
    }
    check_optional_revisions(
        req.base_tenant_revision,
        revision,
        req.base_global_version,
        global.global_policy_version,
    )?;

    if let Some(existing) = rows.assignments.iter().find(|a| a.target == target && a.policy_id == req.policy_id) {
        let info = assignment_info(existing.clone());
        change.commit(state).await?;
        return Ok(respond::body(
            StatusCode::OK,
            &PolicyAssignmentResponse {
                assignment: info,
                tenant_revision: revision,
                weakened: false,
                changes_patching: false,
                warnings: Vec::new(),
                compiled_devices: 0,
                kept_devices: 0,
                changed_devices: 0,
            },
        ));
    }

    let targets = vec![target.clone()];
    let (devices, tags) = reached(&mut change.tx, &targets, false, state).await?;

    let before = read_levels(&tenant_id, &rows)?;
    let mut after = before.clone();
    after.assign(&policy.family, &target, &req.policy_id);

    let mut eval = Change {
        kind: Kind::of_family(&policy.family),
        global: global.clone(),
        before,
        after,
        devices,
        tags,
        moved: None,
        targets,
        is_preview: false,
    }
    .judge(state)
    .await?;

    let facts = facts_of(Condition::WeakensDefender, eval.requires_step_up());
    change.rejudge(Action::EditPolicy, facts, state)?;

    let assign_id = new_id().map_err(|_| Refusal::Internal)?;
    let (created, replaced_policy_id) = change
        .tx
        .set_policy_assignment(&assign_id, &req.policy_id, &policy.family, &target, &actor, now_ms)
        .await
        .map_err(failed)?;
    let new_rev = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, std::mem::take(&mut eval.delivery_compiles), &global, now_ms, state)
            .await?;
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
            ("kept_devices".to_owned(), Value::Int(i64::try_from(eval.kept_device_count).unwrap_or(i64::MAX))),
            ("family".to_owned(), Value::Str(created.family.clone())),
            ("level".to_owned(), Value::Str(level_str.to_owned())),
            ("policy_id".to_owned(), Value::Str(created.policy_id.as_str().to_owned())),
            ("policy_version".to_owned(), Value::Int(i64::try_from(policy.version).unwrap_or(i64::MAX))),
            ("replaced_policy_id".to_owned(), replaced_val),
            ("target".to_owned(), target_val),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
            ("changes_patching".to_owned(), Value::Bool(eval.changes_patching)),
        ]),
    });

    let info = assignment_info(created);
    let channels = state.channels.clone();
    change
        .commit_then_or_uncertain(state, move || {
            wake_devices(&channels, &changed_ids);
        })
        .await?;
    Ok(respond::body(
        StatusCode::OK,
        &PolicyAssignmentResponse {
            assignment: info,
            tenant_revision: new_rev,
            weakened: eval.weakens_defender,
            changes_patching: eval.changes_patching,
            warnings: eval.warnings,
            compiled_devices,
            kept_devices: eval.kept_device_count,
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
    let global = load_global(&mut change.tx, state).await?;
    let (revision, rows) = change.tx.load_tenant_policies().await.map_err(failed)?;
    let existing = rows.assignments.iter().find(|a| a.id == assignment_id).cloned().ok_or(Refusal::NotFound)?;

    check_optional_revisions(
        query.base_tenant_revision,
        revision,
        query.base_global_version,
        global.global_policy_version,
    )?;

    let targets = vec![existing.target.clone()];
    let (devices, tags) = reached(&mut change.tx, &targets, false, state).await?;

    let before = read_levels(&tenant_id, &rows)?;
    let mut after = before.clone();
    after.unassign(&existing.family, &existing.target);

    let mut eval = Change {
        kind: Kind::of_family(&existing.family),
        global: global.clone(),
        before,
        after,
        devices,
        tags,
        moved: None,
        targets,
        is_preview: false,
    }
    .judge(state)
    .await?;

    let facts = facts_of(Condition::WeakensDefender, eval.requires_step_up());
    change.rejudge(Action::EditPolicy, facts, state)?;

    let deleted = change.tx.delete_policy_assignment(&assignment_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let _ = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, std::mem::take(&mut eval.delivery_compiles), &global, now_ms, state)
            .await?;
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
            ("kept_devices".to_owned(), Value::Int(i64::try_from(eval.kept_device_count).unwrap_or(i64::MAX))),
            ("family".to_owned(), Value::Str(deleted.family)),
            ("level".to_owned(), Value::Str(level_str.to_owned())),
            ("policy_id".to_owned(), Value::Str(deleted.policy_id.as_str().to_owned())),
            ("target".to_owned(), target_val),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
            ("changes_patching".to_owned(), Value::Bool(eval.changes_patching)),
        ]),
    });

    let channels = state.channels.clone();
    change
        .commit_then_or_uncertain(state, move || {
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
    match &req {
        PolicyPreviewRequest::UpdatePolicy { document, .. } if !is_a_document(document) => {
            return Err(Refusal::BadRequest);
        }
        PolicyPreviewRequest::PlaceDevice { tag_ids, .. } => {
            let unique: BTreeSet<&Id> = tag_ids.iter().collect();
            if tag_ids.len() > state.bounds.tags_per_device || unique.len() != tag_ids.len() {
                return Err(Refusal::BadRequest);
            }
        }
        _ => {}
    }

    let mut reading = cleared.tenant_read(state).await?;
    if reading.tenant_archived {
        return Err(Refusal::Conflict);
    }

    let global = load_global(&mut reading.tx, state).await?;
    let (revision, rows) = reading.tx.load_tenant_policies().await.map_err(failed)?;
    let (global_policy_version, builtin_policy_version) = (global.global_policy_version, global.builtin_policy_version);
    let before = read_levels(&tenant_id, &rows)?;
    let mut after = before.clone();
    let mut policy_version = None;
    let mut moved = None;
    let mut ended_tag = None;
    let mut placed = None;

    let (kind, targets) = match req {
        PolicyPreviewRequest::UpdatePolicy { policy_id, document } => {
            let existing = rows.policies.get(&policy_id).ok_or(Refusal::NotFound)?;
            let document = requested_document(&existing.family, &document)?;
            let is_same = stored_document(&existing.family, &existing.document_json).ok().as_ref() == Some(&document);
            after.put_policy(&policy_id, existing.version + u64::from(!is_same), document);
            policy_version = Some(existing.version);
            (Kind::of_family(&existing.family), targets_of(&rows, &policy_id))
        }
        PolicyPreviewRequest::DeletePolicy { policy_id } => {
            let existing = rows.policies.get(&policy_id).ok_or(Refusal::NotFound)?;
            after.remove_policy(&policy_id);
            policy_version = Some(existing.version);
            (Kind::of_family(&existing.family), targets_of(&rows, &policy_id))
        }
        PolicyPreviewRequest::AssignPolicy { policy_id, target } => {
            let existing = rows.policies.get(&policy_id).ok_or(Refusal::NotFound)?;
            let target = from_api_target(&target);
            validate_assignment_target(&mut reading.tx, &target, state).await?;
            after.assign(&existing.family, &target, &policy_id);
            policy_version = Some(existing.version);
            (Kind::of_family(&existing.family), vec![target])
        }
        PolicyPreviewRequest::UnassignPolicy { assignment_id } => {
            let existing = rows.assignments.iter().find(|a| a.id == assignment_id).ok_or(Refusal::NotFound)?;
            after.unassign(&existing.family, &existing.target);
            (Kind::of_family(&existing.family), vec![existing.target.clone()])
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
            let tags = placement.tags.iter().map(|tag| tag.id.clone()).collect();
            let device = ActiveDevicePolicyInput {
                device_id: placement.device_id,
                site_id: placement.site_id,
                ring: placement.ring,
                policy_schemas: placement.policy_schemas,
            };
            placed = Some((vec![device], BTreeMap::from([(device_id, tags)])));
            moved = Some(Moved { site: site_id, ring, tags: tag_ids });
            (Kind::Place, Vec::new())
        }
        PolicyPreviewRequest::UpdateTag { tag_id, priority } => {
            let _existing = rows.tags.get(&tag_id).ok_or(Refusal::NotFound)?;
            if rows.tags.values().any(|t| t.id != tag_id && t.priority == priority) {
                return Err(Refusal::Conflict);
            }
            after.set_tag_priority(&tag_id, priority);
            (Kind::Place, targets_of_tag(&before, &tag_id))
        }
        PolicyPreviewRequest::DeleteTag { tag_id } => {
            let _existing = rows.tags.get(&tag_id).ok_or(Refusal::NotFound)?;
            after.remove_tag(&tag_id);
            let targets = targets_of_tag(&before, &tag_id);
            ended_tag = Some(tag_id);
            (Kind::Place, targets)
        }
    };
    let (devices, tags) = match placed {
        Some(placed) => placed,
        None => reached(&mut reading.tx, &targets, true, state).await?,
    };
    // WU-124: the end of a tag is the end of what was decided for it.
    let ended_decision_count = match ended_tag {
        Some(tag_id) => {
            let target = PolicyTarget::Tag(tag_id);
            let decisions = reading.tx.update_decisions().await.map_err(failed)?;
            u64::try_from(decisions.iter().filter(|one| one.target == target).count()).unwrap_or(u64::MAX)
        }
        None => 0,
    };
    let device_ids: Vec<Id> = devices.iter().map(|d| d.device_id.clone()).collect();
    let now_ms = state.wall.now_ms();
    let protection_input =
        crate::protection::load_preview_input(&mut reading.tx, &tenant_id, &device_ids, now_ms, state).await?;
    // Nothing more is read, and the connection need not wait for the judging.
    drop(reading);
    let eval = Change { kind, global, before, after, devices, tags, moved, targets, is_preview: true }
        .judge_with_protection(state, Some(protection_input))
        .await?;

    Ok(respond::body(
        StatusCode::OK,
        &PolicyPreviewResponse {
            tenant_revision: revision,
            global_policy_version,
            builtin_policy_version,
            policy_version,
            weakens_defender: eval.weakens_defender,
            changes_patching: eval.changes_patching,
            requires_step_up: eval.requires_step_up(),
            warnings: eval.warnings,
            affected_device_count: eval.affected_device_count,
            changed_device_count: eval.changed_device_count,
            weakened_device_count: eval.weakened_device_count,
            patching_device_count: eval.patching_device_count,
            kept_device_count: eval.kept_device_count,
            ended_decision_count,
            empty_target_evaluated: eval.empty_target_evaluated,
            empty_target_weakened: eval.empty_target_weakened,
            findings: eval.findings,
            findings_truncated: eval.findings_truncated,
            sample_devices: eval.sample_devices,
            sample_devices_truncated: eval.sample_devices_truncated,
            target_previews: eval.target_previews,
            target_previews_truncated: eval.target_previews_truncated,
            protection: eval.protection,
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
    let global = load_global(&mut reading.tx, state).await?;
    let (revision, rows) = reading.tx.load_tenant_policies().await.map_err(failed)?;
    let spot = Spot {
        device: device_id.clone(),
        site: Some(placement.site_id),
        ring: Some(placement.ring),
        tags: placement.tags.iter().map(|tag| tag.id.clone()).collect(),
    };
    let input = read_levels(&tenant_id, &rows)?.input(&global, &spot);
    if !input.unreadable.is_empty() && takes_updates(&placement.policy_schemas) {
        return Err(Refusal::Internal);
    }

    let (effective_document, effective_sha256, compile_error) =
        match input.input.compile_to_show(&placement.policy_schemas, &state.builtins) {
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
            tenant_revision: revision,
            reported_policy_sha256: delivery.reported_policy_sha256.map(|b| hex_encode(&b)),
            policy_refused_sha256: delivery.policy_refused_sha256.map(|b| hex_encode(&b)),
            policy_refused_reason: delivery.policy_refused_reason,
            policy_refused_settings: delivery.policy_refused_settings,
            policy_refused_count: delivery.policy_refused_count,
            policy_refused_check: delivery.policy_refused_check,
            policy_refused_detail: delivery.policy_refused_detail,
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

/// The version and the hash of the policy that is stored for a device.
async fn compiled_now(
    tx: &mut ownrmm_db::TenantTx,
    device_id: &Id,
    state: &Shared,
) -> Result<(Option<u64>, Option<String>), Refusal> {
    let delivery = tx.device_policy_delivery_state(device_id).await.map_err(|error| database_refusal(state, &error))?;
    let compiled = delivery.and_then(|delivery| delivery.compiled);
    Ok(compiled.map_or((None, None), |policy| (Some(policy.version), Some(hex_encode(&policy.sha256)))))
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
    let global = load_global(&mut change.tx, state).await?;
    let (revision, rows) = change.tx.load_tenant_policies().await.map_err(failed)?;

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
        revision,
        req.base_global_version,
        global.global_policy_version,
    )?;

    let before_tag_set: BTreeSet<Id> = placement.tags.iter().map(|t| t.id.clone()).collect();
    let after_tag_set: BTreeSet<Id> = req.tag_ids.iter().cloned().collect();
    if placement.site_id == req.site_id && placement.ring == req.ring && before_tag_set == after_tag_set {
        let (compiled_version, compiled_sha256) = compiled_now(&mut change.tx, &device_id, state).await?;
        let resp = DevicePlacementResponse {
            placement: DevicePlacementInfo {
                device_id: placement.device_id,
                site_id: placement.site_id,
                ring: placement.ring,
                tags: placement.tags.into_iter().map(tag_info).collect(),
                tenant_revision: revision,
            },
            weakened: false,
            changes_patching: false,
            warnings: Vec::new(),
            kept_devices: 0,
            hash_changed: false,
            compiled_version,
            compiled_sha256,
        };
        change.commit(state).await?;
        return Ok(respond::body(StatusCode::OK, &resp));
    }

    let devices = vec![ActiveDevicePolicyInput {
        device_id: placement.device_id.clone(),
        site_id: placement.site_id.clone(),
        ring: placement.ring,
        policy_schemas: placement.policy_schemas.clone(),
    }];
    let tags = BTreeMap::from([(device_id.clone(), placement.tags.iter().map(|t| t.id.clone()).collect())]);
    let before = read_levels(&tenant_id, &rows)?;

    let mut eval = Change {
        kind: Kind::Place,
        global: global.clone(),
        after: before.clone(),
        before,
        devices,
        tags,
        moved: Some(Moved { site: req.site_id.clone(), ring: req.ring, tags: req.tag_ids.clone() }),
        targets: Vec::new(),
        is_preview: false,
    }
    .judge(state)
    .await?;

    let facts = facts_of(Condition::WeakensDefender, eval.requires_step_up());
    change.rejudge(Action::PlaceDevice, facts, state)?;

    let mut new_tag_rows = Vec::with_capacity(req.tag_ids.len());
    for tag_id in &req.tag_ids {
        new_tag_rows.push((new_id().map_err(|_| Refusal::Internal)?, tag_id.clone()));
    }
    change.tx.update_device_placement(&device_id, &req.site_id, req.ring, &new_tag_rows).await.map_err(failed)?;
    let new_rev = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, last_saved) =
        persist_delivery_compiles(&mut change.tx, std::mem::take(&mut eval.delivery_compiles), &global, now_ms, state)
            .await?;
    let site_changed = placement.site_id != req.site_id;
    if site_changed {
        // Place 13 (`MT-131.4`): close any active `site_offline_members` row strictly after `Place::Alert`
        // (`persist_delivery_compiles`) and before audit/commit so moving an offline device never collides on
        // `site_offline_members_one_active_per_device` (`23505`) or leaves a stale membership open.
        change.tx.close_device_site_offline_membership(&device_id, now_ms).await.map_err(failed)?;
    }
    let hash_changed = !changed_ids.is_empty();
    // A device that a limit leaves with the policy it has still has one (`MT-186`, item 8).
    let kept = match last_saved {
        Some(_) => (None, None),
        None => compiled_now(&mut change.tx, &device_id, state).await?,
    };

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "device.placement".to_owned(),
        target: Some(("device".to_owned(), Some(device_id.clone()))),
        detail: BTreeMap::from([
            ("compiled_devices".to_owned(), Value::Int(i64::try_from(compiled_devices).unwrap_or(i64::MAX))),
            ("hash_changed".to_owned(), Value::Bool(hash_changed)),
            ("kept_devices".to_owned(), Value::Int(i64::try_from(eval.kept_device_count).unwrap_or(i64::MAX))),
            ("previous_ring".to_owned(), Value::Str(ring_str(placement.ring).to_owned())),
            ("previous_site_id".to_owned(), Value::Str(placement.site_id.as_str().to_owned())),
            ("previous_tag_count".to_owned(), Value::Int(i64::try_from(placement.tags.len()).unwrap_or(i64::MAX))),
            ("ring".to_owned(), Value::Str(ring_str(req.ring).to_owned())),
            ("site_id".to_owned(), Value::Str(req.site_id.as_str().to_owned())),
            ("tag_count".to_owned(), Value::Int(i64::try_from(req.tag_ids.len()).unwrap_or(i64::MAX))),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
            ("changes_patching".to_owned(), Value::Bool(eval.changes_patching)),
        ]),
    });

    let mut ordered_tags: Vec<TagInfo> =
        req.tag_ids.iter().filter_map(|id| rows.tags.get(id).cloned().map(tag_info)).collect();
    ordered_tags.sort_by_key(|t| t.priority);
    let (compiled_version, compiled_sha256) = last_saved.map_or(kept, |(v, h)| (Some(v), Some(h)));

    let channels = state.channels.clone();
    let site_offline = state.site_offline.clone();
    change
        .commit_then_or_uncertain(state, move || {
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
            changes_patching: eval.changes_patching,
            warnings: eval.warnings,
            kept_devices: eval.kept_device_count,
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
    let (revision, rows) = change.tx.load_tenant_policies().await.map_err(failed)?;
    let existing = rows.tags.get(&tag_id).cloned().ok_or(Refusal::NotFound)?;

    let priority_changed = existing.priority != req.priority;
    let name_changed = existing.name != req.name;

    // Unconditionally check base_tenant_revision and base_global_version before no-op (`MT-117.2`, `MT-119.7`).
    let global_opt = if priority_changed || req.base_global_version.is_some() {
        let global = load_global(&mut change.tx, state).await?;
        check_optional_revisions(
            req.base_tenant_revision,
            revision,
            req.base_global_version,
            global.global_policy_version,
        )?;
        Some(global)
    } else {
        check_optional_revisions(req.base_tenant_revision, revision, None, 0)?;
        None
    };

    if !priority_changed && !name_changed {
        let resp = TagUpdateResponse {
            tag: tag_info(existing),
            tenant_revision: revision,
            weakened: false,
            changes_patching: false,
            warnings: Vec::new(),
            compiled_devices: 0,
            kept_devices: 0,
            changed_devices: 0,
        };
        change.commit(state).await?;
        return Ok(respond::body(StatusCode::OK, &resp));
    }

    // Check duplicate name / duplicate priority early before locking devices or evaluating cascade (`MT-118`).
    if rows.tags.values().any(|t| t.id != tag_id && t.name == req.name)
        || rows.tags.values().any(|t| t.id != tag_id && t.priority == req.priority)
    {
        return Err(Refusal::Conflict);
    }

    let before = read_levels(&tenant_id, &rows)?;
    let targets = if priority_changed { targets_of_tag(&before, &tag_id) } else { Vec::new() };
    let mut eval = if targets.is_empty() {
        Judged::default()
    } else {
        let global = global_opt.clone().ok_or(Refusal::Internal)?;
        let (devices, tags) = reached(&mut change.tx, &targets, false, state).await?;
        let mut after = before.clone();
        after.set_tag_priority(&tag_id, req.priority);
        let eval =
            Change { kind: Kind::Place, global, before, after, devices, tags, moved: None, targets, is_preview: false }
                .judge(state)
                .await?;
        let facts = facts_of(Condition::TagChangeWeakensDefender, eval.requires_step_up());
        change.rejudge(Action::ManageTenantObjects, facts, state)?;
        eval
    };

    let updated = match change.tx.update_tag(&tag_id, &req.name, req.priority).await.map_err(failed)? {
        UpdatedTag::Updated(row) => row,
        UpdatedTag::DuplicateName | UpdatedTag::DuplicatePriority => return Err(Refusal::Conflict),
    };
    let new_rev =
        if priority_changed { change.tx.bump_tenant_policy_revision().await.map_err(failed)? } else { revision };
    let (compiled_devices, changed_ids) = if let Some(global) = &global_opt
        && !eval.delivery_compiles.is_empty()
    {
        let (c, ids, _) = persist_delivery_compiles(
            &mut change.tx,
            std::mem::take(&mut eval.delivery_compiles),
            global,
            now_ms,
            state,
        )
        .await?;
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
            ("kept_devices".to_owned(), Value::Int(i64::try_from(eval.kept_device_count).unwrap_or(i64::MAX))),
            ("name".to_owned(), Value::Str(updated.name.clone())),
            ("previous_name".to_owned(), Value::Str(existing.name)),
            ("previous_priority".to_owned(), Value::Int(i64::from(existing.priority))),
            ("priority".to_owned(), Value::Int(i64::from(updated.priority))),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
            ("changes_patching".to_owned(), Value::Bool(eval.changes_patching)),
        ]),
    });

    let channels = state.channels.clone();
    change
        .commit_then_or_uncertain(state, move || {
            wake_devices(&channels, &changed_ids);
        })
        .await?;
    Ok(respond::body(
        StatusCode::OK,
        &TagUpdateResponse {
            tag: tag_info(updated),
            tenant_revision: new_rev,
            weakened: eval.weakens_defender,
            changes_patching: eval.changes_patching,
            warnings: eval.warnings,
            compiled_devices,
            kept_devices: eval.kept_device_count,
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
    let global = load_global(&mut change.tx, state).await?;
    let (revision, rows) = change.tx.load_tenant_policies().await.map_err(failed)?;
    let _existing = rows.tags.get(&tag_id).ok_or(Refusal::NotFound)?;

    check_optional_revisions(
        query.base_tenant_revision,
        revision,
        query.base_global_version,
        global.global_policy_version,
    )?;

    let before = read_levels(&tenant_id, &rows)?;
    let targets = targets_of_tag(&before, &tag_id);
    let (devices, tags) = reached(&mut change.tx, &targets, false, state).await?;
    let mut after = before.clone();
    after.remove_tag(&tag_id);

    let mut eval = Change {
        kind: Kind::Place,
        global: global.clone(),
        before,
        after,
        devices,
        tags,
        moved: None,
        targets,
        is_preview: false,
    }
    .judge(state)
    .await?;

    let facts = facts_of(Condition::TagChangeWeakensDefender, eval.requires_step_up());
    change.rejudge(Action::ManageTenantObjects, facts, state)?;

    let deleted = match change.tx.delete_tag_cascade(&tag_id, &actor, now_ms).await {
        Ok(found) => found.ok_or(Refusal::NotFound)?,
        // MT-146: a rule still targets the tag.
        Err(error) if error.kind() == ErrorKind::ForeignKey => return Err(Refusal::Conflict),
        Err(error) => return Err(failed(error)),
    };
    let _ = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let (compiled_devices, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, std::mem::take(&mut eval.delivery_compiles), &global, now_ms, state)
            .await?;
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
            ("kept_devices".to_owned(), Value::Int(i64::try_from(eval.kept_device_count).unwrap_or(i64::MAX))),
            ("decisions_ended".to_owned(), Value::Int(i64::try_from(deleted.decisions_ended).unwrap_or(i64::MAX))),
            ("devices_untagged".to_owned(), Value::Int(i64::try_from(deleted.devices_untagged).unwrap_or(i64::MAX))),
            ("name".to_owned(), Value::Str(deleted.tag.name)),
            ("priority".to_owned(), Value::Int(i64::from(deleted.tag.priority))),
            ("weakened".to_owned(), Value::Bool(eval.weakens_defender)),
            ("changes_patching".to_owned(), Value::Bool(eval.changes_patching)),
        ]),
    });

    let channels = state.channels.clone();
    change
        .commit_then_or_uncertain(state, move || {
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

/// What a change of a global policy does: to Defender (`MT-63`), and to patching (`WU-127`). No tenant is compiled for it.
fn judge_global(
    before: Option<&Result<PolicyDocument, Refusal>>,
    after: &PolicyDocument,
    state: &Shared,
) -> Result<(WeakeningReport, bool), Refusal> {
    let before = match (before, after) {
        (None, _) => None,
        (Some(Ok(before)), _) => Some(before),
        // What cannot be read could have said anything, and has to be replaceable (`MT-186`, item 1).
        (Some(Err(_)), PolicyDocument::WindowsUpdate(_)) => return Ok((WeakeningReport::default(), true)),
        (Some(Err(_)), PolicyDocument::Defender(_)) => return Err(Refusal::Internal),
    };
    match (before, after) {
        (Some(PolicyDocument::Defender(_)) | None, PolicyDocument::Defender(after)) => {
            let before = before.and_then(PolicyDocument::as_defender);
            let report = compare_defender_global_policy_with_builtins(before, Some(after), &state.builtins);
            Ok((report.map_err(map_compile_err)?, false))
        }
        (Some(PolicyDocument::WindowsUpdate(_)) | None, PolicyDocument::WindowsUpdate(after)) => {
            let before = before.and_then(PolicyDocument::as_windows_update);
            Ok((WeakeningReport::default(), global_changes_patching(before, Some(after))))
        }
        _ => Err(Refusal::Internal),
    }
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
    let after_doc = requested_document(family, &req.document)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.platform_read(state).await?;
    let snap = reading.tx.read_global_policy(family).await.map_err(failed)?;
    check_builtin_version(state, snap.builtin_policy_version)?;
    let before_doc = snap.policy.as_ref().map(|p| stored_document(family, &p.document_json));
    let (report, changes_patching) = judge_global(before_doc.as_ref(), &after_doc, state)?;
    let weakens_defender = report.is_weakening();
    let findings =
        findings_of(&report).map(|(setting, pass, kind)| GlobalPolicyPreviewFinding { setting, pass, kind }).collect();

    Ok(respond::body(
        StatusCode::OK,
        &GlobalPolicyPreviewResponse {
            family: family.to_owned(),
            current_version: snap.policy.as_ref().map_or(0, |p| p.version),
            global_policy_version: snap.global_policy_version,
            builtin_policy_version: snap.builtin_policy_version,
            weakens_defender,
            changes_patching,
            warnings: after_doc.warnings_alone(),
            requires_step_up: weakens_defender || changes_patching,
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
    let after_doc = requested_document(family, &req.document)?;
    let after_canonical = canonical_text(&after_doc)?;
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

    let before_doc = snap.policy.as_ref().map(|p| stored_document(family, &p.document_json));
    let unchanged = match &before_doc {
        Some(before) => before.as_ref().ok() == Some(&after_doc),
        None => after_doc.is_empty(),
    };
    if unchanged {
        let info = global_policy_info(family, &snap)?;
        change.commit(state).await?;
        return Ok(respond::body(
            StatusCode::OK,
            &GlobalPolicyUpdateResponse { policy: info, weakened: false, changes_patching: false },
        ));
    }

    let (report, changes_patching) = judge_global(before_doc.as_ref(), &after_doc, state)?;
    let weakened = report.is_weakening();
    let facts = facts_of(Condition::GlobalScriptOrWeakerPolicy, weakened || changes_patching);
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
            ("changes_patching".to_owned(), Value::Bool(changes_patching)),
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
        .commit_then_or_uncertain(state, move || {
            recompiler.request_sweep();
        })
        .await?;
    Ok(respond::body(StatusCode::OK, &GlobalPolicyUpdateResponse { policy: info, weakened, changes_patching }))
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
