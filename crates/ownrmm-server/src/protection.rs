//! Protection floor HTTP endpoints, status/preview helpers, and signing requests (`docs/spec/multi-tenancy.md`,
//! `MT-285` to `MT-288`; `docs/spec/protection-floor.md`, `PF-3`, `PF-5`, `PF-13`, `PF-14`, `PF-17`, `PF-18`,
//! `PF-22`, `PF-23`, section 9).
//!
//! No endpoint here logs, audits, or echoes any policy setting value in audit details or logs — only identifiers,
//! timestamps, key hints, counts, and setting names.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AuditRecord, DevicePolicyDeliveryState, Hold, PolicyTarget, Role, SigningDevice, StorePolicyStatementOutcome,
    TenantProtectionExceptions, TenantSigningSettings, TenantTx,
};
use ownrmm_policy::floor::{Floor, Values, classify_needed_exceptions};
use ownrmm_policy::{CompiledPolicy, IMAGINED_DEVICE_ID_BYTES};
use ownrmm_proto::api::{
    DeviceRing, DeviceUninstallRequestResponse, EmptyRequest, JOB_REQUEST_BYTES, PolicyStatementRequest,
    PolicyStatementResponse, PreparePolicyStatementRequest, PrepareProtectionExceptionsRequest,
    PrepareRemoveAgentRequest, ProtectionAwaitingDevice, ProtectionExceptionsRequest, ProtectionExceptionsResponse,
    ProtectionRaisedDevice, ProtectionRefusingDevice, SMALL_REQUEST_BYTES, TenantExceptionItemStatus,
    TenantExceptionsStatus, TenantProtectionStatus,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{FixedBytes, Id, Sha256Hex, hex_encode};
use ownrmm_proto::intent::protection::{
    EXCEPTION_ITEMS, EXCEPTIONS_BYTES, Exception, PcAct, TenantExceptions, in_order,
};
use ownrmm_proto::intent::{
    Clocks, ProtectionSigningAct, ProtectionSigningRequest, SIGNED_REQUEST_BYTES, SIGNER_CLOCK_MS,
    SignedProtectionRequest, SigningCode, Target,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::policy::{
    CompiledPolicyDocument, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0,
};
use ownrmm_proto::sign::Envelope;

use crate::access::{Cleared, Granted};
use crate::authz::{Action, Condition, Facts, Verdict, decide};
use crate::client::ClientKey;
use crate::devices::{DEVICE_PARAMETER, commit_uninstall};
use crate::entropy::{new_id, random_bytes};
use crate::policy_api::{load_global, read_levels};
use crate::policy_change::{ProtectionPreviewInput, takes_updates};
use crate::policy_input::{GlobalLevel, Input, Spot, TenantLevels, compile_for_delivery};
use crate::respond::{self, Refusal, SigningProblem};
use crate::session::database_refusal;
use crate::signed_mode::enforces_protection;
use crate::signing::{
    Begun, NewEntry, REQUEST_PARAMETER, Registry, SignedOutcome, keep, limited, list_for, list_in_force, stored_list,
};
use crate::state::{AppState, Listener, Shared};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Warning threshold before tenant exceptions list expiry (`PF-13` item 4, `Q-155`).
const EXPIRING_SOON_MS: u64 = 30 * DAY_MS;
/// Maximum devices returned in each status list of `GET .../protection-exceptions` (`MT-286` item 2).
const STATUS_DEVICES_CAP: usize = 500;
/// Default lifetime in days for per-PC protection and removal statements (`MT-288` item 2).
const DEFAULT_PC_STATEMENT_DAYS: u32 = 7;
/// Allowed range of days for per-PC protection and removal statements (`MT-288` item 2).
const PC_STATEMENT_DAYS: std::ops::RangeInclusive<u32> = 1..=30;

/// Every protection-floor statement waiting for its signature (`MT-288` item 1).
pub(crate) type Protections = Registry<PreparedProtection, SignedProtection, AppliedProtection>;

/// What was fixed when a protection signing request was prepared (`MT-288`).
pub(crate) struct PreparedProtection {
    action: Action,
    view: ProtectionSigningRequest,
    expected_device_id: Option<Id>,
    expected_policy_sha256: Option<Sha256Hex>,
    current_exceptions_signed_ms: Option<u64>,
}

/// The verified signed envelope handed in by the signing tool (`MT-288` item 3).
pub(crate) struct SignedProtection {
    envelope: Envelope,
}

/// Cached response stored on `Phase::Ran` for idempotent retries after a lost HTTP answer (`MT-288` item 2).
#[derive(Clone)]
pub(crate) enum AppliedProtection {
    TenantExceptions(ProtectionExceptionsResponse),
    PcException(PolicyStatementResponse),
    RemoveAgent(DeviceUninstallRequestResponse),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtectionKind {
    TenantExceptions,
    PcException,
    RemoveAgent,
}

impl PreparedProtection {
    const fn kind(&self) -> ProtectionKind {
        match &self.view.protection_act {
            ProtectionSigningAct::TenantExceptions { .. } => ProtectionKind::TenantExceptions,
            ProtectionSigningAct::PcException { .. } => ProtectionKind::PcException,
            ProtectionSigningAct::RemoveAgent { .. } => ProtectionKind::RemoveAgent,
        }
    }

    fn matches(&self, kind: ProtectionKind, device_id: Option<&Id>) -> bool {
        self.kind() == kind && self.expected_device_id.as_ref() == device_id
    }
}

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn no_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_none_or(str::is_empty) { Ok(()) } else { Err(Refusal::BadRequest) }
}

fn named_param(parameters: &RawPathParams, key: &str) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == key)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

fn map_refusal(refusal: ownrmm_proto::intent::Refusal) -> Refusal {
    match refusal {
        ownrmm_proto::intent::Refusal::UnknownSigner => Refusal::Signing(SigningProblem::KeyUnknown),
        ownrmm_proto::intent::Refusal::NoKeyList | ownrmm_proto::intent::Refusal::KeyListExpired(_) => {
            Refusal::Signing(SigningProblem::NoKeyList)
        }
        ownrmm_proto::intent::Refusal::SignedInFuture | ownrmm_proto::intent::Refusal::Expired(_) => {
            Refusal::Signing(SigningProblem::Clock)
        }
        _ => Refusal::Signing(SigningProblem::Mismatch),
    }
}

// ------------------------------------------------------------------- channel & preview helpers (`MT-287`)

/// Owned verified protection context for `channel.rs` (`MT-287` item 2).
pub(crate) struct DeliveryGateData {
    pub(crate) signed_script_mode: bool,
    pub(crate) tenant_exceptions: Vec<Exception>,
    pub(crate) verified_statement: Option<(Envelope, Vec<Exception>)>,
}

/// Verifies stored tenant exceptions and optional matching per-PC policy statement for `deliver_policy_if_due`
/// (`MT-287` item 2). Expired or untrusted statements are omitted (`verified_statement: None`).
pub(crate) fn build_delivery_gate(
    tenant_id: &Id,
    settings: Option<TenantSigningSettings>,
    stored_exc: Option<&TenantProtectionExceptions>,
    delivery: &DevicePolicyDeliveryState,
    signing_device: Option<&SigningDevice>,
    now_ms: u64,
) -> DeliveryGateData {
    let signed_script_mode = settings.as_ref().is_none_or(|s| s.signed_script_mode);
    let active_list = list_in_force(tenant_id, settings, now_ms).ok().map(|(list, _)| list);

    let tenant_exceptions = active_list
        .as_ref()
        .zip(stored_exc)
        .and_then(|(list, stored)| {
            let envelope: Envelope = json::decode(stored.exceptions_list.as_bytes(), EXCEPTIONS_BYTES * 2).ok()?;
            let parsed = list.protection_exceptions(&envelope).ok()?;
            (parsed.signed_ms <= now_ms.saturating_add(SIGNER_CLOCK_MS) && parsed.expires_ms > now_ms)
                .then_some(parsed.exceptions)
        })
        .unwrap_or_default();

    let verified_statement = active_list
        .as_ref()
        .zip(delivery.compiled.as_ref())
        .zip(delivery.policy_statement.as_deref())
        .zip(delivery.policy_statement_sha256.as_deref())
        .zip(signing_device)
        .and_then(|((((list, compiled), stmt_text), stmt_sha), dev)| {
            if stmt_sha != hex_encode(&compiled.sha256) {
                return None;
            }
            let envelope: Envelope = json::decode(stmt_text.as_bytes(), EXCEPTIONS_BYTES * 2).ok()?;
            let statement = list.protection_statement(&envelope).ok()?;
            let PcAct::Exceptions(items) = statement.act else { return None };
            if statement.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) || statement.expires_ms <= now_ms {
                return None;
            }
            if statement.target.device_id != dev.id
                || statement.target.device_key.0 != dev.public_key
                || statement.target.hostname != dev.hostname
            {
                return None;
            }
            Some((envelope, items))
        });

    DeliveryGateData { signed_script_mode, tenant_exceptions, verified_statement }
}

/// Loads tenant signing settings, active valid tenant exceptions, and per-device protection metadata on an
/// open read-only snapshot for `PolicyPreviewResponse.protection` and `UpdateDecisionPreviewResponse.protection`
/// (`MT-287` item 1).
pub(crate) async fn load_preview_input(
    tx: &mut TenantTx,
    tenant_id: &Id,
    device_ids: &[Id],
    now_ms: u64,
    state: &Shared,
) -> Result<ProtectionPreviewInput, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let settings = tx.tenant_signing().await.map_err(failed)?;
    let stored_exc = tx.protection_exceptions().await.map_err(failed)?;
    let meta_rows = tx.device_protection_meta(device_ids).await.map_err(failed)?;

    let signed_script_mode = settings.as_ref().is_none_or(|s| s.signed_script_mode);
    let signing_ref = settings.as_ref().and_then(|s| s.signing.as_ref());
    let active_list = list_in_force(tenant_id, settings.clone(), now_ms).ok().map(|(list, _)| list);

    let verified_exc = active_list.as_ref().zip(stored_exc.as_ref()).and_then(|(list, stored)| {
        let envelope: Envelope = json::decode(stored.exceptions_list.as_bytes(), EXCEPTIONS_BYTES * 2).ok()?;
        let parsed = list.protection_exceptions(&envelope).ok()?;
        (parsed.signed_ms <= now_ms.saturating_add(SIGNER_CLOCK_MS) && parsed.expires_ms > now_ms).then_some(parsed)
    });
    let exceptions_list_valid = verified_exc.is_some();
    let tenant_exceptions = verified_exc.map(|p| p.exceptions).unwrap_or_default();

    let mut device_meta = BTreeMap::new();
    for (id, row) in meta_rows {
        let enforces = enforces_protection(tenant_id, signing_ref, row.trust.as_ref(), now_ms);
        device_meta.insert(id, (row.hostname, enforces));
    }

    Ok(ProtectionPreviewInput { signed_script_mode, exceptions_list_valid, tenant_exceptions, now_ms, device_meta })
}

// ------------------------------------------------------------------- status inspection (`MT-286`)

/// `GET /api/v1/tenants/{tenant_id}/protection-exceptions` (`MT-286`, `Action::SeePolicies`).
pub async fn show_status(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_show_status(&state.0, granted, request.uri().query()).await)
}

fn compile_shown(
    input: &Input,
    listed: &BTreeMap<String, u16>,
    builtins: &ownrmm_policy::DefenderBuiltins,
) -> Option<CompiledPolicy> {
    let mut families = listed.clone();
    families.insert(DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major);
    if takes_updates(&families) && !input.unreadable.is_empty() {
        return None;
    }
    compile_for_delivery(&input.input, &families, builtins).ok().map(|(c, _)| c)
}

fn compile_target_shown(input: &Input, builtins: &ownrmm_policy::DefenderBuiltins) -> Option<CompiledPolicy> {
    let every = BTreeMap::from([(WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major)]);
    compile_shown(input, &every, builtins).or_else(|| compile_shown(input, &BTreeMap::new(), builtins))
}

fn imagined_spots(levels: &TenantLevels, target: &PolicyTarget) -> Vec<Spot> {
    let spot = |site: Option<&Id>, ring: Option<DeviceRing>, tags: Vec<Id>| Spot {
        device: Id::from_bytes(IMAGINED_DEVICE_ID_BYTES),
        site: site.cloned(),
        ring,
        tags,
    };
    let (sites, rings) = levels.update_places();
    let each_ring = || std::iter::once(None).chain(rings.iter().copied().map(Some));
    let each_site = || std::iter::once(None).chain(sites.iter().map(Some));
    match target {
        PolicyTarget::Tenant => {
            each_site().flat_map(|site| each_ring().map(move |ring| spot(site, ring, Vec::new()))).collect()
        }
        PolicyTarget::Site(site) => each_ring().map(|ring| spot(Some(site), ring, Vec::new())).collect(),
        PolicyTarget::Ring(ring) => each_site().map(|site| spot(site, Some(*ring), Vec::new())).collect(),
        PolicyTarget::Tag(tag) => vec![spot(None, None, vec![tag.clone()])],
        PolicyTarget::Device(device) => vec![Spot { device: device.clone(), ..spot(None, None, Vec::new()) }],
    }
}

async fn try_show_status(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let settings = reading.tx.tenant_signing().await.map_err(failed)?;
    let stored_exc = reading.tx.protection_exceptions().await.map_err(failed)?;
    let devices = reading.tx.protection_device_states().await.map_err(failed)?;
    let device_ids: Vec<Id> = devices.iter().map(|d| d.device_id.clone()).collect();
    let device_tags = reading.tx.device_tags_for_devices(&device_ids).await.map_err(failed)?;
    let global = load_global(&mut reading.tx, state).await?;
    let (_revision, rows) = reading.tx.load_tenant_policies().await.map_err(failed)?;
    // Release DB connection before CPU-bound policy classification (`MT-286` item 2).
    drop(reading);

    let now_ms = state.wall.now_ms();
    let permit = Arc::clone(&state.policy_judges).acquire_owned().await.map_err(|_| Refusal::Unavailable)?;
    let builtins = state.builtins.clone();
    let status = tokio::task::spawn_blocking(move || {
        let result = compute_tenant_status(
            &tenant_id,
            settings,
            stored_exc,
            devices,
            &device_tags,
            &global,
            &rows,
            &builtins,
            now_ms,
        );
        drop(permit);
        result
    })
    .await
    .map_err(|_| Refusal::Internal)??;

    Ok(respond::body(StatusCode::OK, &status))
}

#[expect(clippy::too_many_arguments, reason = "pure blocking aggregation of one snapshot's protection state")]
fn compute_tenant_status(
    tenant_id: &Id,
    settings: Option<TenantSigningSettings>,
    stored_exc: Option<TenantProtectionExceptions>,
    devices: Vec<ownrmm_db::ProtectionDeviceState>,
    device_tags: &BTreeMap<Id, Vec<Id>>,
    global: &GlobalLevel,
    rows: &ownrmm_db::TenantPolicies,
    builtins: &ownrmm_policy::DefenderBuiltins,
    now_ms: u64,
) -> Result<TenantProtectionStatus, Refusal> {
    let levels = read_levels(tenant_id, rows)?;
    let signed_script_mode = settings.as_ref().is_none_or(|s| s.signed_script_mode);
    let signing_ref = settings.as_ref().and_then(|s| s.signing.as_ref());
    let stored_key_list = signing_ref.and_then(|s| stored_list(tenant_id, s)).map(|(list, _)| list);
    let active_key_list = list_in_force(tenant_id, settings.clone(), now_ms).ok().map(|(list, _)| list);
    let clocks = Clocks { signed_floor_ms: now_ms, server_ms: Some(now_ms), wall_ms: now_ms };

    let parsed_exc: Option<(Envelope, TenantExceptions, bool, String)> = stored_exc.and_then(|stored| {
        let envelope: Envelope = json::decode(stored.exceptions_list.as_bytes(), EXCEPTIONS_BYTES * 2).ok()?;
        let verified = active_key_list.as_ref().and_then(|list| list.protection_exceptions(&envelope).ok());
        let signer_key_active = verified.is_some();
        let payload = verified.or_else(|| {
            TenantExceptions::decode_unverified_envelope(&envelope).ok().filter(|p| p.tenant_id == *tenant_id)
        })?;
        Some((envelope, payload, signer_key_active, stored.exceptions_list))
    });

    let active_tenant_items: Vec<Exception> = parsed_exc
        .as_ref()
        .filter(|(_, p, active, _)| {
            *active && p.expires_ms > now_ms && p.signed_ms <= now_ms.saturating_add(SIGNER_CLOCK_MS)
        })
        .map(|(_, p, _, _)| p.exceptions.clone())
        .unwrap_or_default();

    // Compile each active device equivalence class once (`MT-286` item 2).
    let mut shown_classes: BTreeMap<(Spot, [bool; 2]), Option<CompiledPolicyDocument>> = BTreeMap::new();
    let mut delivery_classes: BTreeMap<(Spot, [bool; 2]), Option<CompiledPolicyDocument>> = BTreeMap::new();

    let mut active_device_count: u32 = 0;
    let mut protection_enforced_count: u32 = 0;
    let mut refusing_device_count: u32 = 0;
    let mut refusing_devices = Vec::new();
    let mut raised_device_count: u32 = 0;
    let mut raised_devices = Vec::new();
    let mut awaiting_signature_device_count: u32 = 0;
    let mut awaiting_signature_devices = Vec::new();

    // Compiled `Values` paired with optional refused settings for `classify_needed_exceptions` (`PF-17`).
    let mut class_values: Vec<Values> = Vec::new();
    let mut class_val_idx: BTreeMap<(Spot, [bool; 2]), usize> = BTreeMap::new();
    let mut refusing_class_refs: Vec<(usize, Vec<String>)> = Vec::new();

    for dev in &devices {
        active_device_count = active_device_count.saturating_add(1);
        let enforces = enforces_protection(tenant_id, signing_ref, dev.trust.as_ref(), now_ms);
        if enforces {
            protection_enforced_count = protection_enforced_count.saturating_add(1);
        }

        let spot = Spot {
            device: dev.device_id.clone(),
            site: Some(dev.site_id.clone()),
            ring: Some(dev.ring),
            tags: device_tags.get(&dev.device_id).cloned().unwrap_or_default(),
        };
        let takes_defender =
            dev.policy_schemas.get(DEFENDER_FAMILY).is_some_and(|major| *major >= DEFENDER_SCHEMA_V1_0.major);
        let takes_upd = takes_updates(&dev.policy_schemas);
        let class_key = (levels.standing(&spot), [takes_defender, takes_upd]);

        if !shown_classes.contains_key(&class_key) {
            let input = levels.input(global, &spot);
            let shown_doc = compile_shown(&input, &dev.policy_schemas, builtins).map(|c| c.document);
            if let Some(ref doc) = shown_doc {
                let idx = class_values.len();
                class_values.push(Values::of(doc));
                class_val_idx.insert(class_key.clone(), idx);
            }
            shown_classes.insert(class_key.clone(), shown_doc);

            let deliv_doc = if takes_upd && !input.unreadable.is_empty() {
                None
            } else {
                compile_for_delivery(&input.input, &dev.policy_schemas, builtins)
                    .ok()
                    .filter(|(c, _)| !c.document.families.is_empty())
                    .map(|(c, _)| c.document)
            };
            delivery_classes.insert(class_key.clone(), deliv_doc);
        }

        let compiled_sha_hex = dev.compiled_sha256.map(|bytes| hex_encode(&bytes));

        if let Some(refused_settings) = &dev.policy_refused_settings {
            refusing_device_count = refusing_device_count.saturating_add(1);
            if let Some(&idx) = class_val_idx.get(&class_key) {
                refusing_class_refs.push((idx, refused_settings.clone()));
            }
            if refusing_devices.len() < STATUS_DEVICES_CAP {
                let has_matching_statement =
                    compiled_sha_hex.as_deref().is_some_and(|sha| dev.policy_statement_sha256.as_deref() == Some(sha));
                refusing_devices.push(ProtectionRefusingDevice {
                    device_id: dev.device_id.clone(),
                    hostname: dev.hostname.clone(),
                    policy_sha256: compiled_sha_hex.clone(),
                    refused_policy_sha256: dev.policy_refused_sha256.map(|bytes| hex_encode(&bytes)),
                    enforces_protection: enforces,
                    refused_settings: refused_settings.clone(),
                    refused_count: dev.policy_refused_count.unwrap_or(0),
                    refused_check: dev.policy_refused_check.clone(),
                    refused_detail: dev.policy_refused_detail.clone(),
                    has_matching_statement,
                });
            }
        }

        let policy_raised = dev.policy_raised_settings.clone().unwrap_or_default();
        let patch_raised = dev.patch_raised_settings.clone().unwrap_or_default();
        if !policy_raised.is_empty() || !patch_raised.is_empty() {
            raised_device_count = raised_device_count.saturating_add(1);
            if raised_devices.len() < STATUS_DEVICES_CAP {
                raised_devices.push(ProtectionRaisedDevice {
                    device_id: dev.device_id.clone(),
                    hostname: dev.hostname.clone(),
                    policy_raised_settings: policy_raised,
                    patch_raised_settings: patch_raised,
                });
            }
        }

        // `awaiting_signature_devices` (`MT-286` item 2, aligned with `MT-287` item 2).
        if signed_script_mode
            && dev.reported_policy_sha256.is_none()
            && dev.policy_refused_settings.is_none()
            && let Some(compiled_sha) = &compiled_sha_hex
            && let Some(Some(deliv_doc)) = delivery_classes.get(&class_key)
        {
            let mut combined = active_tenant_items.clone();
            if dev.policy_statement_sha256.as_deref() == Some(compiled_sha.as_str())
                && let Some(stmt_text) = dev.policy_statement.as_deref()
                && let Some(list) = active_key_list.as_ref()
                && let Some(hostname) = dev.hostname.as_deref()
                && let Some(public_key) = dev.public_key
                && let Ok(env) = json::decode::<Envelope>(stmt_text.as_bytes(), EXCEPTIONS_BYTES * 2)
                && let Ok(stmt) = list.protection_statement(&env)
                && let PcAct::Exceptions(pc_items) = stmt.act
                && stmt.signed_ms <= now_ms.saturating_add(SIGNER_CLOCK_MS)
                && stmt.expires_ms > now_ms
                && stmt.target.device_id == dev.device_id
                && stmt.target.device_key.0 == public_key
                && stmt.target.hostname == hostname
            {
                combined.extend(pc_items);
            }
            let present: Vec<&str> = deliv_doc.families.keys().map(String::as_str).collect();
            let floor = Floor::start(&present);
            let values = Values::of(deliv_doc);
            if let Err(too_weak) = floor.judge(&values, &combined, &clocks) {
                awaiting_signature_device_count = awaiting_signature_device_count.saturating_add(1);
                if awaiting_signature_devices.len() < STATUS_DEVICES_CAP {
                    awaiting_signature_devices.push(ProtectionAwaitingDevice {
                        device_id: dev.device_id.clone(),
                        hostname: dev.hostname.clone(),
                        policy_sha256: compiled_sha.clone(),
                        enforces_protection: enforces,
                        missing_settings: too_weak.settings.into_iter().map(|s| s.to_string()).collect(),
                        missing_count: u32::try_from(too_weak.count).unwrap_or(u32::MAX),
                    });
                }
            }
        }
    }

    let exceptions_list = if let Some((envelope, payload, signer_key_active, raw_envelope)) = parsed_exc {
        // Also evaluate assigned target baselines (including `update_decisions`) for `PF-17` unneeded detection.
        let mut target_spots_seen: BTreeSet<Spot> = BTreeSet::new();
        let mut target_values: Vec<Values> = Vec::new();
        let mut all_targets: Vec<&PolicyTarget> = rows.assignments.iter().map(|a| &a.target).collect();
        all_targets.extend(rows.decisions.iter().map(|d| &d.target));
        for target in all_targets {
            for spot in imagined_spots(&levels, target) {
                let standing = levels.standing(&spot);
                if target_spots_seen.insert(standing) {
                    let input = levels.input(global, &spot);
                    if let Some(compiled) = compile_target_shown(&input, builtins) {
                        target_values.push(Values::of(&compiled.document));
                    }
                }
            }
        }

        let mut docs_and_refused: Vec<(&Values, Option<&[String]>)> =
            Vec::with_capacity(class_values.len() + refusing_class_refs.len() + target_values.len());
        for vals in &class_values {
            docs_and_refused.push((vals, None));
        }
        for (idx, refused) in &refusing_class_refs {
            docs_and_refused.push((&class_values[*idx], Some(refused.as_slice())));
        }
        for vals in &target_values {
            docs_and_refused.push((vals, None));
        }

        let needed_flags = classify_needed_exceptions(&payload.exceptions, &docs_and_refused, &clocks);
        let items: Vec<TenantExceptionItemStatus> = payload
            .exceptions
            .into_iter()
            .zip(needed_flags)
            .map(|(item, needed)| {
                let expired = item.until_ms.is_some_and(|u| u <= now_ms);
                TenantExceptionItemStatus { item, needed, expired }
            })
            .collect();
        let unneeded_count = u32::try_from(items.iter().filter(|i| !i.needed).count()).unwrap_or(u32::MAX);
        let expired = payload.expires_ms <= now_ms;
        let expiring_soon = !expired && payload.expires_ms.saturating_sub(now_ms) <= EXPIRING_SOON_MS;
        let signer = stored_key_list
            .as_ref()
            .and_then(|list| list.signers().find(|(k, _)| k.key_id() == envelope.key_id).map(|(_, n)| n.to_owned()));

        Some(TenantExceptionsStatus {
            signed_ms: payload.signed_ms,
            expires_ms: payload.expires_ms,
            key_id: envelope.key_id,
            signer,
            signer_key_active,
            expired,
            expiring_soon,
            items,
            unneeded_count,
            envelope: raw_envelope,
        })
    } else {
        None
    };

    Ok(TenantProtectionStatus {
        signed_script_mode,
        active_device_count,
        protection_enforced_count,
        exceptions_list,
        refusing_devices,
        refusing_device_count,
        raised_devices,
        raised_device_count,
        awaiting_signature_devices,
        awaiting_signature_device_count,
    })
}

// ------------------------------------------------------------------- direct upload & shared commit (`MT-285`)

/// `PUT /api/v1/tenants/{tenant_id}/protection-exceptions` (`MT-285` item 1, `Action::ChangeTenantSettings`).
///
/// Holds `Condition::LoosensTenantSetting` so fresh step-up is always required.
pub async fn put_exceptions(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_put_exceptions(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_put_exceptions(
    state: &Shared,
    granted: Granted,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    // MT-285 item 1: always hold `LoosensTenantSetting` so fresh step-up is required.
    let cleared = granted.confirm(Facts::none().holds(Condition::LoosensTenantSetting))?;
    no_query(query)?;
    let req: ProtectionExceptionsRequest = respond::read_json(body, JOB_REQUEST_BYTES).await?;
    let resp = commit_exceptions(state, &cleared, &req.exceptions_list, |_| ()).await?;
    Ok(respond::body(StatusCode::OK, &resp))
}

async fn commit_exceptions(
    state: &Shared,
    cleared: &Cleared,
    envelope: &Envelope,
    on_commit: impl FnOnce(ProtectionExceptionsResponse) + Send + 'static,
) -> Result<ProtectionExceptionsResponse, Refusal> {
    let canonical = serde_json::to_string(envelope).map_err(|_| Refusal::Internal)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let tenant_id = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let settings = change.tx.tenant_signing().await.map_err(failed)?;
    let (list, _) = list_in_force(&tenant_id, settings, now_ms)?;
    let parsed = list.protection_exceptions(envelope).map_err(map_refusal)?;
    if parsed.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) || parsed.expires_ms <= now_ms {
        return Err(Refusal::Signing(SigningProblem::Clock));
    }

    let stored = change.tx.store_protection_exceptions(&canonical, parsed.signed_ms, now_ms).await.map_err(failed)?;
    if !stored {
        return Err(Refusal::Signing(SigningProblem::ListOld));
    }

    let exception_count = u32::try_from(parsed.exceptions.len()).unwrap_or(u32::MAX);
    let key_id = envelope.key_id.clone();
    let num = |v: u64| Value::Int(i64::try_from(v).unwrap_or(i64::MAX));
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "tenant.protection_exceptions_update".to_owned(),
        target: Some(("tenant".to_owned(), Some(tenant_id.clone()))),
        detail: BTreeMap::from([
            ("exception_count".to_owned(), Value::Int(i64::from(exception_count))),
            ("expires_ms".to_owned(), num(parsed.expires_ms)),
            ("key_id".to_owned(), Value::Str(key_id.clone())),
            ("signed_ms".to_owned(), num(parsed.signed_ms)),
        ]),
    });

    let response = ProtectionExceptionsResponse {
        signed_ms: parsed.signed_ms,
        expires_ms: parsed.expires_ms,
        key_id,
        exception_count,
    };
    let response_for_hook = response.clone();
    let channels = state.channels.clone();
    let wake_tenant = tenant_id.clone();
    change
        .commit_then(state, move || {
            channels.wake_trust_of_tenant(&wake_tenant);
            on_commit(response_for_hook);
        })
        .await?;

    Ok(response)
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement` (`MT-285` item 2, `Action::EditPolicy`).
///
/// Holds `Condition::WeakensDefender` so fresh step-up is always required.
pub async fn post_policy_statement(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_post_policy_statement(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_post_policy_statement(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    // MT-285 item 2: always hold `WeakensDefender` so fresh step-up is required.
    let cleared = granted.confirm(Facts::none().holds(Condition::WeakensDefender))?;
    no_query(query)?;
    let device_id = named_param(parameters, DEVICE_PARAMETER)?;
    let req: PolicyStatementRequest = respond::read_json(body, JOB_REQUEST_BYTES).await?;
    let resp =
        commit_policy_statement(state, &cleared, &device_id, req.policy_sha256, &req.statement, false, |_| ()).await?;
    Ok(respond::body(StatusCode::OK, &resp))
}

async fn commit_policy_statement(
    state: &Shared,
    cleared: &Cleared,
    device_id: &Id,
    policy_sha256: Sha256Hex,
    envelope: &Envelope,
    check_taken_back: bool,
    on_commit: impl FnOnce(PolicyStatementResponse) + Send + 'static,
) -> Result<PolicyStatementResponse, Refusal> {
    let canonical = serde_json::to_string(envelope).map_err(|_| Refusal::Internal)?;
    let policy_sha256_hex = policy_sha256.to_string();

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let tenant_id = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();

    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let settings = change.tx.tenant_signing().await.map_err(failed)?;
    let (list, _) = list_in_force(&tenant_id, settings, now_ms)?;
    let statement = list.protection_statement(envelope).map_err(map_refusal)?;
    let PcAct::Exceptions(exceptions) = &statement.act else {
        return Err(Refusal::Signing(SigningProblem::Mismatch));
    };
    if statement.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) || statement.expires_ms <= now_ms {
        return Err(Refusal::Signing(SigningProblem::Clock));
    }
    if check_taken_back
        && change.tx.any_taken_back(std::slice::from_ref(&statement.statement_id)).await.map_err(failed)?
    {
        return Err(Refusal::Signing(SigningProblem::Stale));
    }

    let device = change
        .tx
        .signing_devices(std::slice::from_ref(device_id))
        .await
        .map_err(failed)?
        .into_iter()
        .next()
        .ok_or(Refusal::NotFound)?;
    if statement.target.device_id != device.id
        || statement.target.device_key.0 != device.public_key
        || statement.target.hostname != device.hostname
    {
        return Err(Refusal::Signing(SigningProblem::Mismatch));
    }

    match change
        .tx
        .store_policy_statement(device_id, &policy_sha256_hex, statement.statement_id.as_str(), &canonical)
        .await
        .map_err(failed)?
    {
        StorePolicyStatementOutcome::Stored => {}
        StorePolicyStatementOutcome::DeviceNotFound => return Err(Refusal::NotFound),
        StorePolicyStatementOutcome::PolicyMismatch => return Err(Refusal::Conflict),
    }

    let exception_count = u32::try_from(exceptions.len()).unwrap_or(u32::MAX);
    let key_id = envelope.key_id.clone();
    let num = |v: u64| Value::Int(i64::try_from(v).unwrap_or(i64::MAX));
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "device.policy_statement_attach".to_owned(),
        target: Some(("device".to_owned(), Some(device_id.clone()))),
        detail: BTreeMap::from([
            ("exception_count".to_owned(), Value::Int(i64::from(exception_count))),
            ("expires_ms".to_owned(), num(statement.expires_ms)),
            ("key_id".to_owned(), Value::Str(key_id.clone())),
            ("policy_sha256".to_owned(), Value::Str(policy_sha256_hex)),
            ("signed_ms".to_owned(), num(statement.signed_ms)),
            ("statement_id".to_owned(), Value::Str(statement.statement_id.as_str().to_owned())),
        ]),
    });

    let response = PolicyStatementResponse {
        statement_id: statement.statement_id,
        key_id,
        policy_sha256,
        signed_ms: statement.signed_ms,
        expires_ms: statement.expires_ms,
        exception_count,
    };
    let response_for_hook = response.clone();
    let channels = state.channels.clone();
    let wake_device = device_id.clone();
    change
        .commit_then(state, move || {
            channels.wake_policy(&wake_device);
            on_commit(response_for_hook);
        })
        .await?;

    Ok(response)
}

// ------------------------------------------------------------------- signing requests (`MT-288`)

fn validate_exceptions_payload_size(
    exceptions: &[Exception],
    now_ms: u64,
    allow_empty: bool,
) -> Result<Vec<Exception>, Refusal> {
    if (!allow_empty && exceptions.is_empty()) || exceptions.len() > EXCEPTION_ITEMS {
        return Err(Refusal::BadRequest);
    }
    if exceptions.iter().any(|e| !e.is_valid(now_ms)) {
        return Err(Refusal::BadRequest);
    }
    Ok(in_order(exceptions.to_vec()))
}

/// `POST /api/v1/tenants/{tenant_id}/protection-exceptions/signing-requests` (`MT-288` item 2).
pub async fn prepare_exceptions(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_prepare_exceptions(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_prepare_exceptions(
    state: &Shared,
    granted: Granted,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::LoosensTenantSetting))?;
    no_query(query)?;
    let req: PrepareProtectionExceptionsRequest = respond::read_json(body, JOB_REQUEST_BYTES).await?;
    let tenant_id = cleared.scope()?.tenant().clone();
    let operator = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    if reading.tenant_archived {
        return Err(Refusal::Conflict);
    }
    let now_ms = state.wall.now_ms();
    let ordered = validate_exceptions_payload_size(&req.exceptions, now_ms, true)?;
    let settings = reading.tx.tenant_signing().await.map_err(failed)?;
    let (_, key_list) = list_in_force(&tenant_id, settings, now_ms)?;
    let current = reading.tx.protection_exceptions().await.map_err(failed)?;
    drop(reading);

    let current_signed_ms = current.as_ref().map(|c| c.signed_ms);
    let current_exceptions =
        current.and_then(|c| json::decode(c.exceptions_list.as_bytes(), EXCEPTIONS_BYTES * 2).ok());

    let request_id = new_id().map_err(|_| Refusal::Internal)?;
    let view = ProtectionSigningRequest {
        request_id: request_id.clone(),
        tenant_id: tenant_id.clone(),
        server_ms: now_ms,
        key_list,
        protection_act: ProtectionSigningAct::TenantExceptions { current_exceptions, desired_exceptions: ordered },
    };
    view.check(now_ms).map_err(|_| Refusal::BadRequest)?;

    let code = SigningCode::from_random(random_bytes().map_err(|_| Refusal::Internal)?);
    let prepared = PreparedProtection {
        action: Action::ChangeTenantSettings,
        view,
        expected_device_id: None,
        expected_policy_sha256: None,
        current_exceptions_signed_ms: current_signed_ms,
    };
    keep(
        state,
        &state.signing_protection,
        NewEntry { id: request_id, operator, tenant: tenant_id, code, devices: 0, prepared },
        now_ms,
    )
}

/// `POST /api/v1/tenants/{tenant_id}/protection-exceptions/signing-requests/{request_id}/apply` (`MT-288` item 2).
pub async fn apply_exceptions(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_apply_exceptions(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_apply_exceptions(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::LoosensTenantSetting))?;
    no_query(query)?;
    let request_id = named_param(parameters, REQUEST_PARAMETER)?;
    let _: EmptyRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let operator = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let now_mono_ms = state.clock.monotonic_ms();

    let (signed, running) = match state.signing_protection.begin_once(&operator, &tenant_id, &request_id, now_mono_ms) {
        Begun::Run { prepared, signed, running } => {
            if !prepared.matches(ProtectionKind::TenantExceptions, None) {
                return Err(Refusal::NotFound);
            }
            (signed, running)
        }
        Begun::NotSigned => {
            let matches = state.signing_protection.of_operator(&operator, &tenant_id, &request_id, now_mono_ms, |e| {
                e.prepared().matches(ProtectionKind::TenantExceptions, None)
            });
            if matches == Some(true) {
                return Err(Refusal::Signing(SigningProblem::NotSigned));
            }
            return Err(Refusal::NotFound);
        }
        Begun::Busy => return Err(Refusal::Conflict),
        Begun::Gone => {
            if let Some((prepared, Some(applied))) =
                state.signing_protection.ran_result(&operator, &tenant_id, &request_id, now_mono_ms)
                && prepared.matches(ProtectionKind::TenantExceptions, None)
                && let AppliedProtection::TenantExceptions(ref resp) = *applied
            {
                return Ok(respond::body(StatusCode::OK, resp));
            }
            return Err(Refusal::NotFound);
        }
    };

    let registry = Arc::clone(&state.signing_protection);
    let ran_id = request_id.clone();
    let resp = commit_exceptions(state, &cleared, &signed.envelope, move |applied| {
        registry.ran_with(&ran_id, AppliedProtection::TenantExceptions(applied));
        drop(running);
    })
    .await?;
    Ok(respond::body(StatusCode::OK, &resp))
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement/signing-requests` (`MT-288` item 2).
pub async fn prepare_policy_statement(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_prepare_policy_statement(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_prepare_policy_statement(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::WeakensDefender))?;
    no_query(query)?;
    let device_id = named_param(parameters, DEVICE_PARAMETER)?;
    let req: PreparePolicyStatementRequest = respond::read_json(body, JOB_REQUEST_BYTES).await?;
    let days = req.expires_in_days.unwrap_or(DEFAULT_PC_STATEMENT_DAYS);
    if !PC_STATEMENT_DAYS.contains(&days) {
        return Err(Refusal::BadRequest);
    }
    let tenant_id = cleared.scope()?.tenant().clone();
    let operator = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    if reading.tenant_archived {
        return Err(Refusal::Conflict);
    }
    let now_ms = state.wall.now_ms();
    let ordered = validate_exceptions_payload_size(&req.exceptions, now_ms, false)?;
    let settings = reading.tx.tenant_signing().await.map_err(failed)?;
    let (_, key_list) = list_in_force(&tenant_id, settings, now_ms)?;

    let delivery =
        reading.tx.device_policy_delivery_state(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    if delivery.revoked {
        return Err(Refusal::DeviceRevoked);
    }
    let detail = reading.tx.device_detail(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    if detail.summary.agent_removed_ms.is_some() {
        return Err(Refusal::DeviceAlreadyRemoved);
    }
    let compiled = delivery.compiled.ok_or(Refusal::Conflict)?;
    if compiled.sha256 != req.policy_sha256.0 {
        return Err(Refusal::Conflict);
    }
    let device = reading
        .tx
        .signing_devices(std::slice::from_ref(&device_id))
        .await
        .map_err(failed)?
        .into_iter()
        .next()
        .ok_or(Refusal::Conflict)?;
    drop(reading);

    let statement_id = new_id().map_err(|_| Refusal::Internal)?;
    let expires_ms = now_ms.saturating_add(u64::from(days) * DAY_MS);
    let target = Target { device_id: device.id, device_key: FixedBytes(device.public_key), hostname: device.hostname };

    let request_id = new_id().map_err(|_| Refusal::Internal)?;
    let view = ProtectionSigningRequest {
        request_id: request_id.clone(),
        tenant_id: tenant_id.clone(),
        server_ms: now_ms,
        key_list,
        protection_act: ProtectionSigningAct::PcException {
            target,
            site: device.site,
            statement_id,
            policy_sha256: req.policy_sha256,
            exceptions: ordered,
            expires_ms,
        },
    };
    view.check(now_ms).map_err(|_| Refusal::BadRequest)?;

    let code = SigningCode::from_random(random_bytes().map_err(|_| Refusal::Internal)?);
    let prepared = PreparedProtection {
        action: Action::EditPolicy,
        view,
        expected_device_id: Some(device_id),
        expected_policy_sha256: Some(req.policy_sha256),
        current_exceptions_signed_ms: None,
    };
    keep(
        state,
        &state.signing_protection,
        NewEntry { id: request_id, operator, tenant: tenant_id, code, devices: 1, prepared },
        now_ms,
    )
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement/signing-requests/{request_id}/apply`
/// (`MT-288` item 2).
pub async fn apply_policy_statement(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_apply_policy_statement(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_apply_policy_statement(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::WeakensDefender))?;
    no_query(query)?;
    let device_id = named_param(parameters, DEVICE_PARAMETER)?;
    let request_id = named_param(parameters, REQUEST_PARAMETER)?;
    let _: EmptyRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let operator = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let now_mono_ms = state.clock.monotonic_ms();

    let (prepared, signed, running) =
        match state.signing_protection.begin_once(&operator, &tenant_id, &request_id, now_mono_ms) {
            Begun::Run { prepared, signed, running } => {
                if !prepared.matches(ProtectionKind::PcException, Some(&device_id)) {
                    return Err(Refusal::NotFound);
                }
                (prepared, signed, running)
            }
            Begun::NotSigned => {
                let matches =
                    state.signing_protection.of_operator(&operator, &tenant_id, &request_id, now_mono_ms, |e| {
                        e.prepared().matches(ProtectionKind::PcException, Some(&device_id))
                    });
                if matches == Some(true) {
                    return Err(Refusal::Signing(SigningProblem::NotSigned));
                }
                return Err(Refusal::NotFound);
            }
            Begun::Busy => return Err(Refusal::Conflict),
            Begun::Gone => {
                if let Some((prepared, Some(applied))) =
                    state.signing_protection.ran_result(&operator, &tenant_id, &request_id, now_mono_ms)
                    && prepared.matches(ProtectionKind::PcException, Some(&device_id))
                    && let AppliedProtection::PcException(ref resp) = *applied
                {
                    return Ok(respond::body(StatusCode::OK, resp));
                }
                return Err(Refusal::NotFound);
            }
        };

    let policy_sha256 = prepared.expected_policy_sha256.ok_or(Refusal::Internal)?;
    let registry = Arc::clone(&state.signing_protection);
    let ran_id = request_id.clone();
    let resp =
        commit_policy_statement(state, &cleared, &device_id, policy_sha256, &signed.envelope, true, move |applied| {
            registry.ran_with(&ran_id, AppliedProtection::PcException(applied));
            drop(running);
        })
        .await?;
    Ok(respond::body(StatusCode::OK, &resp))
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall/signing-requests` (`MT-288` item 2).
pub async fn prepare_remove_agent(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_prepare_remove_agent(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_prepare_remove_agent(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let device_id = named_param(parameters, DEVICE_PARAMETER)?;
    let req: PrepareRemoveAgentRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let days = req.expires_in_days.unwrap_or(DEFAULT_PC_STATEMENT_DAYS);
    if !PC_STATEMENT_DAYS.contains(&days) {
        return Err(Refusal::BadRequest);
    }
    let tenant_id = cleared.scope()?.tenant().clone();
    let operator = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    if reading.tenant_archived {
        return Err(Refusal::Conflict);
    }
    let now_ms = state.wall.now_ms();
    let settings = reading.tx.tenant_signing().await.map_err(failed)?;
    let (_, key_list) = list_in_force(&tenant_id, settings, now_ms)?;

    let detail = reading.tx.device_detail(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    if detail.summary.revoked_ms.is_some() {
        return Err(Refusal::DeviceRevoked);
    }
    if detail.summary.agent_removed_ms.is_some() {
        return Err(Refusal::DeviceAlreadyRemoved);
    }
    let device = reading
        .tx
        .signing_devices(std::slice::from_ref(&device_id))
        .await
        .map_err(failed)?
        .into_iter()
        .next()
        .ok_or(Refusal::Conflict)?;
    // Reuse any existing pending `device_uninstall_requests.id`, while `Entry.id` is always a fresh `new_id()` (`MT-288`).
    let uninstall_request_id = match reading.tx.pending_uninstall_request_id(&device_id).await.map_err(failed)? {
        Some(existing) => existing,
        None => new_id().map_err(|_| Refusal::Internal)?,
    };
    drop(reading);

    let expires_ms = now_ms.saturating_add(u64::from(days) * DAY_MS);
    let target = Target { device_id: device.id, device_key: FixedBytes(device.public_key), hostname: device.hostname };

    let entry_id = new_id().map_err(|_| Refusal::Internal)?;
    let view = ProtectionSigningRequest {
        request_id: entry_id.clone(),
        tenant_id: tenant_id.clone(),
        server_ms: now_ms,
        key_list,
        protection_act: ProtectionSigningAct::RemoveAgent {
            target,
            site: device.site,
            uninstall_request_id,
            expires_ms,
        },
    };
    view.check(now_ms).map_err(|_| Refusal::BadRequest)?;

    let code = SigningCode::from_random(random_bytes().map_err(|_| Refusal::Internal)?);
    let prepared = PreparedProtection {
        action: Action::UninstallAgent,
        view,
        expected_device_id: Some(device_id),
        expected_policy_sha256: None,
        current_exceptions_signed_ms: None,
    };
    keep(
        state,
        &state.signing_protection,
        NewEntry { id: entry_id, operator, tenant: tenant_id, code, devices: 1, prepared },
        now_ms,
    )
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall/signing-requests/{request_id}/apply`
/// (`MT-288` item 2).
pub async fn apply_remove_agent(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_apply_remove_agent(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_apply_remove_agent(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let device_id = named_param(parameters, DEVICE_PARAMETER)?;
    let request_id = named_param(parameters, REQUEST_PARAMETER)?;
    let _: EmptyRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let operator = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let now_mono_ms = state.clock.monotonic_ms();

    let (signed, running) = match state.signing_protection.begin_once(&operator, &tenant_id, &request_id, now_mono_ms) {
        Begun::Run { prepared, signed, running } => {
            if !prepared.matches(ProtectionKind::RemoveAgent, Some(&device_id)) {
                return Err(Refusal::NotFound);
            }
            (signed, running)
        }
        Begun::NotSigned => {
            let matches = state.signing_protection.of_operator(&operator, &tenant_id, &request_id, now_mono_ms, |e| {
                e.prepared().matches(ProtectionKind::RemoveAgent, Some(&device_id))
            });
            if matches == Some(true) {
                return Err(Refusal::Signing(SigningProblem::NotSigned));
            }
            return Err(Refusal::NotFound);
        }
        Begun::Busy => return Err(Refusal::Conflict),
        Begun::Gone => {
            if let Some((prepared, Some(applied))) =
                state.signing_protection.ran_result(&operator, &tenant_id, &request_id, now_mono_ms)
                && prepared.matches(ProtectionKind::RemoveAgent, Some(&device_id))
                && let AppliedProtection::RemoveAgent(ref resp) = *applied
            {
                return Ok(respond::body(StatusCode::OK, resp));
            }
            return Err(Refusal::NotFound);
        }
    };

    let registry = Arc::clone(&state.signing_protection);
    let ran_id = request_id.clone();
    let resp = commit_uninstall(state, &cleared, &device_id, Some(signed.envelope.clone()), true, move |applied| {
        registry.ran_with(&ran_id, AppliedProtection::RemoveAgent(applied));
        drop(running);
    })
    .await?;
    Ok(respond::body(StatusCode::OK, &resp))
}

// ------------------------------------------------------------------- open tool routes (`MT-288` item 3)

fn role_allows(action: Action) -> impl Fn(Role) -> bool {
    move |role| !matches!(decide(action, role, Facts::none()), Verdict::Denied)
}

/// Opens a protection signing request by code (`POST /api/v1/signing/open`, `MT-288` item 3).
pub(crate) async fn open(state: &Shared, code: &Sha256Hex, now_mono_ms: u64) -> Result<Response, Refusal> {
    let found = state.signing_protection.by_code(code, now_mono_ms).ok_or(Refusal::NotFound)?;
    let (_, key_list) = list_for(state, &found, role_allows(found.prepared.action)).await?;
    let mut view = found.prepared.view.clone();
    view.server_ms = state.wall.now_ms();
    view.key_list = key_list;
    state.signing_protection.opened(&found.id);
    Ok(respond::body(StatusCode::OK, &view))
}

/// `POST /api/v1/signing/submit-protection`: accepts a signed protection envelope from the signing tool without
/// changing anything durable (`MT-288` item 3, `SI-51` item 2).
pub async fn submit_protection(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    request_body: Body,
) -> Response {
    answer(try_submit_protection(&state.0, client, request_body).await)
}

async fn try_submit_protection(state: &Shared, client: ClientKey, request_body: Body) -> Result<Response, Refusal> {
    limited(state, client)?;
    let request: SignedProtectionRequest = respond::read_json(request_body, SIGNED_REQUEST_BYTES).await?;
    let code = SigningCode::parse(&request.code.0).map_err(|_| Refusal::NotFound)?.sha256();
    let found = state.signing_protection.by_code(&code, state.clock.monotonic_ms()).ok_or(Refusal::NotFound)?;
    if found.id != request.request_id {
        return Err(Refusal::NotFound);
    }
    let (list, _) = list_for(state, &found, role_allows(found.prepared.action)).await?;
    let now_ms = state.wall.now_ms();

    match &found.prepared.view.protection_act {
        ProtectionSigningAct::TenantExceptions { desired_exceptions, .. } => {
            let parsed = list.protection_exceptions(&request.envelope).map_err(map_refusal)?;
            if parsed.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) || parsed.expires_ms <= now_ms {
                return Err(Refusal::Signing(SigningProblem::Clock));
            }
            if found.prepared.current_exceptions_signed_ms.is_some_and(|cur| parsed.signed_ms <= cur) {
                return Err(Refusal::Signing(SigningProblem::ListOld));
            }
            if in_order(parsed.exceptions) != in_order(desired_exceptions.clone()) {
                return Err(Refusal::Signing(SigningProblem::Mismatch));
            }
        }
        ProtectionSigningAct::PcException { statement_id, target, exceptions, expires_ms, .. } => {
            let stmt = list.protection_statement(&request.envelope).map_err(map_refusal)?;
            let PcAct::Exceptions(got) = stmt.act else {
                return Err(Refusal::Signing(SigningProblem::Mismatch));
            };
            if stmt.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) || stmt.expires_ms <= now_ms {
                return Err(Refusal::Signing(SigningProblem::Clock));
            }
            if stmt.statement_id != *statement_id
                || stmt.target != *target
                || stmt.expires_ms != *expires_ms
                || in_order(got) != in_order(exceptions.clone())
            {
                return Err(Refusal::Signing(SigningProblem::Mismatch));
            }
        }
        ProtectionSigningAct::RemoveAgent { uninstall_request_id, target, expires_ms, .. } => {
            let stmt = list.protection_statement(&request.envelope).map_err(map_refusal)?;
            if !matches!(stmt.act, PcAct::RemoveAgent) {
                return Err(Refusal::Signing(SigningProblem::Mismatch));
            }
            if stmt.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) || stmt.expires_ms <= now_ms {
                return Err(Refusal::Signing(SigningProblem::Clock));
            }
            if stmt.statement_id != *uninstall_request_id || stmt.target != *target || stmt.expires_ms != *expires_ms {
                return Err(Refusal::Signing(SigningProblem::Mismatch));
            }
        }
    }

    let came_as = Sha256Hex::of(&serde_json::to_vec(&request.envelope).map_err(|_| Refusal::Internal)?);
    let signed = SignedProtection { envelope: request.envelope };
    match state.signing_protection.store_signed(&found.id, signed, came_as) {
        SignedOutcome::Stored | SignedOutcome::Duplicate => Ok(respond::no_content()),
        SignedOutcome::Conflict => Err(Refusal::Conflict),
        SignedOutcome::Gone => Err(Refusal::NotFound),
    }
}
