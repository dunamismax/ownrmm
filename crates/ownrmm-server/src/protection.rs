//! Protection floor HTTP endpoints (`docs/spec/multi-tenancy.md`, `MT-285`; `docs/spec/protection-floor.md`,
//! `PF-13`, `PF-14`, `PF-18`).
//!
//! Neither endpoint logs, audits, or echoes any policy setting value — only identifiers, timestamps, key hints,
//! and exception counts.

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{AuditRecord, Hold, StorePolicyStatementOutcome};
use ownrmm_proto::api::{
    JOB_REQUEST_BYTES, PolicyStatementRequest, PolicyStatementResponse, ProtectionExceptionsRequest,
    ProtectionExceptionsResponse,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{PcAct, SIGNER_CLOCK_MS};
use ownrmm_proto::json::Value;

use crate::access::Granted;
use crate::authz::{Condition, Facts};
use crate::devices::DEVICE_PARAMETER;
use crate::respond::{self, Refusal, SigningProblem};
use crate::session::database_refusal;
use crate::signing::list_in_force;
use crate::state::{AppState, Listener, Shared};

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn no_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_none_or(str::is_empty) { Ok(()) } else { Err(Refusal::BadRequest) }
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
    let canonical = serde_json::to_string(&req.exceptions_list).map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let tenant_id = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let settings = change.tx.tenant_signing().await.map_err(failed)?;
    let (list, _) = list_in_force(&tenant_id, settings, now_ms)?;
    let parsed = list.protection_exceptions(&req.exceptions_list).map_err(map_refusal)?;
    if parsed.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) || parsed.expires_ms <= now_ms {
        return Err(Refusal::Signing(SigningProblem::Clock));
    }

    let stored = change.tx.store_protection_exceptions(&canonical, parsed.signed_ms, now_ms).await.map_err(failed)?;
    if !stored {
        return Err(Refusal::Signing(SigningProblem::ListOld));
    }

    let exception_count = u32::try_from(parsed.exceptions.len()).unwrap_or(u32::MAX);
    let key_id = req.exceptions_list.key_id.clone();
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

    let channels = state.channels.clone();
    let wake_tenant = tenant_id.clone();
    change
        .commit_then(state, move || {
            channels.wake_trust_of_tenant(&wake_tenant);
        })
        .await?;

    Ok(respond::body(
        StatusCode::OK,
        &ProtectionExceptionsResponse {
            signed_ms: parsed.signed_ms,
            expires_ms: parsed.expires_ms,
            key_id,
            exception_count,
        },
    ))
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
    let device_id = parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)?;
    let req: PolicyStatementRequest = respond::read_json(body, JOB_REQUEST_BYTES).await?;
    let canonical = serde_json::to_string(&req.statement).map_err(|_| Refusal::Internal)?;
    let policy_sha256_hex = req.policy_sha256.to_string();

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let tenant_id = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();

    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let settings = change.tx.tenant_signing().await.map_err(failed)?;
    let (list, _) = list_in_force(&tenant_id, settings, now_ms)?;
    let statement = list.protection_statement(&req.statement).map_err(map_refusal)?;
    let PcAct::Exceptions(exceptions) = &statement.act else {
        return Err(Refusal::Signing(SigningProblem::Mismatch));
    };
    if statement.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) || statement.expires_ms <= now_ms {
        return Err(Refusal::Signing(SigningProblem::Clock));
    }

    let device = change
        .tx
        .signing_devices(std::slice::from_ref(&device_id))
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
        .store_policy_statement(&device_id, &policy_sha256_hex, statement.statement_id.as_str(), &canonical)
        .await
        .map_err(failed)?
    {
        StorePolicyStatementOutcome::Stored => {}
        StorePolicyStatementOutcome::DeviceNotFound => return Err(Refusal::NotFound),
        StorePolicyStatementOutcome::PolicyMismatch => return Err(Refusal::Conflict),
    }

    let exception_count = u32::try_from(exceptions.len()).unwrap_or(u32::MAX);
    let key_id = req.statement.key_id.clone();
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

    let channels = state.channels.clone();
    let wake_device = device_id.clone();
    change
        .commit_then(state, move || {
            channels.wake_policy(&wake_device);
        })
        .await?;

    Ok(respond::body(
        StatusCode::OK,
        &PolicyStatementResponse {
            statement_id: statement.statement_id,
            key_id,
            policy_sha256: req.policy_sha256,
            signed_ms: statement.signed_ms,
            expires_ms: statement.expires_ms,
            exception_count,
        },
    ))
}
