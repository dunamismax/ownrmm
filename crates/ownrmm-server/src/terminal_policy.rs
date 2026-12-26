//! Whether technicians may open terminals in a tenant (`docs/spec/multi-tenancy.md`, `MT-68`, `MT-162`; `P4.3c`).

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{AuditRecord, Hold};
use ownrmm_proto::api::{SMALL_REQUEST_BYTES, SetTerminalPolicyRequest, TenantTerminalPolicy};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::json::Value;

use crate::access::Granted;
use crate::authz::{Condition, Facts};
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
use crate::terminal_registry::Withdrawal;

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn no_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_some_and(|query| !query.is_empty()) { Err(Refusal::BadRequest) } else { Ok(()) }
}

/// `GET /api/v1/tenants/{tenant_id}/terminal-policy`.
pub async fn show(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_show(&state.0, granted, request.uri().query()).await)
}

async fn try_show(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let mut reading = cleared.tenant_read(state).await?;
    let policy = reading.tx.terminal_policy().await.map_err(|error| database_refusal(state, &error))?;
    let policy = policy.ok_or(Refusal::NotFound)?;
    Ok(respond::body(
        StatusCode::OK,
        &TenantTerminalPolicy {
            technician_terminals: policy.technician_terminals,
            signed_script_mode: policy.signed_script_mode,
            offered: state.offers_terminals(),
        },
    ))
}

/// `PUT /api/v1/tenants/{tenant_id}/terminal-policy`.
pub async fn change(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_change(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_change(state: &Shared, granted: Granted, query: Option<&str>, body: Body) -> Result<Response, Refusal> {
    // Whether it loosens is known under the lock, from the stored value (MT-162, item 2).
    let cleared = granted.confirm(Facts::none().rules_out(Condition::LoosensTenantSetting))?;
    no_query(query)?;
    let SetTerminalPolicyRequest { technician_terminals } = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let tenant = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let stored = change.tx.terminal_policy().await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let is_change = stored.technician_terminals != technician_terminals;
    if is_change && technician_terminals {
        // Turning it on loosens the tenant, and which of the two it is comes from the stored value (MT-162, item 2).
        change.rejudge(
            crate::authz::Action::ChangeTenantSettings,
            Facts::none().holds(Condition::LoosensTenantSetting),
            state,
        )?;
    }
    if is_change {
        change.tx.set_technician_terminals(technician_terminals, now_ms).await.map_err(failed)?;
        change.tx.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(actor),
            action: "tenant.terminal_policy_update".to_owned(),
            target: Some(("tenant".to_owned(), Some(tenant.clone()))),
            detail: BTreeMap::from([("technician_terminals".to_owned(), Value::Bool(technician_terminals))]),
        });
    }
    let terminals =
        (is_change && !technician_terminals).then(|| state.terminals.announce(Withdrawal::Technicians(tenant)));
    change
        .commit_then(state, move || {
            if let Some(terminals) = terminals {
                terminals.carried_out();
            }
        })
        .await?;
    Ok(respond::body(
        StatusCode::OK,
        &TenantTerminalPolicy {
            technician_terminals,
            signed_script_mode: stored.signed_script_mode,
            offered: state.offers_terminals(),
        },
    ))
}
