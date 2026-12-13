//! An operator's own credentials: `/api/v1/account`.
//!
//! Changing one is a row of the permission table that every role holds and that always needs step-up
//! (MT-71): a stolen session cannot give itself a second way in. This step changes a password; passkeys and
//! a replacement TOTP seed arrive with `P1.2b`.

use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use ownrmm_db::{AuditRecord, Hold};
use ownrmm_proto::api::{CREDENTIAL_REQUEST_BYTES, ChangePasswordRequest};
use ownrmm_proto::audit::AuditActor;

use crate::access::Granted;
use crate::authz::Facts;
use crate::password;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::signin::detail;
use crate::state::{AppState, Listener, Shared};

/// `PUT /api/v1/account/password`: sets the operator's password and ends every other session of theirs, so
/// that whoever else was signed in as them is not any more.
pub async fn change_password(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    try_change_password(&state.0, granted, request_body)
        .await
        .unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

async fn try_change_password(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: ChangePasswordRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let hash = password::hash(state, request.new_password).await?;

    // The body and the hash each took time, and the session, the operator and the proof are judged again
    // now, under their locks (MT-95). The operator's row is held exclusively: this changes a factor and ends
    // their other sessions, and a sign-in that is rechecking the old hash has finished first or sees this.
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator = cleared.operator().id.clone();
    let mut change = cleared.platform_change(state, Hold::Exclusive).await?;
    let (tx, now_ms) = (&mut change.tx, change.now_ms);
    // Sessions come before factors in the order of the locks.
    let ended = tx.revoke_other_sessions(&operator, cleared.session_id(), now_ms).await.map_err(failed)?;
    tx.set_password(&operator, &hash, now_ms).await.map_err(failed)?;
    tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(operator.clone()),
        action: "operator.password_change".to_owned(),
        target: Some(("operator".to_owned(), Some(operator))),
        detail: detail(&[("session", cleared.session_id().as_str()), ("other_sessions_ended", &ended.to_string())]),
    });
    change.commit(state).await?;
    Ok(respond::no_content())
}
