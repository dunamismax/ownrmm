//! Signing in, signing out and step-up: `/api/v1/session`.
//!
//! - `POST /api/v1/session` signs in with a password and a TOTP code, both in one request, so a password
//!   alone never signs anyone in (D-14, TM-22). Every way it can fail gets the same answer after the same
//!   work (TM-25), and it is limited by client address and by the account it names.
//! - `GET /api/v1/session` says who is signed in. `DELETE` signs out.
//! - `POST /api/v1/session/step-up` proves a second factor again for this session, which is what a high-risk
//!   action asks for (MT-67).
//!
//! Each sign-in, failure, sign-out and step-up is an entry in the platform's audit chain, written in the
//! transaction of the thing it records (MT-45). `docs/security.md`, sections 11 to 13, states the rules.

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::SET_COOKIE;
use axum::response::Response;
use ownrmm_db::credentials::{SealedPlace, TotpSeed};
use ownrmm_db::platform::{self, NewSession, Operator, PlatformTx};
use ownrmm_db::{AuditRecord, cross_tenant};
use ownrmm_proto::api::{
    CREDENTIAL_REQUEST_BYTES, OperatorSelf, SessionInfo, SignInRequest, StepUpRequest, TenantMembership,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;

use crate::client::{ClientKey, NameKind};
use crate::entropy::{new_id, random_bytes};
use crate::log::Value as Logged;
use crate::password;
use crate::ratelimit::{Decision, Limiter};
use crate::respond::{self, Refusal};
use crate::session::{Signed, Token, clear_cookie, database_refusal};
use crate::state::{AppState, Listener, Shared};
use crate::tenants::api_role;
use crate::turns::Kept;

/// The method an entry names: the only one this step builds. Passkeys add theirs (`P1.2b`).
const METHOD: &str = "password_totp";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn limited(limiter: &Limiter, key: ClientKey, now_ms: u64) -> Result<(), Refusal> {
    match limiter.check(key, now_ms) {
        Decision::Allowed => Ok(()),
        Decision::Limited { retry_after_s } => Err(Refusal::RateLimited { retry_after_s }),
    }
}

fn ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// An audit record about an operator's own session.
fn record(now_ms: u64, actor: AuditActor, action: &str, operator: Option<&Id>, detail: &[(&str, &str)]) -> AuditRecord {
    AuditRecord {
        time_ms: now_ms,
        actor,
        action: action.to_owned(),
        target: Some(("operator".to_owned(), operator.cloned())),
        detail: detail.iter().map(|(name, value)| ((*name).to_owned(), Value::Str((*value).to_owned()))).collect(),
    }
}

/// What the console is told about a session.
async fn session_info(
    state: &Shared,
    operator: &Operator,
    expires_ms: u64,
    step_up_until_ms: Option<u64>,
) -> Result<SessionInfo, Refusal> {
    let tenants = cross_tenant::operator_tenants(&state.db, &operator.id)
        .await
        .map_err(|error| database_refusal(state, &error))?
        .into_iter()
        .map(|held| TenantMembership { tenant_id: held.tenant, name: held.name, role: api_role(held.role) })
        .collect();
    Ok(SessionInfo {
        operator: OperatorSelf {
            id: operator.id.clone(),
            email: operator.email.clone(),
            display_name: operator.display_name.clone(),
            is_super_admin: operator.is_super_admin,
        },
        tenants,
        expires_ms,
        step_up_until_ms,
    })
}

/// Opens an operator's TOTP row, locked, and checks a code against it at the clock read after that lock is
/// held: a code that waited for the row past its time step is refused (MT-95). `Some((step, now_ms))` is the
/// time step the code belongs to and the time it was judged at. A missing row, a seed that does not open
/// and a wrong, old or repeated code are all `None`.
async fn accepted_step(
    state: &Shared,
    tx: &mut PlatformTx,
    operator: &Id,
    code: &str,
) -> Result<Option<(u64, u64)>, Refusal> {
    let Some(stored) = tx.lock_totp(operator).await.map_err(|error| database_refusal(state, &error))? else {
        return Ok(None);
    };
    let now_ms = state.wall.now_ms();
    let seed = state
        .sealing_keys
        .open(SealedPlace::OperatorTotpSeed, operator, &stored.seed)
        .and_then(|opened| TotpSeed::from_opened(&opened));
    let Ok(seed) = seed else {
        // The key that sealed it is not among the server's keys, or the row was changed: nobody can sign in
        // with this seed until that is put right, and the log must say so.
        state.log.error("sealed_value_does_not_open", &[("column", Logged::Text("operator_totp.seed_sealed"))]);
        return Ok(None);
    };
    Ok(seed.verify(code, now_ms, stored.last_step).map(|step| (step, now_ms)))
}

/// `POST /api/v1/session`.
pub async fn sign_in(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    request_body: Body,
) -> Response {
    answer(try_sign_in(&state.0, client, request_body).await)
}

async fn try_sign_in(state: &Shared, client: ClientKey, request_body: Body) -> Result<Response, Refusal> {
    // The client's limit is spent before the body is read, so a refused client costs nothing more.
    limited(&state.sign_in_client, client, state.clock.monotonic_ms())?;
    let request: SignInRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;

    // The account's limit counts attempts that name it, whether or not it exists and whatever address they
    // come from, so that its answer says nothing about the account either.
    let email = platform::normalize_email(&request.email);
    let named = email.clone().unwrap_or_else(|| request.email.to_ascii_lowercase());
    let account = ClientKey::of_name(&state.salt, NameKind::Account, named.as_bytes());
    limited(&state.sign_in_account, account, state.clock.monotonic_ms())?;

    let found = match &email {
        Some(email) => {
            platform::operator_for_sign_in(&state.db, email).await.map_err(|error| database_refusal(state, &error))?
        }
        None => None,
    };
    let (operator, hash) = match found {
        Some((operator, hash)) => (Some(operator), hash),
        None => (None, None),
    };
    // Exactly one password hash is computed for every attempt that gets this far, whoever it names.
    let password_matches = password::check(state, hash.clone(), request.password).await;

    // The hash took time, and the request waited its turn for it. Signing in is a protected change (MT-95):
    // what was read before that wait is read again now, under the operator's row, which this takes
    // exclusively, as every change of that operator does (Q-79). A password verified before a concurrent
    // change creates no session, and a sign-in that asks for the row after a disabling waits for it.
    //
    // Before the row comes the operator's turn (Q-83), taken when the hash is behind it and before the
    // pool is asked: a sign-in waits for it in memory, behind that operator's requests that asked before.
    // A sign-in that names nobody has no operator to recheck and takes none.
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let turn = match &operator {
        Some(operator) => Some(state.turns.take(&operator.id).await?),
        None => None,
    };
    let mut tx = Kept::new(PlatformTx::begin(&state.db).await.map_err(failed)?, turn);
    let (reason, known) = match operator {
        None => ("unknown_account", None),
        Some(operator) => {
            let locked = tx.lock_operator(&operator.id).await.map_err(failed)?;
            let stored = tx.password_hash(&operator.id).await.map_err(failed)?;
            let reason = if locked.as_ref().is_none_or(|locked| locked.disabled) {
                "disabled"
            } else if !password_matches || stored != hash {
                "password"
            } else {
                // The code is judged against the clock read after the TOTP row is locked, and the session
                // and its proof are dated then, whatever the transaction waits for afterwards.
                match accepted_step(state, &mut tx, &operator.id, &request.totp).await? {
                    Some((step, now_ms)) => return open_session(state, tx, &operator, step, now_ms).await,
                    None => "totp",
                }
            };
            (reason, Some(operator.id))
        }
    };
    // Which factor failed is for whoever reads the platform's audit log, and for nobody else: the answer is
    // the same for all four.
    let detail = [("method", METHOD), ("reason", reason), ("client", &client.short())];
    let now_ms = state.wall.now_ms();
    tx.audit(record(now_ms, AuditActor::System, "operator.sign_in_failed", known.as_ref(), &detail));
    tx.commit(state).await?;
    Err(Refusal::SignInFailed)
}

async fn open_session(
    state: &Shared,
    mut tx: Kept<PlatformTx>,
    operator: &Operator,
    step: u64,
    now_ms: u64,
) -> Result<Response, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let token = Token::new(random_bytes().map_err(|_| Refusal::Internal)?);
    let session = new_id().map_err(|_| Refusal::Internal)?;
    let lifetime_ms = ms(state.bounds.session_lifetime);
    let expires_ms = now_ms.saturating_add(lifetime_ms);
    tx.record_totp_step(&operator.id, step, now_ms).await.map_err(failed)?;
    tx.create_session(&NewSession {
        id: session.clone(),
        operator: operator.id.clone(),
        token_sha256: token.sha256(),
        created_ms: now_ms,
        expires_ms,
        // The code that signed in is a proof of a second factor made now, by this session (MT-67).
        step_up_ms: Some(now_ms),
    })
    .await
    .map_err(failed)?;
    let detail = [("method", METHOD), ("session", session.as_str())];
    tx.audit(record(
        now_ms,
        AuditActor::Operator(operator.id.clone()),
        "operator.sign_in",
        Some(&operator.id),
        &detail,
    ));
    tx.commit(state).await?;

    let step_up_until_ms = now_ms.saturating_add(ms(state.bounds.step_up_window));
    let info = session_info(state, operator, expires_ms, Some(step_up_until_ms)).await?;
    let mut response = respond::body(StatusCode::OK, &info);
    response.headers_mut().insert(SET_COOKIE, token.set_cookie(lifetime_ms / 1000));
    Ok(response)
}

/// `GET /api/v1/session`.
pub async fn show(State(state): State<AppState>, Extension(signed): Extension<Signed>) -> Response {
    let info = session_info(&state.0, &signed.session.operator, signed.session.expires_ms, signed.step_up_until_ms());
    answer(info.await.map(|info| respond::body(StatusCode::OK, &info)))
}

/// `POST /api/v1/session/activity`: the operator is there. It changes nothing itself: the gate renews the
/// session for every request that is not a read, and this is the request a console sends when an operator
/// who only reads presses a key or a button (MT-95, Q-45). It is never sent on a timer.
pub async fn activity(Extension(_signed): Extension<Signed>) -> Response {
    respond::no_content()
}

/// `DELETE /api/v1/session`.
pub async fn sign_out(State(state): State<AppState>, Extension(signed): Extension<Signed>) -> Response {
    answer(try_sign_out(&state.0, &signed).await)
}

async fn try_sign_out(state: &Shared, signed: &Signed) -> Result<Response, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator = &signed.session.operator.id;
    // The operator's row and the session's are held, so every change of the operator that asked before
    // this has finished, and every change that asks after waits for this and then finds the session gone
    // (MT-95).
    let mut change = signed.change(state).await?;
    let now_ms = change.now_ms;
    if change.tx.revoke_session(&signed.session.id, now_ms).await.map_err(failed)? {
        let detail = [("session", signed.session.id.as_str())];
        let actor = AuditActor::Operator(operator.clone());
        change.tx.audit(record(now_ms, actor, "operator.sign_out", Some(operator), &detail));
    }
    change.commit(state).await?;
    let mut response = respond::no_content();
    response.headers_mut().insert(SET_COOKIE, clear_cookie());
    Ok(response)
}

/// `POST /api/v1/session/step-up`.
pub async fn step_up(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request_body: Body,
) -> Response {
    answer(try_step_up(&state.0, &signed, request_body).await)
}

async fn try_step_up(state: &Shared, signed: &Signed, request_body: Body) -> Result<Response, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator = &signed.session.operator;
    // A stolen session must not be able to try a million codes: the limit is the operator's, across every
    // session they hold.
    let key = ClientKey::of_name(&state.salt, NameKind::Operator, operator.id.as_str().as_bytes());
    limited(&state.step_up_attempts, key, state.clock.monotonic_ms())?;
    let request: StepUpRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;

    // The body took time: the session is judged again under its locks. An accepted code is written to its
    // row, which is held, as by every change (MT-95).
    let mut change = signed.change(state).await?;
    let actor = AuditActor::Operator(operator.id.clone());
    let detail = [("method", "totp"), ("session", signed.session.id.as_str())];
    let Some((step, now_ms)) = accepted_step(state, &mut change.tx, &operator.id, &request.totp).await? else {
        let now_ms = state.wall.now_ms();
        change.tx.audit(record(now_ms, actor, "operator.step_up_failed", Some(&operator.id), &detail));
        change.commit(state).await?;
        return Err(Refusal::StepUpFailed);
    };
    // The proof is dated when the code was judged, which is after the wait for its row.
    change.tx.record_totp_step(&operator.id, step, now_ms).await.map_err(failed)?;
    if !change.tx.mark_step_up(&signed.session.id, now_ms).await.map_err(failed)? {
        // Its row is locked and was read as not revoked: this cannot be.
        return Err(Refusal::Internal);
    }
    change.tx.audit(record(now_ms, actor, "operator.step_up", Some(&operator.id), &detail));
    let expires_ms = change.session().expires_ms;
    change.commit(state).await?;

    let until = now_ms.saturating_add(ms(state.bounds.step_up_window));
    let info = session_info(state, operator, expires_ms, Some(until)).await?;
    Ok(respond::body(StatusCode::OK, &info))
}

/// The detail of an audit record as the handlers of other modules write it.
pub(crate) fn detail(pairs: &[(&str, &str)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(name, value)| ((*name).to_owned(), Value::Str((*value).to_owned()))).collect()
}
