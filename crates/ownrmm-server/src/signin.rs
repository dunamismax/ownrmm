//! Signing in, signing out and step-up: `/api/v1/session`.
//!
//! - `POST /api/v1/session` signs in with a password and a TOTP code, both in one request, so a password
//!   alone never signs anyone in (D-14, TM-22). Every way it can fail gets the same answer after the same
//!   work (TM-25), and it is limited by client address and by the account it names.
//! - `POST /api/v1/session/passkey/options` and `POST /api/v1/session/passkey` sign in with a discoverable
//!   passkey with user verification (OA-41, OA-42), sharing the session, refusal and throttling paths of
//!   password sign-in.
//! - `GET /api/v1/session` says who is signed in. `DELETE` signs out.
//! - `POST /api/v1/session/step-up`, `POST /api/v1/session/step-up/passkey/options` and
//!   `POST /api/v1/session/step-up/passkey` prove a second factor again for this session, which is what a
//!   high-risk action asks for (MT-67, OA-43).
//!
//! Each sign-in, failure, sign-out and step-up is an entry in the platform's audit chain, written in the
//! transaction of the thing it records (MT-45). `docs/security.md`, sections 11 to 13, states the rules.

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use ownrmm_db::credentials::{Asserting, AssertionCheck, PasskeyOperator, SealedPlace, TotpSeed};
use ownrmm_db::platform::{
    self, CeremonyBinding, CeremonyCarries, CeremonyPurpose, NewCeremony, NewSession, Operator, PlatformTx,
};
use ownrmm_db::{AuditRecord, cross_tenant};
use ownrmm_proto::api::{
    CREDENTIAL_REQUEST_BYTES, EmptyRequest, OperatorSelf, PASSKEY_REQUEST_BYTES, PasskeyAssertionCeremony,
    PasskeyAssertionRequest, SessionInfo, SignInRequest, StepUpRequest, TenantMembership,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use ownrmm_proto::webauthn::{AssertionResponse, Reason};

use crate::access::CeremonyCommit;
use crate::ceremony::{self, begun, browser_for_beginning, browser_of, relying_party};
use crate::client::{ClientKey, NameKind};
use crate::entropy::{new_id, random_bytes};
use crate::log::Value as Logged;
use crate::password;
use crate::ratelimit::{Decision, Limiter};
use crate::respond::{self, Refusal};
use crate::session::{Signed, Token, clear_cookie, database_refusal};
use crate::state::{AppState, Listener, Shared};
use crate::stream::StreamRevocation;
use crate::tenants::api_role;
use crate::terminal_registry::Withdrawal;
use crate::turns::{Kept, Turn};

/// The method a password and TOTP entry names.
const METHOD: &str = "password_totp";
/// The method a passkey sign-in or step-up entry names (OA-75).
const PASSKEY_METHOD: &str = "passkey";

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
            let reason = match locked {
                None => "disabled",
                Some(locked) if locked.disabled => "disabled",
                Some(_) if !password_matches || stored != hash => "password",
                Some(locked) => {
                    // The code is judged against the clock read after the TOTP row is locked, and the session
                    // and its proof are dated then, whatever the transaction waits for afterwards.
                    match accepted_step(state, &mut tx, &locked.id, &request.totp).await? {
                        Some((step, now_ms)) => return open_session(state, tx, &locked, step, now_ms).await,
                        None => "totp",
                    }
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

/// `POST /api/v1/session/passkey/options`: begins a `sign_in` ceremony and returns request options with no
/// `allowCredentials`, reading no session and taking no operator's turn (OA-41, OA-74, OA-77).
pub async fn passkey_options(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_passkey_options(&state.0, client, &headers, request_body).await)
}

async fn try_passkey_options(
    state: &Shared,
    client: ClientKey,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let relying_party = relying_party(state)?;
    // OA-74: 30 sign-in ceremonies in 5 minutes from one client address, before the body is read.
    limited(&state.sign_in_ceremonies, client, state.clock.monotonic_ms())?;
    let _request: EmptyRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let browser = browser_for_beginning(headers)?;
    let ceremony_id = new_id().map_err(|_| Refusal::Internal)?;
    let challenge: [u8; 32] = random_bytes().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    // A `sign_in` ceremony belongs to no operator and takes no turn (MT-95, OA-77).
    let mut tx = Kept::new(PlatformTx::begin(&state.db).await.map_err(failed)?, None);
    let now_ms = state.wall.now_ms();
    let new = NewCeremony {
        id: ceremony_id.clone(),
        purpose: CeremonyPurpose::SignIn,
        browser_sha256: browser.sha256(),
        binding: CeremonyBinding::Browser,
        challenge: Some(challenge),
        carries: CeremonyCarries::Nothing,
        begun_ms: now_ms,
        expires_ms: now_ms.saturating_add(ceremony::lifetime_ms(&state.bounds)),
    };
    tx.begin_ceremony(&new, state.bounds.ceremonies()).await.map_err(failed)?;
    tx.commit(state).await?;
    let public_key = ceremony::request_options(&state.bounds, relying_party, &challenge, Vec::new());
    Ok(begun(state, &browser, &PasskeyAssertionCeremony { ceremony_id, public_key }))
}

async fn fail_passkey_sign_in(
    state: &Shared,
    mut tx: Kept<PlatformTx>,
    operator: Option<&Id>,
    reason: Reason,
    client: ClientKey,
) -> Result<Response, Refusal> {
    let detail = [("method", PASSKEY_METHOD), ("reason", reason.as_str()), ("client", &client.short())];
    let now_ms = state.wall.now_ms();
    tx.audit(record(now_ms, AuditActor::System, "operator.sign_in_failed", operator, &detail));
    tx.commit(state).await?;
    Err(Refusal::SignInFailed)
}

/// `POST /api/v1/session/passkey`: signs in with a discoverable passkey assertion, sharing the session,
/// refusal and throttling paths of password sign-in (OA-41, OA-42, OA-74, OA-77).
pub async fn passkey_sign_in(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_passkey_sign_in(&state.0, client, &headers, request_body).await)
}

async fn try_passkey_sign_in(
    state: &Shared,
    client: ClientKey,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let relying_party = relying_party(state)?;
    // OA-74: client limit shared with password sign-ins, spent before the body is read.
    limited(&state.sign_in_client, client, state.clock.monotonic_ms())?;
    let request: PasskeyAssertionRequest = respond::read_json(request_body, PASSKEY_REQUEST_BYTES).await?;
    let browser = browser_of(headers);
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    // MT-95 / OA-77 / Q-85: before the transaction and before any turn, read userHandle and rawId with
    // OA-46's reader and look up whether a passkey is stored under both. Only a matching pair brings the
    // request to that operator's turn; anything else takes no turn and no operator's row.
    let pre_parsed = AssertionResponse::read(&request.credential);
    let turn_operator = match &pre_parsed {
        Ok(parsed) => match ceremony::id_from_handle(parsed.user_handle()) {
            Some(operator_id) => {
                if platform::passkey_of(&state.db, &operator_id, parsed.raw_id()).await.map_err(failed)?.is_some() {
                    Some(operator_id)
                } else {
                    None
                }
            }
            None => None,
        },
        Err(_) => None,
    };
    let turn = match &turn_operator {
        Some(operator_id) => Some(state.turns.take(operator_id).await?),
        None => None,
    };

    let mut tx = Kept::new(PlatformTx::begin(&state.db).await.map_err(failed)?, turn);
    let consume_now_ms = state.wall.now_ms();
    // MT-95 ("One exception"): `sign_in` ceremony is locked before every other row, including the operator.
    let consumed = match browser.as_ref() {
        Some(browser) => tx
            .consume_ceremony(
                &request.ceremony_id,
                CeremonyPurpose::SignIn,
                &browser.sha256(),
                &CeremonyBinding::Browser,
                consume_now_ms,
            )
            .await
            .map_err(failed)?,
        None => None,
    };

    // OA-45: the ceremony first. A failure before OA-46 reads the request names nobody, counts no account
    // limit, and still costs one verification (OA-42, OA-74).
    let Some(consumed) = consumed else {
        ceremony::spend_passkey_decoy(state);
        return fail_passkey_sign_in(state, tx, None, Reason::Ceremony, client).await;
    };

    // OA-46: read `credential` before looking up any operator or counting the account limit.
    let parsed = match pre_parsed {
        Ok(parsed) => parsed,
        Err(reason) => {
            ceremony::spend_passkey_decoy(state);
            return fail_passkey_sign_in(state, tx, None, reason, client).await;
        }
    };

    // Lock the operator and passkey only when the pre-turn lookup found a passkey under both, so we hold
    // that operator's turn (OA-77, Q-85). Otherwise read without locking; such a request signs nobody in
    // whatever was stored since the lookup.
    let (operator_for_check, credential_for_check, named_operator) = if let Some(turn_operator) = &turn_operator {
        let locked_operator = tx.lock_operator(turn_operator).await.map_err(failed)?;
        let by_credential = tx.passkey_by_credential(parsed.raw_id()).await.map_err(failed)?;
        let credential = match by_credential {
            Some(passkey) if &passkey.operator == turn_operator => {
                tx.lock_passkey(turn_operator, &passkey.id).await.map_err(failed)?
            }
            other => other,
        };
        let named = match &locked_operator {
            Some(operator) => Some(operator.clone()),
            None => match &credential {
                Some(passkey) => tx.operator(&passkey.operator).await.map_err(failed)?,
                None => None,
            },
        };
        (locked_operator, credential, named)
    } else {
        let handle_operator = match ceremony::id_from_handle(parsed.user_handle()) {
            Some(id) => tx.operator(&id).await.map_err(failed)?,
            None => None,
        };
        let by_credential = tx.passkey_by_credential(parsed.raw_id()).await.map_err(failed)?;
        let named = match &handle_operator {
            Some(operator) => Some(operator.clone()),
            None => match &by_credential {
                Some(passkey) => tx.operator(&passkey.operator).await.map_err(failed)?,
                None => None,
            },
        };
        // OA-77: if a passkey for this operator was stored after `passkey_of` returned None, do not accept
        // it without holding the turn and operator row: report `unknown_credential` at OA-55 while letting
        // earlier checks OA-47..OA-54 run in OA-44's order.
        let credential = match (&handle_operator, by_credential) {
            (Some(operator), Some(passkey)) if passkey.operator == operator.id => None,
            (_, other) => other,
        };
        (handle_operator, credential, named)
    };

    // OA-13 / OA-14 / OA-77: read the clock after the last lock; if the ceremony is outside its lifetime
    // (expired while waiting for the operator's row, or a backwards clock jump), roll back so `consumed_at`
    // is not kept on a backwards jump, spend the decoy once, and record `ceremony` before counting the
    // account limit (OA-45 comes before OA-46).
    let now_ms = state.wall.now_ms();
    if now_ms < consumed.begun_ms || now_ms >= consumed.expires_ms {
        tx.rolled_back().await;
        ceremony::spend_passkey_decoy(state);
        let failed_tx = Kept::new(PlatformTx::begin(&state.db).await.map_err(failed)?, None);
        return fail_passkey_sign_in(state, failed_tx, None, Reason::Ceremony, client).await;
    }

    // OA-74: account limit shared with password sign-ins, counted once OA-46 has read the request and before
    // OA-47. Over the limit, drop `tx` so the ceremony is not consumed, verify nothing and write no entry.
    let account_key = match (&named_operator, parsed.user_handle()) {
        (Some(operator), _) => Some(ClientKey::of_name(&state.salt, NameKind::Account, operator.email.as_bytes())),
        (None, Some(handle)) => Some(ClientKey::of_name(&state.salt, NameKind::UserHandle, handle)),
        (None, None) => None,
    };
    if let Some(key) = account_key {
        limited(&state.sign_in_account, key, state.clock.monotonic_ms())?;
    }

    let check = AssertionCheck {
        relying_party,
        now_ms,
        setup: None,
        ceremony: Some(&consumed),
        whose: Asserting::SignIn {
            operator: operator_for_check
                .as_ref()
                .map(|operator| PasskeyOperator { id: &operator.id, disabled: operator.disabled }),
            credential: credential_for_check.as_ref(),
        },
        decoy: &state.passkey_decoy,
    };
    let verified = match ceremony::verify_passkey_assertion(state, &check, &request.credential) {
        Ok(verified) => verified,
        Err(reason) => {
            let target =
                if reason == Reason::Ceremony { None } else { named_operator.as_ref().map(|op| op.id.clone()) };
            return fail_passkey_sign_in(state, tx, target.as_ref(), reason, client).await;
        }
    };
    let (Some(operator), Some(passkey_id)) =
        (operator_for_check.filter(|_| turn_operator.is_some()), verified.passkey())
    else {
        return fail_passkey_sign_in(
            state,
            tx,
            named_operator.as_ref().map(|op| &op.id),
            Reason::UnknownCredential,
            client,
        )
        .await;
    };

    // OA-58: update counter, backup state and last_used_at; `false` means the counter did not go up.
    if !tx
        .record_passkey_use(&operator.id, passkey_id, verified.sign_count(), verified.backup_state(), now_ms)
        .await
        .map_err(failed)?
    {
        return fail_passkey_sign_in(state, tx, Some(&operator.id), Reason::Counter, client).await;
    }

    let token = Token::new(random_bytes().map_err(|_| Refusal::Internal)?);
    let session = new_id().map_err(|_| Refusal::Internal)?;
    let lifetime_ms = ms(state.bounds.session_lifetime);
    let expires_ms = now_ms.saturating_add(lifetime_ms);
    tx.create_session(&NewSession {
        id: session.clone(),
        operator: operator.id.clone(),
        token_sha256: token.sha256(),
        created_ms: now_ms,
        expires_ms,
        // Q-44 / OA-41: a verified local WebAuthn sign-in is a proof of a second factor made now.
        step_up_ms: Some(now_ms),
    })
    .await
    .map_err(failed)?;
    let detail = [("method", PASSKEY_METHOD), ("session", session.as_str()), ("passkey", passkey_id.as_str())];
    tx.audit(record(
        now_ms,
        AuditActor::Operator(operator.id.clone()),
        "operator.sign_in",
        Some(&operator.id),
        &detail,
    ));

    // OA-13 / MT-95 ("Before the commit"): lock the platform audit chain head and judge the ceremony's
    // lifetime once more after the last lock.
    tx.lock_audit_chain().await.map_err(failed)?;
    let commit_now_ms = state.wall.now_ms();
    if commit_now_ms < consumed.begun_ms || commit_now_ms >= consumed.expires_ms {
        // Finish the rollback before opening a fresh transaction for the failure entry so nothing is asked
        // of the pool while holding an operator's row or turn (MT-95, OA-77).
        tx.rolled_back().await;
        let failed_tx = Kept::new(PlatformTx::begin(&state.db).await.map_err(failed)?, None);
        return fail_passkey_sign_in(state, failed_tx, None, Reason::Ceremony, client).await;
    }
    tx.commit(state).await?;

    let step_up_until_ms = now_ms.saturating_add(ms(state.bounds.step_up_window));
    let info = session_info(state, &operator, expires_ms, Some(step_up_until_ms)).await?;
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
    let output_hub = state.output_hub.clone();
    let close_session = signed.session.id.clone();
    let terminals = state.terminals.announce(Withdrawal::Session(close_session.clone()));
    change
        .commit_then(state, move || {
            terminals.carried_out();
            output_hub.revoke_session(&close_session, StreamRevocation::Unauthenticated);
        })
        .await?;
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
    let locked_operator = change.session().operator.clone();
    let expires_ms = change.session().expires_ms;
    change.commit(state).await?;

    let until = now_ms.saturating_add(ms(state.bounds.step_up_window));
    let info = session_info(state, &locked_operator, expires_ms, Some(until)).await?;
    Ok(respond::body(StatusCode::OK, &info))
}

/// `POST /api/v1/session/step-up/passkey/options`: begins a `step_up` ceremony bound to this session and
/// returns request options listing the operator's own passkeys (OA-43).
pub async fn step_up_passkey_options(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_step_up_passkey_options(&state.0, &signed, &headers, request_body).await)
}

async fn try_step_up_passkey_options(
    state: &Shared,
    signed: &Signed,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let relying_party = relying_party(state)?;
    let _request: EmptyRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let browser = browser_for_beginning(headers)?;
    let ceremony_id = new_id().map_err(|_| Refusal::Internal)?;
    let challenge: [u8; 32] = random_bytes().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = signed.change(state).await?;
    let (operator, session_id, now_ms) = (signed.session.operator.id.clone(), signed.session.id.clone(), change.now_ms);
    let passkeys = change.tx.passkeys(&operator).await.map_err(failed)?;
    // OA-43: an operator with no passkey gets `409 conflict`.
    if passkeys.is_empty() {
        return Err(Refusal::Conflict);
    }
    let new = NewCeremony {
        id: ceremony_id.clone(),
        purpose: CeremonyPurpose::StepUp,
        browser_sha256: browser.sha256(),
        binding: CeremonyBinding::Session { session: session_id, operator },
        challenge: Some(challenge),
        carries: CeremonyCarries::Nothing,
        begun_ms: now_ms,
        expires_ms: now_ms.saturating_add(ceremony::lifetime_ms(&state.bounds)),
    };
    change.tx.begin_ceremony(&new, state.bounds.ceremonies()).await.map_err(failed)?;
    let allow: Vec<_> = passkeys.iter().map(|passkey| ceremony::descriptor(&passkey.credential_id)).collect();
    let public_key = ceremony::request_options(&state.bounds, relying_party, &challenge, allow);
    change.commit(state).await?;
    Ok(begun(state, &browser, &PasskeyAssertionCeremony { ceremony_id, public_key }))
}

/// `POST /api/v1/session/step-up/passkey`: proves a second factor for this session with one of the
/// operator's own passkeys, sharing the per-operator step-up limit with TOTP (OA-43, OA-74).
pub async fn step_up_passkey(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_step_up_passkey(&state.0, &signed, &headers, request_body).await)
}

async fn try_step_up_passkey(
    state: &Shared,
    signed: &Signed,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let relying_party = relying_party(state)?;
    let operator = &signed.session.operator;
    // OA-43 / OA-74: 10 step-up attempts in 5 minutes per operator across sessions, shared with TOTP.
    let key = ClientKey::of_name(&state.salt, NameKind::Operator, operator.id.as_str().as_bytes());
    limited(&state.step_up_attempts, key, state.clock.monotonic_ms())?;
    let request: PasskeyAssertionRequest = respond::read_json(request_body, PASSKEY_REQUEST_BYTES).await?;
    let browser = browser_of(headers);

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = signed.change(state).await?;
    let (operator_id, session_id, now_ms) =
        (signed.session.operator.id.clone(), signed.session.id.clone(), change.now_ms);
    let binding = CeremonyBinding::Session { session: session_id.clone(), operator: operator_id.clone() };
    let consumed = match browser.as_ref() {
        Some(browser) => change
            .tx
            .consume_ceremony(&request.ceremony_id, CeremonyPurpose::StepUp, &browser.sha256(), &binding, now_ms)
            .await
            .map_err(failed)?,
        None => None,
    };
    let credential = match (&consumed, AssertionResponse::read(&request.credential).ok()) {
        (Some(_), Some(parsed)) => match change.tx.passkey_by_credential(parsed.raw_id()).await.map_err(failed)? {
            Some(passkey) if passkey.operator == operator_id => {
                change.tx.lock_passkey(&operator_id, &passkey.id).await.map_err(failed)?
            }
            other => other,
        },
        _ => None,
    };
    // Read the clock after the last lock (OA-13, OA-14, MT-95). If a consumed ceremony is now outside its
    // lifetime (expired while waiting for the passkey row, or a backwards clock jump), roll back keeping
    // the operator's turn so `consumed_at` is not kept on a backwards jump and no second turn is taken.
    let check_now_ms = state.wall.now_ms();
    if let Some(consumed) = &consumed
        && (check_now_ms < consumed.begun_ms || check_now_ms >= consumed.expires_ms)
    {
        let Some(turn) = change.tx.rolled_back_keeping_turn().await else {
            return Err(Refusal::Internal);
        };
        return fail_step_up_ceremony_with_turn(state, signed, turn, &operator_id, &session_id).await;
    }
    let check = AssertionCheck {
        relying_party,
        now_ms: check_now_ms,
        setup: None,
        ceremony: consumed.as_ref(),
        whose: Asserting::StepUp {
            operator: PasskeyOperator { id: &operator_id, disabled: change.session().operator.disabled },
            credential: credential.as_ref(),
        },
        decoy: &state.passkey_decoy,
    };
    let actor = AuditActor::Operator(operator_id.clone());
    let verified = match ceremony::verify_passkey_assertion(state, &check, &request.credential) {
        Ok(verified) => verified,
        Err(reason) => {
            let detail = [("method", PASSKEY_METHOD), ("session", session_id.as_str()), ("reason", reason.as_str())];
            change.tx.audit(record(check_now_ms, actor, "operator.step_up_failed", Some(&operator_id), &detail));
            change.commit(state).await?;
            return Err(Refusal::StepUpFailed);
        }
    };
    let (Some(consumed), Some(passkey_id)) = (consumed, verified.passkey()) else {
        return Err(Refusal::Internal);
    };
    if !change
        .tx
        .record_passkey_use(&operator_id, passkey_id, verified.sign_count(), verified.backup_state(), check_now_ms)
        .await
        .map_err(failed)?
    {
        let detail =
            [("method", PASSKEY_METHOD), ("session", session_id.as_str()), ("reason", Reason::Counter.as_str())];
        change.tx.audit(record(check_now_ms, actor, "operator.step_up_failed", Some(&operator_id), &detail));
        change.commit(state).await?;
        return Err(Refusal::StepUpFailed);
    }
    if !change.tx.mark_step_up(&session_id, check_now_ms).await.map_err(failed)? {
        // Its row is locked and was read as not revoked: this cannot be.
        return Err(Refusal::Internal);
    }
    let detail = [("method", PASSKEY_METHOD), ("session", session_id.as_str()), ("passkey", passkey_id.as_str())];
    change.tx.audit(record(check_now_ms, actor.clone(), "operator.step_up", Some(&operator_id), &detail));
    let expires_ms = change.session().expires_ms;
    let current_operator = change.session().operator.clone();
    match change.commit_ceremony_or_keep_turn(state, consumed.begun_ms, consumed.expires_ms).await? {
        CeremonyCommit::Committed => {}
        CeremonyCommit::Expired(turn) => {
            // The ceremony was outside its lifetime at the audit chain head; the passkey update and proof
            // are already rolled back while the operator's turn stayed held (MT-95: one turn per request).
            return fail_step_up_ceremony_with_turn(state, signed, turn, &operator_id, &session_id).await;
        }
    }

    let until = check_now_ms.saturating_add(ms(state.bounds.step_up_window));
    let info = session_info(state, &current_operator, expires_ms, Some(until)).await?;
    Ok(respond::body(StatusCode::OK, &info))
}

async fn fail_step_up_ceremony_with_turn(
    state: &Shared,
    signed: &Signed,
    turn: Turn,
    operator_id: &Id,
    session_id: &Id,
) -> Result<Response, Refusal> {
    let mut fail = signed.change_with_turn(state, turn).await?;
    let fail_now_ms = fail.now_ms;
    let actor = AuditActor::Operator(operator_id.clone());
    let detail = [("method", PASSKEY_METHOD), ("session", session_id.as_str()), ("reason", Reason::Ceremony.as_str())];
    fail.tx.audit(record(fail_now_ms, actor, "operator.step_up_failed", Some(operator_id), &detail));
    fail.commit(state).await?;
    Err(Refusal::StepUpFailed)
}

/// The detail of an audit record as the handlers of other modules write it.
pub(crate) fn detail(pairs: &[(&str, &str)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(name, value)| ((*name).to_owned(), Value::Str((*value).to_owned()))).collect()
}
