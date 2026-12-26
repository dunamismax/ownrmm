//! An operator's own credentials and factors: `/api/v1/account` (`docs/spec/operator-accounts.md`,
//! OA-36 to OA-40, OA-60 to OA-69).
//!
//! Seeing one's own factors needs a session and nothing more (`GET /api/v1/account/factors`, OA-36). Every
//! change is the permission table's own-account row, which every role holds and which always needs a fresh
//! step-up (MT-71): a stolen session cannot give itself another way in or replace a factor.
//!
//! Each change ends the operator's other sessions in the same transaction, leaving the session that made the
//! change live (OA-40), and writes one entry in the platform's audit chain (MT-72, OA-75). A new passkey is
//! stored only after a second assertion confirms the candidate (OA-68), a new TOTP seed replaces the old one
//! only after a code from it is proved (OA-39), and no removal leaves the operator with no usable sign-in
//! method (OA-38).

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use ownrmm_db::credentials::{
    Asserting, AssertionCheck, PasskeyOperator, RegistrationCheck, SealedPlace, TotpSeed, verify_assertion,
    verify_registration,
};
use ownrmm_db::platform::{
    CeremonyBinding, CeremonyCarries, CeremonyPurpose, ConsumedCeremony, NewCeremony, Passkey, StoredPasskey,
};
use ownrmm_db::{AuditRecord, PlatformTx};
use ownrmm_proto::api::{
    AccountFactors, CREDENTIAL_REQUEST_BYTES, ChangePasswordRequest, ConfirmTotpRequest, EmptyRequest,
    PASSKEY_REQUEST_BYTES, PasskeyAlgorithm, PasskeyAssertionCeremony, PasskeyAssertionRequest, PasskeyInfo,
    PasskeyRegistrationCeremony, PasskeyRegistrationRequest, PendingTotp,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use ownrmm_proto::webauthn::{CoseKey, Reason, RegistrationResponse};

use crate::access::Granted;
use crate::authz::Facts;
use crate::ceremony::{
    self, Browser, algorithm_name, begun, browser_for_beginning, browser_of, passkey_refusal, passkey_room,
    relying_party,
};
use crate::entropy::{new_id, random_bytes};
use crate::log::Value as Logged;
use crate::password;
use crate::respond::{self, Refusal};
use crate::session::{Signed, database_refusal};
use crate::signin::detail;
use crate::state::{AppState, Listener, Shared};
use crate::stream::StreamRevocation;
use crate::terminal_registry::Withdrawal;

/// The name of the path parameter that names one of an operator's passkeys.
pub const PASSKEY_PARAMETER: &str = "passkey_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// The passkey a route's path names. An identifier that is not one names none of the operator's passkeys,
/// which is the answer for one that does not exist (OA-38).
fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == PASSKEY_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

fn read_algorithm(state: &Shared, public_key: &[u8]) -> Result<PasskeyAlgorithm, Refusal> {
    let Ok(key) = CoseKey::read(public_key) else {
        state.log.error("stored_passkey_key_invalid", &[("column", Logged::Text("operator_passkeys.public_key"))]);
        return Err(Refusal::Internal);
    };
    Ok(key.algorithm())
}

fn passkey_info(state: &Shared, passkey: &Passkey) -> Result<PasskeyInfo, Refusal> {
    Ok(PasskeyInfo {
        id: passkey.id.clone(),
        label: passkey.label.clone(),
        algorithm: read_algorithm(state, &passkey.public_key)?,
        backup_eligible: passkey.backup_eligible,
        backup_state: passkey.backup_state,
        created_ms: passkey.created_ms,
        last_used_ms: passkey.last_used_ms,
    })
}

fn passkey_audit(
    now_ms: u64,
    operator: &Id,
    action: &str,
    passkey: &Id,
    algorithm: PasskeyAlgorithm,
    backup_eligible: bool,
    sessions_ended: u64,
) -> AuditRecord {
    AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(operator.clone()),
        action: action.to_owned(),
        target: Some(("operator".to_owned(), Some(operator.clone()))),
        detail: BTreeMap::from([
            ("passkey".to_owned(), Value::Str(passkey.as_str().to_owned())),
            ("algorithm".to_owned(), Value::Str(algorithm_name(algorithm).to_owned())),
            ("backup_eligible".to_owned(), Value::Bool(backup_eligible)),
            ("sessions_ended".to_owned(), Value::Int(i64::try_from(sessions_ended).unwrap_or(i64::MAX))),
        ]),
    }
}

/// Consumes a ceremony bound to this session for the browser the request came from (OA-12, OA-14). A request
/// with no ceremony cookie names no browser and consumes nothing.
async fn consume(
    state: &Shared,
    tx: &mut PlatformTx,
    browser: Option<&Browser>,
    id: &Id,
    purpose: CeremonyPurpose,
    binding: &CeremonyBinding,
    now_ms: u64,
) -> Result<Option<ConsumedCeremony>, Refusal> {
    let Some(browser) = browser else { return Ok(None) };
    tx.consume_ceremony(id, purpose, &browser.sha256(), binding, now_ms)
        .await
        .map_err(|error| database_refusal(state, &error))
}

/// `GET /api/v1/account/factors`: the sign-in factors the signed-in operator holds, without any secret,
/// credential id or public key (OA-36).
pub async fn factors(State(state): State<AppState>, Extension(signed): Extension<Signed>) -> Response {
    answer(try_factors(&state.0, &signed).await)
}

async fn try_factors(state: &Shared, signed: &Signed) -> Result<Response, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator = &signed.session.operator.id;
    let mut tx = signed.read(state).await?;
    let password = tx.password_hash(operator).await.map_err(failed)?.is_some();
    let listed = tx.listed_operator(operator).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
    // A TOTP seed is kept only beside a password (OA-1, OA-39), so `password_totp` says whether the
    // operator has a confirmed seed.
    let totp = listed.password_totp;
    let passkeys = tx
        .passkeys(operator)
        .await
        .map_err(failed)?
        .iter()
        .map(|passkey| passkey_info(state, passkey))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(respond::body(StatusCode::OK, &AccountFactors { password, totp, passkeys }))
}

/// `PUT /api/v1/account/password`: sets the operator's password and ends every other session of theirs, so
/// that whoever else was signed in as them is not any more.
pub async fn change_password(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_change_password(&state.0, granted, request_body).await)
}

async fn try_change_password(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: ChangePasswordRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let hash = password::hash(state, request.new_password).await?;

    // The body and the hash each took time, and the session, the operator and the proof are judged again
    // now, under their locks (MT-95). The operator's row is held, as by every change: this changes a factor
    // and ends their other sessions, and a sign-in that is rechecking the old hash has finished first or
    // sees this.
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator = cleared.operator().id.clone();
    let mut change = cleared.platform_change(state).await?;
    let (tx, now_ms) = (&mut change.tx, change.now_ms);
    // Sessions come before factors in the order of the locks.
    let ended = tx.revoke_other_sessions(&operator, cleared.session_id(), now_ms).await.map_err(failed)?;
    tx.set_password(&operator, &hash, now_ms).await.map_err(failed)?;
    let output_hub = state.output_hub.clone();
    let close_operator = cleared.operator().id.clone();
    let keep_session = cleared.session_id().clone();
    let terminals = state
        .terminals
        .announce(Withdrawal::OtherSessions { operator: close_operator.clone(), keep: keep_session.clone() });
    tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(operator.clone()),
        action: "operator.password_change".to_owned(),
        target: Some(("operator".to_owned(), Some(operator))),
        detail: detail(&[("session", cleared.session_id().as_str()), ("other_sessions_ended", &ended.to_string())]),
    });
    change
        .commit_then(state, move || {
            terminals.carried_out();
            output_hub.revoke_other_sessions(&close_operator, &keep_session, StreamRevocation::Unauthenticated);
        })
        .await?;
    Ok(respond::no_content())
}

/// `POST /api/v1/account/passkeys/options`: begins a `passkey_register` ceremony and returns creation
/// options (OA-37, OA-60).
pub async fn passkey_options(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_passkey_options(&state.0, granted, &headers, request_body).await)
}

async fn try_passkey_options(
    state: &Shared,
    granted: Granted,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let relying_party = relying_party(state)?;
    let _request: EmptyRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let browser = browser_for_beginning(headers)?;
    let ceremony_id = new_id().map_err(|_| Refusal::Internal)?;
    let challenge: [u8; 32] = random_bytes().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let (operator, session_id, now_ms) = (cleared.operator().id.clone(), cleared.session_id().clone(), change.now_ms);
    let existing = change.tx.passkeys(&operator).await.map_err(failed)?;
    let new = NewCeremony {
        id: ceremony_id.clone(),
        purpose: CeremonyPurpose::PasskeyRegister,
        browser_sha256: browser.sha256(),
        binding: CeremonyBinding::Session { session: session_id, operator },
        challenge: Some(challenge),
        carries: CeremonyCarries::Nothing,
        begun_ms: now_ms,
        expires_ms: now_ms.saturating_add(ceremony::lifetime_ms(&state.bounds)),
    };
    change.tx.begin_ceremony(&new, state.bounds.ceremonies()).await.map_err(failed)?;
    let public_key =
        ceremony::creation_options(&state.bounds, relying_party, &change.session().operator, &challenge, &existing);
    change.commit(state).await?;
    Ok(begun(state, &browser, &PasskeyRegistrationCeremony { ceremony_id, public_key }))
}

/// `POST /api/v1/account/passkeys`: takes the registration response. Accepted, it stores nothing: it becomes
/// the candidate of a `passkey_confirm` ceremony, whose request options come back (OA-37, OA-68).
pub async fn passkey(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_passkey(&state.0, granted, &headers, request_body).await)
}

async fn try_passkey(
    state: &Shared,
    granted: Granted,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let relying_party = relying_party(state)?;
    let request: PasskeyRegistrationRequest = respond::read_json(request_body, PASSKEY_REQUEST_BYTES).await?;
    if !ceremony::is_label(&request.label) {
        return Err(Refusal::BadRequest);
    }
    let browser = browser_of(headers);
    let next_id = new_id().map_err(|_| Refusal::Internal)?;
    let next_challenge: [u8; 32] = random_bytes().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let (operator, session_id, now_ms) = (cleared.operator().id.clone(), cleared.session_id().clone(), change.now_ms);
    let binding = CeremonyBinding::Session { session: session_id, operator: operator.clone() };
    let purpose = CeremonyPurpose::PasskeyRegister;
    let consumed =
        consume(state, &mut change.tx, browser.as_ref(), &request.ceremony_id, purpose, &binding, now_ms).await?;
    let check_now_ms = state.wall.now_ms();
    // Read here only to learn which credential id to look up; the verifier reads the response again itself.
    let named = RegistrationResponse::read(&request.credential).ok();
    let room = passkey_room(state, &mut change.tx, &operator, named.as_ref().map(RegistrationResponse::raw_id)).await?;
    let check = RegistrationCheck {
        relying_party,
        now_ms: check_now_ms,
        setup: None,
        ceremony: consumed.as_ref(),
        operator: &operator,
        room,
    };
    let verified = match verify_registration(&check, &request.credential) {
        Ok(verified) => verified,
        Err(reason) => {
            if consumed.is_some() && reason != Reason::Ceremony {
                change.commit(state).await?;
            }
            return Err(passkey_refusal(reason));
        }
    };
    let (Some(consumed), Some(browser)) = (consumed, browser) else {
        return Err(Refusal::Internal);
    };
    let allow = vec![ceremony::descriptor(verified.credential_id())];
    let carries = CeremonyCarries::Candidate(verified.candidate(request.label));
    let new = NewCeremony {
        id: next_id.clone(),
        purpose: CeremonyPurpose::PasskeyConfirm,
        browser_sha256: browser.sha256(),
        binding,
        challenge: Some(next_challenge),
        carries,
        begun_ms: check_now_ms,
        expires_ms: check_now_ms.saturating_add(ceremony::lifetime_ms(&state.bounds)),
    };
    change.tx.begin_ceremony(&new, state.bounds.ceremonies()).await.map_err(failed)?;
    change.commit_ceremony(state, consumed.begun_ms, consumed.expires_ms, Refusal::PasskeyRefused).await?;
    let public_key = ceremony::request_options(&state.bounds, relying_party, &next_challenge, allow);
    Ok(begun(state, &browser, &PasskeyAssertionCeremony { ceremony_id: next_id, public_key }))
}

/// `POST /api/v1/account/passkeys/confirm`: takes the assertion that confirms the candidate, stores the
/// passkey, ends the operator's other sessions and returns the new passkey (OA-37, OA-40, OA-68).
pub async fn passkey_confirm(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_passkey_confirm(&state.0, granted, &headers, request_body).await)
}

async fn try_passkey_confirm(
    state: &Shared,
    granted: Granted,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let relying_party = relying_party(state)?;
    let request: PasskeyAssertionRequest = respond::read_json(request_body, PASSKEY_REQUEST_BYTES).await?;
    let browser = browser_of(headers);
    let passkey_id = new_id().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let (operator, session_id, now_ms) = (cleared.operator().id.clone(), cleared.session_id().clone(), change.now_ms);
    // MT-95: a session's row is place 3 and a ceremony place 5, so lock other sessions before consuming the
    // ceremony, and end them only after the assertion verifies and the passkey is stored.
    change.tx.lock_other_sessions(&operator, &session_id).await.map_err(failed)?;
    let binding = CeremonyBinding::Session { session: session_id.clone(), operator: operator.clone() };
    let purpose = CeremonyPurpose::PasskeyConfirm;
    let consumed =
        consume(state, &mut change.tx, browser.as_ref(), &request.ceremony_id, purpose, &binding, now_ms).await?;
    let check_now_ms = state.wall.now_ms();
    let candidate = match consumed.as_ref().map(|consumed| &consumed.carries) {
        Some(CeremonyCarries::Candidate(candidate)) => Some(candidate.credential_id.clone()),
        _ => None,
    };
    let room = passkey_room(state, &mut change.tx, &operator, candidate.as_deref()).await?;
    let check = AssertionCheck {
        relying_party,
        now_ms: check_now_ms,
        setup: None,
        ceremony: consumed.as_ref(),
        whose: Asserting::Confirming {
            operator: PasskeyOperator { id: &operator, disabled: change.session().operator.disabled },
            room,
        },
        decoy: &state.passkey_decoy,
    };
    let verified = match verify_assertion(&check, &request.credential) {
        Ok(verified) => verified,
        Err(reason) => {
            if consumed.is_some() && reason != Reason::Ceremony {
                change.commit(state).await?;
            }
            return Err(passkey_refusal(reason));
        }
    };
    let (Some(consumed), Some(new)) = (consumed, verified.confirmed(passkey_id.clone(), check_now_ms)) else {
        return Err(Refusal::Internal);
    };
    let algorithm = read_algorithm(state, &new.public_key)?;
    // OA-67, judged for the last time as the passkey is stored, under the operator's row (OA-68).
    match change.tx.store_passkey(&new, state.bounds.passkeys_per_operator).await.map_err(failed)? {
        StoredPasskey::Stored => {}
        refused @ (StoredPasskey::Duplicate | StoredPasskey::Limit) => {
            change.commit(state).await?;
            return Err(if refused == StoredPasskey::Limit { Refusal::Conflict } else { Refusal::PasskeyRefused });
        }
    }
    let sessions_ended = change.tx.revoke_other_sessions(&operator, &session_id, check_now_ms).await.map_err(failed)?;
    change.tx.audit(passkey_audit(
        check_now_ms,
        &operator,
        "operator.passkey_add",
        &passkey_id,
        algorithm,
        new.backup_eligible,
        sessions_ended,
    ));
    let output_hub = state.output_hub.clone();
    let close_operator = operator.clone();
    let keep_session = session_id.clone();
    let terminals = state
        .terminals
        .announce(Withdrawal::OtherSessions { operator: close_operator.clone(), keep: keep_session.clone() });
    change
        .commit_ceremony_then(state, consumed.begun_ms, consumed.expires_ms, Refusal::PasskeyRefused, move || {
            terminals.carried_out();
            output_hub.revoke_other_sessions(&close_operator, &keep_session, StreamRevocation::Unauthenticated);
        })
        .await?;
    let info = PasskeyInfo {
        id: new.id,
        label: new.label,
        algorithm,
        backup_eligible: new.backup_eligible,
        backup_state: new.backup_state,
        created_ms: new.created_ms,
        last_used_ms: Some(new.created_ms),
    };
    Ok(respond::body(StatusCode::CREATED, &info))
}

/// `DELETE /api/v1/account/passkeys/{passkey_id}`: removes one of the operator's own passkeys and ends their
/// other sessions, refusing a removal that would leave no usable sign-in method (OA-38, OA-40).
pub async fn remove_passkey(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_remove_passkey(&state.0, granted, &parameters).await)
}

async fn try_remove_passkey(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let passkey_id = named(parameters)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let (operator, session_id, now_ms) = (cleared.operator().id.clone(), cleared.session_id().clone(), change.now_ms);
    let methods = change.tx.sign_in_methods(&operator).await.map_err(failed)?;
    let passkeys = change.tx.passkeys(&operator).await.map_err(failed)?;
    let Some(target) = passkeys.iter().find(|passkey| passkey.id == passkey_id) else {
        return Err(Refusal::NotFound);
    };
    // OA-38: an operator's last usable sign-in method is never removed.
    if methods.passkeys <= 1 && !methods.password_with_totp() {
        return Err(Refusal::Conflict);
    }
    let algorithm = read_algorithm(state, &target.public_key)?;
    // Sessions come before passkeys in MT-95's lock order.
    let sessions_ended = change.tx.revoke_other_sessions(&operator, &session_id, now_ms).await.map_err(failed)?;
    let Some(removed) = change.tx.remove_passkey(&operator, &passkey_id).await.map_err(failed)? else {
        return Err(Refusal::NotFound);
    };
    change.tx.audit(passkey_audit(
        now_ms,
        &operator,
        "operator.passkey_remove",
        &removed.id,
        algorithm,
        removed.backup_eligible,
        sessions_ended,
    ));
    let output_hub = state.output_hub.clone();
    let close_operator = operator.clone();
    let keep_session = session_id.clone();
    let terminals = state
        .terminals
        .announce(Withdrawal::OtherSessions { operator: close_operator.clone(), keep: keep_session.clone() });
    change
        .commit_then(state, move || {
            terminals.carried_out();
            output_hub.revoke_other_sessions(&close_operator, &keep_session, StreamRevocation::Unauthenticated);
        })
        .await?;
    Ok(respond::no_content())
}

/// `POST /api/v1/account/totp`: begins a `totp_replace` ceremony and returns the pending seed once (OA-39).
pub async fn totp_begin(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_totp_begin(&state.0, granted, &headers, request_body).await)
}

async fn try_totp_begin(
    state: &Shared,
    granted: Granted,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let _request: EmptyRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let browser = browser_for_beginning(headers)?;
    let internal = |_| Refusal::Internal;
    let seed = TotpSeed::new(random_bytes().map_err(internal)?);
    let ceremony_id = new_id().map_err(internal)?;
    // Sealed for the ceremony's row: the old seed stays in place until a code from this one is proved (OA-18).
    let sealed = state
        .sealing_keys
        .seal(SealedPlace::CeremonyPendingSeed, &ceremony_id, random_bytes().map_err(internal)?, seed.bytes())
        .map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let (operator, session_id, now_ms) = (cleared.operator().id.clone(), cleared.session_id().clone(), change.now_ms);
    // OA-39: a TOTP seed is half of a method and is kept only beside a password.
    if !change.tx.sign_in_methods(&operator).await.map_err(failed)?.password {
        return Err(Refusal::Conflict);
    }
    let expires_ms = now_ms.saturating_add(ceremony::lifetime_ms(&state.bounds));
    let new = NewCeremony {
        id: ceremony_id.clone(),
        purpose: CeremonyPurpose::TotpReplace,
        browser_sha256: browser.sha256(),
        binding: CeremonyBinding::Session { session: session_id, operator },
        challenge: None,
        carries: CeremonyCarries::PendingSeed(sealed),
        begun_ms: now_ms,
        expires_ms,
    };
    change.tx.begin_ceremony(&new, state.bounds.ceremonies()).await.map_err(failed)?;
    change.commit(state).await?;
    let pending = PendingTotp { ceremony_id, totp_secret: seed.base32(), expires_ms };
    Ok(begun(state, &browser, &pending))
}

/// `PUT /api/v1/account/totp`: takes a code from the pending seed, replaces the operator's stored seed and
/// ends their other sessions (OA-39, OA-40).
pub async fn totp_confirm(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_totp_confirm(&state.0, granted, &headers, request_body).await)
}

async fn try_totp_confirm(
    state: &Shared,
    granted: Granted,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: ConfirmTotpRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let browser = browser_of(headers);
    let nonce = random_bytes().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let (operator, session_id, now_ms) = (cleared.operator().id.clone(), cleared.session_id().clone(), change.now_ms);
    if !change.tx.sign_in_methods(&operator).await.map_err(failed)?.password {
        return Err(Refusal::Conflict);
    }
    // MT-95: lock other sessions (place 3) before consuming the ceremony (place 5), and end them only after
    // the code verifies.
    change.tx.lock_other_sessions(&operator, &session_id).await.map_err(failed)?;
    let binding = CeremonyBinding::Session { session: session_id.clone(), operator: operator.clone() };
    let purpose = CeremonyPurpose::TotpReplace;
    let Some(consumed) =
        consume(state, &mut change.tx, browser.as_ref(), &request.ceremony_id, purpose, &binding, now_ms).await?
    else {
        return Err(Refusal::StepUpFailed);
    };
    // Judge the code against the clock read after the ceremony's row is locked (MT-95, OA-13).
    let code_now_ms = state.wall.now_ms();
    if code_now_ms < consumed.begun_ms || code_now_ms >= consumed.expires_ms {
        return Err(Refusal::StepUpFailed);
    }
    let CeremonyCarries::PendingSeed(seed) = &consumed.carries else {
        return Err(Refusal::Internal);
    };
    let pending = state
        .sealing_keys
        .open(SealedPlace::CeremonyPendingSeed, &consumed.id, seed)
        .and_then(|opened| TotpSeed::from_opened(&opened));
    let Ok(pending) = pending else {
        state.log.error("sealed_value_does_not_open", &[("column", Logged::Text("ceremonies.pending_seed_sealed"))]);
        return Err(Refusal::Internal);
    };
    let Some(step) = pending.verify(&request.totp, code_now_ms, None) else {
        // A wrong code consumes the ceremony, writes no entry and counts against no step-up limit (OA-14,
        // OA-39): the old seed stays in place and the operator begins again.
        change.commit(state).await?;
        return Err(Refusal::StepUpFailed);
    };
    let sealed = state
        .sealing_keys
        .seal(SealedPlace::OperatorTotpSeed, &operator, nonce, pending.bytes())
        .map_err(|_| Refusal::Internal)?;
    let sessions_ended = change.tx.revoke_other_sessions(&operator, &session_id, code_now_ms).await.map_err(failed)?;
    change.tx.set_totp(&operator, &sealed, true, code_now_ms).await.map_err(failed)?;
    change.tx.record_totp_step(&operator, step, code_now_ms).await.map_err(failed)?;
    change.tx.audit(AuditRecord {
        time_ms: code_now_ms,
        actor: AuditActor::Operator(operator.clone()),
        action: "operator.totp_replace".to_owned(),
        target: Some(("operator".to_owned(), Some(operator))),
        detail: BTreeMap::from([(
            "sessions_ended".to_owned(),
            Value::Int(i64::try_from(sessions_ended).unwrap_or(i64::MAX)),
        )]),
    });
    let output_hub = state.output_hub.clone();
    let close_operator = cleared.operator().id.clone();
    let keep_session = session_id.clone();
    let terminals = state
        .terminals
        .announce(Withdrawal::OtherSessions { operator: close_operator.clone(), keep: keep_session.clone() });
    change
        .commit_ceremony_then(state, consumed.begun_ms, consumed.expires_ms, Refusal::StepUpFailed, move || {
            terminals.carried_out();
            output_hub.revoke_other_sessions(&close_operator, &keep_session, StreamRevocation::Unauthenticated);
        })
        .await?;
    Ok(respond::no_content())
}
