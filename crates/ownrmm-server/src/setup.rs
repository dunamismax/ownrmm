//! Setting one's own credentials with a setup token: `/api/v1/setup` (`docs/spec/operator-accounts.md`,
//! OA-27 to OA-32).
//!
//! These routes are open: the token is their authentication (OA-29). Its holder sets one method, by one of
//! two paths, and no operator ever chooses or sees another's secret (OA-5):
//!
//! - **A passkey,** in three requests (OA-30): creation options; the registration response, which is
//!   verified and becomes the candidate of a second ceremony; and the assertion that confirms the candidate
//!   (OA-68). Only the third stores anything.
//! - **A password and a TOTP code,** in two (OA-31): the password, which is hashed and kept with a new seed
//!   in a ceremony, the seed returned once; and a code from that seed.
//!
//! Setting up signs nobody in (OA-29). Every request is limited by client address before its body is read
//! (OA-74), carries the token in its body and is judged against it three times: on the pool before any turn,
//! under the operator's row and the token's, and once more before the commit (`crate::access`). A refused
//! token is one answer whatever is wrong with it, and no password is hashed and no response verified for one
//! (OA-28).
//!
//! A WebAuthn response is verified by `ownrmm_db::credentials` and by nothing here (OA-8): this module
//! consumes the ceremony, looks up what the verifier is to compare, and stores what it returns.

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use ownrmm_db::AuditRecord;
use ownrmm_db::credentials::{
    Asserting, AssertionCheck, PasskeyOperator, PasskeyRoom, RegistrationCheck, RelyingParty, SealedPlace, TotpSeed,
    verify_assertion, verify_registration,
};
use ownrmm_db::platform::{CeremonyCarries, CeremonyPurpose, ConsumedCeremony, NewCeremony, StoredPasskey};
use ownrmm_proto::api::{
    CREDENTIAL_REQUEST_BYTES, PASSKEY_REQUEST_BYTES, PasskeyAssertionCeremony, PasskeyRegistrationCeremony,
    PendingTotp, SetupPasskeyConfirmRequest, SetupPasskeyRegistrationRequest, SetupPasswordConfirmRequest,
    SetupPasswordRequest, SetupRequest,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, b64_decode, sha256};
use ownrmm_proto::json::Value;
use ownrmm_proto::webauthn::{Reason, RegistrationResponse};

use crate::access::{Setup, setup_lookup};
use crate::ceremony::{self, Browser, browser_for_beginning, browser_of};
use crate::client::ClientKey;
use crate::entropy::{new_id, random_bytes};
use crate::log::Value as Logged;
use crate::password;
use crate::ratelimit::Decision;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};

const TOKEN_BYTES: usize = 32;
/// A setup token as its holder types it: base64url without padding (OA-25).
const TOKEN_CHARACTERS: usize = 43;

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// The limit on requests that carry a setup token, spent before the body is read (OA-74).
fn limited(state: &Shared, client: ClientKey) -> Result<(), Refusal> {
    match state.setup_requests.check(client, state.clock.monotonic_ms()) {
        Decision::Allowed => Ok(()),
        Decision::Limited { retry_after_s } => Err(Refusal::RateLimited { retry_after_s }),
    }
}

/// The SHA-256 of the token a request carries, or `None` for text that is not a token: one that is not
/// exactly 43 characters of base64url names no row, and is refused as an unknown token is.
fn token_sha256(text: &str) -> Option<[u8; 32]> {
    if text.len() != TOKEN_CHARACTERS {
        return None;
    }
    let bytes = b64_decode(text, TOKEN_BYTES).ok()?;
    <[u8; TOKEN_BYTES]>::try_from(bytes.as_slice()).ok().map(|bytes| sha256(&bytes))
}

/// The relying party, or `404` where the operator origin has none (OA-3).
fn relying_party(state: &Shared) -> Result<&RelyingParty, Refusal> {
    state.relying_party.as_ref().ok_or(Refusal::NotFound)
}

/// How a refused registration or confirmation is answered: `400 passkey_refused` without the reason, and
/// `409` for an operator who has as many passkeys as they may (OA-69).
fn passkey_refusal(reason: Reason) -> Refusal {
    if reason == Reason::Limit { Refusal::Conflict } else { Refusal::PasskeyRefused }
}

/// The answer of a route that began a ceremony: its body, with the ceremony cookie (OA-17).
fn begun<T: serde::Serialize>(state: &Shared, browser: &Browser, body: &T) -> Response {
    let mut response = respond::body(StatusCode::OK, body);
    response.headers_mut().insert(SET_COOKIE, browser.set_cookie(state.bounds.ceremony_lifetime.as_secs()));
    response
}

/// The entry of a completed setup: by the operator, who has just proved they hold the new credential
/// (OA-32, OA-75).
fn completed(now_ms: u64, operator: &Id, method: &str, passkey: Option<&Id>) -> AuditRecord {
    let mut detail = BTreeMap::from([("method".to_owned(), Value::Str(method.to_owned()))]);
    if let Some(passkey) = passkey {
        detail.insert("passkey".to_owned(), Value::Str(passkey.as_str().to_owned()));
    }
    AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(operator.clone()),
        action: "operator.setup_complete".to_owned(),
        target: Some(("operator".to_owned(), Some(operator.clone()))),
        detail,
    }
}

/// Consumes the ceremony a finishing request names, for the browser it came from (OA-12, OA-14). A request
/// with no ceremony cookie names no browser and consumes nothing.
async fn consume(
    state: &Shared,
    setup: &mut Setup,
    browser: Option<&Browser>,
    id: &Id,
    purpose: CeremonyPurpose,
) -> Result<Option<ConsumedCeremony>, Refusal> {
    let Some(browser) = browser else { return Ok(None) };
    let (binding, now_ms) = (setup.binding(), setup.now_ms);
    setup
        .tx
        .consume_ceremony(id, purpose, &browser.sha256(), &binding, now_ms)
        .await
        .map_err(|error| database_refusal(state, &error))
}

/// A ceremony to begin for this setup, at the time the request is judged at.
fn ceremony_of(
    state: &Shared,
    setup: &Setup,
    id: Id,
    purpose: CeremonyPurpose,
    browser: &Browser,
    challenge: Option<[u8; 32]>,
    carries: CeremonyCarries,
) -> NewCeremony {
    NewCeremony {
        id,
        purpose,
        browser_sha256: browser.sha256(),
        binding: setup.binding(),
        challenge,
        carries,
        begun_ms: setup.now_ms,
        expires_ms: setup.now_ms.saturating_add(ceremony::lifetime_ms(&state.bounds)),
    }
}

/// `POST /api/v1/setup/password`: takes the new password, and returns a new TOTP seed once (OA-31).
pub async fn password(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_password(&state.0, client, &headers, request_body).await)
}

async fn try_password(
    state: &Shared,
    client: ClientKey,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    limited(state, client)?;
    let request: SetupPasswordRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    // The token is judged before the password is hashed: no hash is computed for a refused token (OA-28).
    let found = setup_lookup(state, token_sha256(&request.setup_token), client).await?;
    // Hashed before the turn and the transaction, as a sign-in hashes one (OA-77).
    let hash = password::hash(state, request.new_password).await?;
    let browser = browser_for_beginning(headers)?;
    let internal = |_| Refusal::Internal;
    let seed = TotpSeed::new(random_bytes().map_err(internal)?);
    let ceremony_id = new_id().map_err(internal)?;
    // Sealed for the ceremony's row: it is not anybody's seed until a code from it is shown (OA-18).
    let sealed = state
        .sealing_keys
        .seal(SealedPlace::CeremonyPendingSeed, &ceremony_id, random_bytes().map_err(internal)?, seed.bytes())
        .map_err(|_| Refusal::Internal)?;

    let mut setup = found.change(state).await?;
    let carries = CeremonyCarries::PendingPassword { password: hash, seed: sealed };
    let new = ceremony_of(state, &setup, ceremony_id.clone(), CeremonyPurpose::SetupPassword, &browser, None, carries);
    setup.tx.begin_ceremony(&new, state.bounds.ceremonies()).await.map_err(|error| database_refusal(state, &error))?;
    setup.commit(state, None).await?;
    // The seed is in this one answer and can never be read again (OA-5).
    let pending = PendingTotp { ceremony_id, totp_secret: seed.base32(), expires_ms: new.expires_ms };
    Ok(begun(state, &browser, &pending))
}

/// `POST /api/v1/setup/password/confirm`: takes a code from the pending seed, and completes the setup
/// (OA-31, OA-32).
pub async fn password_confirm(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_password_confirm(&state.0, client, &headers, request_body).await)
}

async fn try_password_confirm(
    state: &Shared,
    client: ClientKey,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    limited(state, client)?;
    let request: SetupPasswordConfirmRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let found = setup_lookup(state, token_sha256(&request.setup_token), client).await?;
    let browser = browser_of(headers);
    let nonce = random_bytes().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut setup = found.change(state).await?;
    let (operator, now_ms) = (setup.operator.id.clone(), setup.now_ms);
    let purpose = CeremonyPurpose::SetupPassword;
    // A ceremony that is unknown, another browser's or token's, consumed or past its life is the answer a
    // wrong code gets: the request changed nothing, and nothing says which it was (OA-12).
    let Some(consumed) = consume(state, &mut setup, browser.as_ref(), &request.ceremony_id, purpose).await? else {
        return Err(Refusal::StepUpFailed);
    };
    let CeremonyCarries::PendingPassword { password, seed } = &consumed.carries else {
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
    // Judged as a sign-in's code is, one time step either side, against the clock read after the locks.
    let Some(step) = pending.verify(&request.totp, now_ms, None) else {
        // A wrong code consumes the ceremony and writes no entry: the operator begins again and gets a new
        // seed (OA-14, OA-31).
        setup.commit(state, None).await?;
        return Err(Refusal::StepUpFailed);
    };
    // OA-32, all of it or none: the password, the seed sealed again for the operator's own row, the step of
    // the code that proved it, so that code signs nobody in afterwards, the token spent, and the entry.
    let sealed = state
        .sealing_keys
        .seal(SealedPlace::OperatorTotpSeed, &operator, nonce, pending.bytes())
        .map_err(|_| Refusal::Internal)?;
    setup.tx.set_password(&operator, password, now_ms).await.map_err(failed)?;
    setup.tx.set_totp(&operator, &sealed, true, now_ms).await.map_err(failed)?;
    setup.tx.record_totp_step(&operator, step, now_ms).await.map_err(failed)?;
    let token = setup.token.clone();
    if !setup.tx.spend_setup_token(&token, now_ms).await.map_err(failed)? {
        // Its row is locked and was read as live: this cannot be.
        return Err(Refusal::Internal);
    }
    setup.tx.audit(completed(now_ms, &operator, "password_totp", None));
    setup.commit(state, Some((consumed.expires_ms, Refusal::StepUpFailed))).await?;
    Ok(respond::no_content())
}

/// `POST /api/v1/setup/passkey/options`: begins a `setup_register` ceremony and returns creation options
/// (OA-30, OA-60).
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
    limited(state, client)?;
    let request: SetupRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let found = setup_lookup(state, token_sha256(&request.setup_token), client).await?;
    let browser = browser_for_beginning(headers)?;
    let ceremony_id = new_id().map_err(|_| Refusal::Internal)?;
    // 32 bytes from the operating system, made anew for this ceremony (OA-15).
    let challenge: [u8; 32] = random_bytes().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut setup = found.change(state).await?;
    let existing = setup.tx.passkeys(&setup.operator.id).await.map_err(failed)?;
    let purpose = CeremonyPurpose::SetupRegister;
    let new =
        ceremony_of(state, &setup, ceremony_id.clone(), purpose, &browser, Some(challenge), CeremonyCarries::Nothing);
    setup.tx.begin_ceremony(&new, state.bounds.ceremonies()).await.map_err(failed)?;
    let public_key = ceremony::creation_options(&state.bounds, relying_party, &setup.operator, &challenge, &existing);
    setup.commit(state, None).await?;
    Ok(begun(state, &browser, &PasskeyRegistrationCeremony { ceremony_id, public_key }))
}

/// How many passkeys the operator has and whether the credential id is anyone's: what OA-67 is judged by.
/// The statement that stores a passkey judges both again, last (OA-68).
async fn room(state: &Shared, setup: &mut Setup, credential_id: Option<&[u8]>) -> Result<PasskeyRoom, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let credential_id_taken = match credential_id {
        Some(credential_id) => setup.tx.passkey_by_credential(credential_id).await.map_err(failed)?.is_some(),
        None => false,
    };
    let operator = setup.operator.id.clone();
    let passkeys = setup.tx.sign_in_methods(&operator).await.map_err(failed)?.passkeys;
    Ok(PasskeyRoom { credential_id_taken, passkeys, limit: state.bounds.passkeys_per_operator })
}

/// `POST /api/v1/setup/passkey`: takes the registration response. Accepted, it stores nothing: it becomes
/// the candidate of a `setup_confirm` ceremony, whose request options come back (OA-30, OA-68).
pub async fn passkey(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_passkey(&state.0, client, &headers, request_body).await)
}

async fn try_passkey(
    state: &Shared,
    client: ClientKey,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let relying_party = relying_party(state)?;
    limited(state, client)?;
    let request: SetupPasskeyRegistrationRequest = respond::read_json(request_body, PASSKEY_REQUEST_BYTES).await?;
    if !ceremony::is_label(&request.label) {
        return Err(Refusal::BadRequest);
    }
    let found = setup_lookup(state, token_sha256(&request.setup_token), client).await?;
    let browser = browser_of(headers);
    let next_id = new_id().map_err(|_| Refusal::Internal)?;
    let next_challenge: [u8; 32] = random_bytes().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut setup = found.change(state).await?;
    let (operator, now_ms) = (setup.operator.id.clone(), setup.now_ms);
    let purpose = CeremonyPurpose::SetupRegister;
    let consumed = consume(state, &mut setup, browser.as_ref(), &request.ceremony_id, purpose).await?;
    // Read here only to learn which credential id to look up. The verifier reads the response again itself
    // and gives a response that cannot be read its reason.
    let named = RegistrationResponse::read(&request.credential).ok();
    let room = room(state, &mut setup, named.as_ref().map(RegistrationResponse::raw_id)).await?;
    let check = RegistrationCheck {
        relying_party,
        now_ms,
        // The token was judged under its lock, at this clock: a refused one never comes this far (OA-28).
        setup: Some(Ok(())),
        ceremony: consumed.as_ref(),
        operator: &operator,
        room,
    };
    let verified = match verify_registration(&check, &request.credential) {
        Ok(verified) => verified,
        Err(reason) => {
            // The ceremony stays consumed, whether or not the response verified, and nothing is recorded:
            // the request changed nothing else (OA-14, OA-69).
            setup.commit(state, None).await?;
            return Err(passkey_refusal(reason));
        }
    };
    // A verified registration had a ceremony, and so a browser.
    let (Some(consumed), Some(browser)) = (consumed, browser) else {
        return Err(Refusal::Internal);
    };
    let allow = vec![ceremony::descriptor(verified.credential_id())];
    let carries = CeremonyCarries::Candidate(verified.candidate(request.label));
    let purpose = CeremonyPurpose::SetupConfirm;
    let new = ceremony_of(state, &setup, next_id.clone(), purpose, &browser, Some(next_challenge), carries);
    setup.tx.begin_ceremony(&new, state.bounds.ceremonies()).await.map_err(failed)?;
    setup.commit(state, Some((consumed.expires_ms, Refusal::PasskeyRefused))).await?;
    let public_key = ceremony::request_options(&state.bounds, relying_party, &next_challenge, allow);
    Ok(begun(state, &browser, &PasskeyAssertionCeremony { ceremony_id: next_id, public_key }))
}

/// `POST /api/v1/setup/passkey/confirm`: takes the assertion that confirms the candidate, stores the passkey
/// and completes the setup (OA-32, OA-68).
pub async fn passkey_confirm(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    headers: HeaderMap,
    request_body: Body,
) -> Response {
    answer(try_passkey_confirm(&state.0, client, &headers, request_body).await)
}

async fn try_passkey_confirm(
    state: &Shared,
    client: ClientKey,
    headers: &HeaderMap,
    request_body: Body,
) -> Result<Response, Refusal> {
    let relying_party = relying_party(state)?;
    limited(state, client)?;
    let request: SetupPasskeyConfirmRequest = respond::read_json(request_body, PASSKEY_REQUEST_BYTES).await?;
    let found = setup_lookup(state, token_sha256(&request.setup_token), client).await?;
    let browser = browser_of(headers);
    let passkey_id = new_id().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut setup = found.change(state).await?;
    let (operator, now_ms) = (setup.operator.id.clone(), setup.now_ms);
    let purpose = CeremonyPurpose::SetupConfirm;
    let consumed = consume(state, &mut setup, browser.as_ref(), &request.ceremony_id, purpose).await?;
    let candidate = match consumed.as_ref().map(|consumed| &consumed.carries) {
        Some(CeremonyCarries::Candidate(candidate)) => Some(candidate.credential_id.clone()),
        _ => None,
    };
    let room = room(state, &mut setup, candidate.as_deref()).await?;
    let check = AssertionCheck {
        relying_party,
        now_ms,
        setup: Some(Ok(())),
        ceremony: consumed.as_ref(),
        whose: Asserting::Confirming {
            operator: PasskeyOperator { id: &operator, disabled: setup.operator.disabled },
            room,
        },
        decoy: &state.passkey_decoy,
    };
    let verified = match verify_assertion(&check, &request.credential) {
        Ok(verified) => verified,
        Err(reason) => {
            setup.commit(state, None).await?;
            return Err(passkey_refusal(reason));
        }
    };
    let (Some(consumed), Some(new)) = (consumed, verified.confirmed(passkey_id.clone(), now_ms)) else {
        return Err(Refusal::Internal);
    };
    // OA-67, judged for the last time as the passkey is stored, under the operator's row (OA-68).
    match setup.tx.store_passkey(&new, state.bounds.passkeys_per_operator).await.map_err(failed)? {
        StoredPasskey::Stored => {}
        refused @ (StoredPasskey::Duplicate | StoredPasskey::Limit) => {
            setup.commit(state, None).await?;
            return Err(if refused == StoredPasskey::Limit { Refusal::Conflict } else { Refusal::PasskeyRefused });
        }
    }
    let token = setup.token.clone();
    if !setup.tx.spend_setup_token(&token, now_ms).await.map_err(failed)? {
        // Its row is locked and was read as live: this cannot be.
        return Err(Refusal::Internal);
    }
    setup.tx.audit(completed(now_ms, &operator, "passkey", Some(&passkey_id)));
    setup.commit(state, Some((consumed.expires_ms, Refusal::PasskeyRefused))).await?;
    Ok(respond::no_content())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oa_25_a_token_is_read_only_as_43_characters_of_base64url_and_anything_else_names_no_row() {
        let text = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        assert_eq!(token_sha256(text), Some(sha256(&[7; 32])));
        for not_a_token in
            ["", "x", &text[..42], &format!("{text}A"), &text.replace('B', "+"), &format!(" {}", &text[1..])]
        {
            assert_eq!(token_sha256(not_a_token), None, "{not_a_token:?}");
        }
    }

    #[test]
    fn oa_69_a_refused_passkey_is_one_answer_but_for_the_limit() {
        for reason in Reason::ALL {
            let expected = if reason == Reason::Limit { Refusal::Conflict } else { Refusal::PasskeyRefused };
            assert_eq!(passkey_refusal(reason), expected, "{reason:?}");
        }
    }
}
