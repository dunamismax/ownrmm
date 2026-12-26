//! Operators, as a `super_admin` manages them: `/api/v1/operators` (`docs/spec/operator-accounts.md`,
//! OA-20 to OA-26, OA-33).
//!
//! Creating, changing, disabling and recovering an operator is one row of the permission table, a
//! `super_admin`'s, and always needs step-up (MT-71). Seeing operators is another, a `super_admin`'s too,
//! which asks for none (OA-76). Each change is one entry in the platform's audit chain,
//! written in its transaction (MT-72, OA-75). No operator chooses or sees another's secret (OA-5): what a
//! `super_admin` is given for a new operator, or for one who has lost every factor, is a setup token, once,
//! and its holder sets their own credentials with it (`crate::setup`).
//!
//! A change to another operator takes the actor's turn and both operators' rows, and the platform's one row
//! first when the request could leave no usable `super_admin`; `crate::access` does that, and judges the
//! actor again under those locks before this module looks at the other operator.

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::platform::{
    IssuedSetup, ListedOperator, NewOperator, NewSetupToken, Operator, OperatorChange, SignInMethods, normalize_email,
    setup_issue_record,
};
use ownrmm_db::{AuditRecord, ErrorKind};
use ownrmm_proto::api::{
    CREDENTIAL_REQUEST_BYTES, ChangeOperatorRequest, CreateOperatorRequest, CreatedOperator, IssueSetupTokenRequest,
    IssuedSetupToken, OperatorInfo, Page,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, b64_encode, sha256};
use ownrmm_proto::json::Value;

use crate::access::Granted;
use crate::authz::Facts;
use crate::entropy::{new_id, random_bytes};
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
use crate::stream::StreamRevocation;
use crate::terminal_registry::Withdrawal;

/// The name of the path parameter that names a route's operator.
pub const OPERATOR_PARAMETER: &str = "operator_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// A display name: 1 to 128 bytes of UTF-8 with no control character (OA-21).
fn is_display_name(name: &str) -> bool {
    (1..=128).contains(&name.len()) && !name.chars().any(char::is_control)
}

/// The operator a route's path names. An identifier that is not one names nobody, which is the answer for
/// an identifier that names no operator (OA-22).
fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == OPERATOR_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

/// How long a setup token lives, in milliseconds: the default when the request names no time, and the time
/// it names when that is within the two limits (OA-25).
fn lifetime_ms(state: &Shared, asked_s: Option<u64>) -> Result<u64, Refusal> {
    let bounds = &state.bounds;
    let seconds = match asked_s {
        None => bounds.setup_token_lifetime.as_secs(),
        Some(asked) => {
            let allowed = bounds.setup_token_lifetime_least.as_secs()..=bounds.setup_token_lifetime_most.as_secs();
            if !allowed.contains(&asked) {
                return Err(Refusal::BadRequest);
            }
            asked
        }
    };
    Ok(seconds.saturating_mul(1_000))
}

/// A setup token that was just made: the text its holder is given, once, and what the server keeps.
struct FreshToken {
    /// What an audit entry names. It is not the token.
    id: Id,
    /// The token: 43 characters of base64url (OA-25).
    text: String,
    sha256: [u8; 32],
}

fn fresh_token() -> Result<FreshToken, Refusal> {
    let bytes: [u8; 32] = random_bytes().map_err(|_| Refusal::Internal)?;
    Ok(FreshToken { id: new_id().map_err(|_| Refusal::Internal)?, text: b64_encode(&bytes), sha256: sha256(&bytes) })
}

/// An operator as a `super_admin` is shown them (OA-24). A token that has expired is not outstanding.
fn info(
    operator: Operator,
    methods_password_totp: bool,
    passkeys: u32,
    setup_expires_ms: Option<u64>,
    now_ms: u64,
) -> OperatorInfo {
    OperatorInfo {
        id: operator.id,
        email: operator.email,
        display_name: operator.display_name,
        is_super_admin: operator.is_super_admin,
        disabled: operator.disabled,
        password_totp: methods_password_totp,
        passkeys,
        setup_expires_ms: setup_expires_ms.filter(|expires_ms| *expires_ms > now_ms),
    }
}

fn listed(listed: ListedOperator, now_ms: u64) -> OperatorInfo {
    info(listed.operator, listed.password_totp, listed.passkeys, listed.setup_expires_ms, now_ms)
}

/// The operator a page starts after: the `after` of its query, or `None`, which is the start. The cursor
/// is an operator's identifier, so that no address is put in a URL.
fn after_of(query: Option<&str>) -> Result<Option<Id>, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(None);
    };
    let cursor = query.strip_prefix("after=").ok_or(Refusal::BadRequest)?;
    Id::parse(cursor).map(Some).map_err(|_| Refusal::BadRequest)
}

/// `GET /api/v1/operators`: a page of operators, in the order of their addresses (OA-24).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let after = after_of(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.operators_page;
    let mut reading = cleared.platform_read(state).await?;
    let found = reading.tx.operators_page(after.as_ref(), page).await.map_err(failed)?;
    let now_ms = state.wall.now_ms();
    // A page shorter than a page is the last. A cursor that names nobody starts an empty page: no
    // operator's row is ever deleted, so a cursor this server gave always names one.
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| last.operator.id.as_str().to_owned());
    let items: Vec<OperatorInfo> = found.into_iter().map(|operator| listed(operator, now_ms)).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/operators/{operator_id}`: one operator (OA-24).
pub async fn show(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show(&state.0, granted, &parameters).await)
}

async fn try_show(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let id = named(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.platform_read(state).await?;
    let found = reading.tx.listed_operator(&id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &listed(found, state.wall.now_ms())))
}

/// `POST /api/v1/operators`: creates an operator with no sign-in method and one setup token, and returns
/// the token once (OA-20). The creator chooses no credential.
pub async fn create(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_create(&state.0, granted, request_body).await)
}

async fn try_create(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: CreateOperatorRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let email = normalize_email(&request.email).ok_or(Refusal::BadRequest)?;
    if !is_display_name(&request.display_name) {
        return Err(Refusal::BadRequest);
    }
    let lifetime_ms = lifetime_ms(state, request.setup_lifetime_s)?;
    let fresh = fresh_token()?;
    let id = new_id().map_err(|_| Refusal::Internal)?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let actor = cleared.operator().id.clone();
    let mut change = cleared.platform_change(state).await?;
    let (tx, now_ms) = (&mut change.tx, change.now_ms);
    // The operator is inserted when the actor's rows are held and nothing else is to be taken but the rows
    // made for the new operator and the head: the address is a key another request may hold (MT-95).
    let operator = NewOperator {
        id: id.clone(),
        email,
        display_name: request.display_name,
        is_super_admin: request.is_super_admin,
        created_ms: now_ms,
    };
    match tx.create_operator(&operator).await {
        Ok(()) => {}
        // The address is some operator's already, disabled or not. The transaction has failed: it is
        // dropped, and nothing of it is kept.
        Err(error) if error.kind() == ErrorKind::Unique => return Err(Refusal::Conflict),
        Err(error) if error.kind() == ErrorKind::Check => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    }
    let token = NewSetupToken {
        id: fresh.id,
        operator: id.clone(),
        token_sha256: fresh.sha256,
        issued_by: Some(actor.clone()),
        issued_ms: now_ms,
        expires_ms: now_ms.saturating_add(lifetime_ms),
    };
    tx.issue_setup_token(&token).await.map_err(failed)?;
    tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "operator.create".to_owned(),
        target: Some(("operator".to_owned(), Some(id))),
        detail: BTreeMap::from([
            ("is_super_admin".to_owned(), Value::Bool(operator.is_super_admin)),
            ("setup_token".to_owned(), Value::Str(token.id.as_str().to_owned())),
        ]),
    });
    change.commit(state).await?;

    let created = Operator {
        id: operator.id,
        email: operator.email,
        display_name: operator.display_name,
        is_super_admin: operator.is_super_admin,
        disabled: false,
    };
    let answer = CreatedOperator {
        operator: info(created, false, 0, Some(token.expires_ms), now_ms),
        setup_token: fresh.text,
        setup_expires_ms: token.expires_ms,
    };
    Ok(respond::body(StatusCode::CREATED, &answer))
}

/// `PUT /api/v1/operators/{operator_id}`: sets an operator's address, name, whether they are a `super_admin`
/// and whether they are disabled, all four at once (OA-22).
pub async fn change(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_change(&state.0, granted, &parameters, request_body).await)
}

/// The entry of a change to an operator: which members changed, the new authority when it did, and what
/// the change ended (OA-75).
fn change_record(
    now_ms: u64,
    actor: &Id,
    operator: &Id,
    to: &OperatorChange,
    changed: ownrmm_db::platform::ChangedMembers,
    sessions_ended: u64,
    setup_token_ended: Option<bool>,
) -> AuditRecord {
    let names = changed.names().into_iter().map(|name| Value::Str(name.to_owned())).collect();
    let mut detail = BTreeMap::from([
        ("changed".to_owned(), Value::Array(names)),
        ("sessions_ended".to_owned(), Value::Int(i64::try_from(sessions_ended).unwrap_or(i64::MAX))),
    ]);
    if changed.is_super_admin {
        detail.insert("is_super_admin".to_owned(), Value::Bool(to.is_super_admin));
    }
    if changed.disabled {
        detail.insert("disabled".to_owned(), Value::Bool(to.disabled));
    }
    if let Some(ended) = setup_token_ended {
        detail.insert("setup_token_ended".to_owned(), Value::Bool(ended));
    }
    AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor.clone()),
        action: "operator.change".to_owned(),
        target: Some(("operator".to_owned(), Some(operator.clone()))),
        detail,
    }
}

async fn try_change(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let id = named(parameters)?;
    let request: ChangeOperatorRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let email = normalize_email(&request.email).ok_or(Refusal::BadRequest)?;
    if !is_display_name(&request.display_name) {
        return Err(Refusal::BadRequest);
    }
    let to = OperatorChange {
        email,
        display_name: request.display_name,
        is_super_admin: request.is_super_admin,
        disabled: request.disabled,
    };

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let actor = cleared.operator().id.clone();
    // Decided from the request alone, before any row is read (MT-95, "Place 1 is decided from the request").
    let lowers = to.could_leave_no_super_admin();
    let (mut change, target) = cleared.platform_change_to(state, &id, lowers).await?;
    let (tx, now_ms) = (&mut change.tx, change.now_ms);
    let changed = to.against(&target);
    let methods = tx.sign_in_methods(&id).await.map_err(failed)?;
    // Stepping down always takes a second `super_admin` (OA-22). The actor is one and is not disabled, or
    // the locks would have refused them, so a request that says either of their own row would change it.
    if id == actor && lowers {
        return Err(Refusal::Conflict);
    }
    // OA-23: no change leaves the instance without a usable `super_admin`. The count is made under the
    // platform's one row, which every change that could lower it holds.
    let was_usable_super_admin = target.is_super_admin && !target.disabled && methods.usable();
    if lowers && was_usable_super_admin && tx.usable_super_admins_besides(&id).await.map_err(failed)? == 0 {
        return Err(Refusal::Conflict);
    }
    // Sessions, then the setup token, then the operator's own row, whose address is last (MT-95).
    let sessions_ended =
        if changed.ends_sessions() { tx.revoke_sessions(&id, now_ms).await.map_err(failed)? } else { 0 };
    let setup_token_ended = if changed.disabled && to.disabled {
        Some(tx.end_setup_tokens(&id, now_ms).await.map_err(failed)?)
    } else {
        None
    };
    let outstanding = tx.outstanding_setup_token(&id).await.map_err(failed)?.map(|(_, expires_ms)| expires_ms);
    match tx.change_operator(&id, &to, now_ms).await {
        Ok(Some(_)) => {}
        Ok(None) => return Err(Refusal::NotFound),
        // Another operator has the address. The transaction has failed: it is dropped, and nothing of it
        // is kept, the sessions it ended included.
        Err(error) if error.kind() == ErrorKind::Unique => return Err(Refusal::Conflict),
        Err(error) if error.kind() == ErrorKind::Check => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    }
    // A request that changes nothing writes no entry, and answers as a change does (MT-72).
    if changed.any() {
        tx.audit(change_record(now_ms, &actor, &id, &to, changed, sessions_ended, setup_token_ended));
    }
    let ends_sessions = changed.ends_sessions();
    let output_hub = state.output_hub.clone();
    let close_operator = id.clone();
    let terminals = ends_sessions.then(|| state.terminals.announce(Withdrawal::Operator(id.clone())));
    change
        .commit_then(state, move || {
            if let Some(terminals) = terminals {
                terminals.carried_out();
                output_hub.revoke_operator(&close_operator, StreamRevocation::Unauthenticated);
            }
        })
        .await?;

    let now = Operator {
        id,
        email: to.email,
        display_name: to.display_name,
        is_super_admin: to.is_super_admin,
        disabled: to.disabled,
    };
    Ok(respond::body(StatusCode::OK, &info(now, methods.password_with_totp(), methods.passkeys, outstanding, now_ms)))
}

/// `POST /api/v1/operators/{operator_id}/setup-token`: issues a setup token, which replaces any the operator
/// had (OA-26). For an operator who has any sign-in factor it is recovery, and only when the request says
/// so: every factor is removed and every session ended, in the same transaction (OA-33).
pub async fn issue_setup_token(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_issue_setup_token(&state.0, granted, &parameters, request_body).await)
}

async fn try_issue_setup_token(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let id = named(parameters)?;
    let request: IssueSetupTokenRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let lifetime_ms = lifetime_ms(state, request.setup_lifetime_s)?;
    let fresh = fresh_token()?;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let actor = cleared.operator().id.clone();
    // Every request that says `recover: true` takes the platform's one row, whatever the operator has: what
    // they have is a row's to say, and is read under the locks (MT-95).
    let (mut change, target) = cleared.platform_change_to(state, &id, request.recover).await?;
    let (tx, now_ms) = (&mut change.tx, change.now_ms);
    if target.disabled {
        return Err(Refusal::Conflict);
    }
    let methods: SignInMethods = tx.sign_in_methods(&id).await.map_err(failed)?;
    let token = NewSetupToken {
        id: fresh.id,
        operator: id.clone(),
        token_sha256: fresh.sha256,
        issued_by: Some(actor.clone()),
        issued_ms: now_ms,
        expires_ms: now_ms.saturating_add(lifetime_ms),
    };
    let issued = if methods.any() {
        // Removing someone's factors is always something the request said (OA-26).
        if !request.recover {
            return Err(Refusal::Conflict);
        }
        // OA-33: through the console a recovery never leaves the instance without a usable `super_admin`.
        // A `super_admin` may recover themself when another usable one remains.
        if target.is_super_admin && methods.usable() && tx.usable_super_admins_besides(&id).await.map_err(failed)? == 0
        {
            return Err(Refusal::Conflict);
        }
        tx.recover_operator(&token).await.map_err(failed)?
    } else {
        // Nothing to remove: an expired or lost token is issued again.
        IssuedSetup {
            replaced: tx.issue_setup_token(&token).await.map_err(failed)?,
            removed: methods,
            sessions_ended: 0,
        }
    };
    let revoke_streams = methods.any();
    let output_hub = state.output_hub.clone();
    let close_operator = id.clone();
    let terminals = revoke_streams.then(|| state.terminals.announce(Withdrawal::Operator(id.clone())));
    tx.audit(setup_issue_record(AuditActor::Operator(actor), &token, &issued));
    change
        .commit_then(state, move || {
            if let Some(terminals) = terminals {
                terminals.carried_out();
                output_hub.revoke_operator(&close_operator, StreamRevocation::Unauthenticated);
            }
        })
        .await?;
    let answer = IssuedSetupToken { setup_token: fresh.text, setup_expires_ms: token.expires_ms };
    Ok(respond::body(StatusCode::CREATED, &answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oa_21_a_display_name_is_bounded_text_with_no_control_character() {
        for good in ["Ada", "Ærø Tandklinik", "a", " padded ", &"n".repeat(128)] {
            assert!(is_display_name(good), "{good:?}");
        }
        for bad in ["", "A\nda", "A\u{0}da", "\t", "A\u{7f}", "A\u{85}da", "A\u{9f}", &"n".repeat(129)] {
            assert!(!is_display_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn oa_24_a_page_starts_after_an_operator_named_by_identifier_and_by_nothing_else() {
        let id = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9";
        assert_eq!(after_of(None), Ok(None));
        assert_eq!(after_of(Some("")), Ok(None));
        assert_eq!(after_of(Some(&format!("after={id}"))), Ok(Some(Id::parse(id).expect("an identifier"))));
        for bad in [
            "after=",
            "after=ada@example.test",
            "after=0A1B2C3D-4E5F-4071-8293-A4B5C6D7E8F9",
            "before=0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9",
            "after=0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9&after=0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9",
        ] {
            assert_eq!(after_of(Some(bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }

    #[test]
    fn oa_25_a_setup_token_is_43_characters_and_only_its_hash_is_kept() {
        let (first, second) = (fresh_token().expect("a token"), fresh_token().expect("a token"));
        assert_eq!(first.text.len(), 43);
        assert!(first.text.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')));
        assert_ne!(first.text, second.text);
        assert_ne!(first.id, second.id);
        let bytes = ownrmm_proto::encoding::b64_decode(&first.text, 32).expect("base64url");
        assert_eq!(first.sha256, sha256(&bytes));
        // The identifier an audit entry names is not the token and says nothing of it.
        assert!(!first.text.contains(first.id.as_str()));
    }

    #[test]
    fn oa_24_a_token_that_has_expired_is_not_shown_as_outstanding() {
        let operator = |disabled| Operator {
            id: Id::from_bytes([3; 16]),
            email: "ada@example.test".to_owned(),
            display_name: "Ada".to_owned(),
            is_super_admin: false,
            disabled,
        };
        assert_eq!(info(operator(false), true, 2, Some(1_001), 1_000).setup_expires_ms, Some(1_001));
        // At its expiry, to the millisecond, a token is dead (OA-9).
        assert_eq!(info(operator(false), true, 2, Some(1_000), 1_000).setup_expires_ms, None);
        assert_eq!(info(operator(true), false, 0, None, 1_000).setup_expires_ms, None);
    }
}
