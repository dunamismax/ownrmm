//! An operator's own factors (`docs/spec/operator-accounts.md`, OA-36 to OA-40, OA-60 to OA-69, OA-70 to
//! OA-77, OA-89, OA-91), on real sockets with the production roles.
//!
//! Seeing one's own factors (`GET /api/v1/account/factors`), adding and removing one's own passkeys, and
//! replacing one's own TOTP seed. Each change requires a fresh step-up, ends the operator's other sessions
//! in the same transaction, and writes one entry in the platform's audit chain.

use ownrmm_db::credentials::TotpSeed;
use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::platform::{NewOperator, NewSession, PlatformTx};
use ownrmm_proto::api::{AccountFactors, PasskeyAlgorithm, PasskeyInfo, PendingTotp};
use ownrmm_proto::audit::{AuditActor, StoredEntry};
use ownrmm_proto::encoding::{Id, b64_encode};
use ownrmm_proto::json::Value;
use serde_json::json;

use super::authenticator::{Authenticator, Fault};
use super::authority::{count_of, flight, landed, operator_request, refusal, refused, until, until_waiting};
use super::client::hold;
use super::world::{Account, World, actions, cookie_of};
use super::*;
use crate::ceremony::COOKIE_NAME as CEREMONY_COOKIE;
use crate::entropy::{new_id, random_bytes};
use crate::ratelimit::Rule;
use crate::room::Stage;
use crate::session::Token;

const FACTORS: &str = "/api/v1/account/factors";
const PASSWORD: &str = "/api/v1/account/password";
const PASSKEY_OPTIONS: &str = "/api/v1/account/passkeys/options";
const PASSKEYS: &str = "/api/v1/account/passkeys";
const PASSKEY_CONFIRM: &str = "/api/v1/account/passkeys/confirm";
const TOTP: &str = "/api/v1/account/totp";
const STEP_UP: &str = "/api/v1/session/step-up";
const SESSION: &str = "/api/v1/session";

const MINUTE: u64 = 60_000;
const PROOF: u64 = 5 * MINUTE;
const CEREMONY_LIFE: u64 = 10 * MINUTE;

fn passkey_path(id: &Id) -> String {
    format!("{PASSKEYS}/{id}")
}

/// Joins the session cookie and the ceremony cookie as a browser sends them in one `Cookie` header.
fn cookies(session: &str, ceremony: &str) -> String {
    format!("{session}; {ceremony}")
}

/// Extracts the `name=value` part of the ceremony cookie from a `Set-Cookie` header.
fn ceremony_cookie_of(reply: &Reply) -> String {
    let set = reply.header("set-cookie").expect("a set-cookie header");
    assert!(set.starts_with(&format!("{CEREMONY_COOKIE}=")), "expected ceremony cookie, got {set}");
    set.split(';').next().expect("name=value").to_owned()
}

/// Decodes a base32 TOTP seed as an authenticator app would.
fn seed_of(base32: &str) -> TotpSeed {
    let (mut bits, mut held, mut bytes) = (0_u32, 0_u32, Vec::new());
    for character in base32.bytes() {
        let value = match character {
            b'A'..=b'Z' => u32::from(character - b'A'),
            b'2'..=b'7' => u32::from(character - b'2') + 26,
            other => panic!("not base32: {other}"),
        };
        bits = (bits << 5) | value;
        held += 5;
        if held >= 8 {
            held -= 8;
            bytes.push(u8::try_from((bits >> held) & 0xff).expect("a byte"));
        }
    }
    TotpSeed::new(bytes.try_into().expect("20 bytes"))
}

fn id_of(body: &[u8]) -> Id {
    let parsed: serde_json::Value = serde_json::from_slice(body).expect("JSON");
    Id::parse(parsed["ceremony_id"].as_str().expect("ceremony_id")).expect("a UUID")
}

fn public_key_of(body: &[u8]) -> serde_json::Value {
    let parsed: serde_json::Value = serde_json::from_slice(body).expect("JSON");
    parsed["public_key"].clone()
}

/// Creates a live session with a fresh step-up directly in the database: used for passkey-only operators
/// before `P1.2i` adds passkey sign-in.
async fn direct_session(world: &World, operator: &Id) -> String {
    let token = Token::new(random_bytes().expect("random bytes"));
    let now_ms = world.now_ms();
    let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
    tx.create_session(&NewSession {
        id: new_id().expect("id"),
        operator: operator.clone(),
        token_sha256: token.sha256(),
        created_ms: now_ms,
        expires_ms: now_ms + 12 * 60 * MINUTE,
        step_up_ms: Some(now_ms),
    })
    .await
    .expect("session");
    tx.commit().await.expect("commit");
    token.set_cookie(43_200).to_str().expect("ASCII").split(';').next().expect("cookie").to_owned()
}

/// Creates an operator with no password and no TOTP seed, and returns their id and a fresh session.
async fn operator_without_password(world: &World, name: &str) -> (Id, String) {
    let id = new_id().expect("id");
    let now_ms = world.now_ms();
    let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
    tx.create_operator(&NewOperator {
        id: id.clone(),
        email: format!("{name}@example.test"),
        display_name: name.to_owned(),
        is_super_admin: false,
        created_ms: now_ms,
    })
    .await
    .expect("operator");
    tx.commit().await.expect("commit");
    let session = direct_session(world, &id).await;
    (id, session)
}

/// Completes the three-step passkey registration for `session` and returns the stored `PasskeyInfo` and the
/// ceremony cookie.
pub(super) async fn register_passkey(
    world: &World,
    session: &str,
    existing_ceremony: Option<&str>,
    auth: &mut Authenticator,
    label: &str,
) -> (PasskeyInfo, String) {
    let first_cookie = match existing_ceremony {
        Some(ceremony) => cookies(session, ceremony),
        None => session.to_owned(),
    };
    let step1 = world.call("POST", PASSKEY_OPTIONS, Some(&first_cookie), Some("{}")).await;
    assert_eq!(step1.status, 200, "options: {}", step1.text());
    let ceremony = ceremony_cookie_of(&step1);
    let both = cookies(session, &ceremony);
    let reg_id = id_of(&step1.body);
    let reg_cred = auth.register(ORIGIN, &public_key_of(&step1.body), &Fault::default());

    let step2 = world
        .call(
            "POST",
            PASSKEYS,
            Some(&both),
            Some(&json!({ "ceremony_id": reg_id, "label": label, "credential": reg_cred }).to_string()),
        )
        .await;
    assert_eq!(step2.status, 200, "register: {}", step2.text());
    assert_eq!(ceremony_cookie_of(&step2), ceremony);
    let confirm_id = id_of(&step2.body);
    let assert_cred = auth.assert(ORIGIN, &public_key_of(&step2.body), &Fault::default());

    let step3 = world
        .call(
            "POST",
            PASSKEY_CONFIRM,
            Some(&both),
            Some(&json!({ "ceremony_id": confirm_id, "credential": assert_cred }).to_string()),
        )
        .await;
    assert_eq!(step3.status, 201, "confirm: {}", step3.text());
    let info: PasskeyInfo = serde_json::from_slice(&step3.body).expect("PasskeyInfo");
    (info, ceremony)
}

/// Replaces the session's operator's TOTP seed.
pub(super) async fn replace_totp(world: &World, session: &str) {
    let begun = world.call("POST", TOTP, Some(session), Some("{}")).await;
    assert_eq!(begun.status, 200, "{}", begun.text());
    let both = cookies(session, &ceremony_cookie_of(&begun));
    let pending: PendingTotp = serde_json::from_slice(&begun.body).expect("PendingTotp");
    let code = seed_of(&pending.totp_secret).code_text_at(TotpSeed::step_at(world.now_ms()));
    let body = json!({ "ceremony_id": pending.ceremony_id, "totp": code }).to_string();
    assert_eq!(world.call("PUT", TOTP, Some(&both), Some(&body)).await.status, 204);
}

async fn read_factors(world: &World, session: &str) -> AccountFactors {
    let reply = world.call("GET", FACTORS, Some(session), None).await;
    assert_eq!(reply.status, 200, "factors: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AccountFactors")
}

fn entry_text<'a>(entry: &'a StoredEntry, field: &str) -> Option<&'a str> {
    match entry.entry.detail.get(field) {
        Some(Value::Str(text)) => Some(text),
        _ => None,
    }
}

fn entry_bool(entry: &StoredEntry, field: &str) -> Option<bool> {
    match entry.entry.detail.get(field) {
        Some(Value::Bool(flag)) => Some(*flag),
        _ => None,
    }
}

fn entry_int(entry: &StoredEntry, field: &str) -> Option<i64> {
    match entry.entry.detail.get(field) {
        Some(Value::Int(number)) => Some(*number),
        _ => None,
    }
}

async fn entries_since(world: &World, before: usize) -> Vec<StoredEntry> {
    world.platform_audit().await.into_iter().skip(before).collect()
}

fn bodies_arriving(world: &World) -> usize {
    world.state().room(Stage::Body, Listener::Operator).occupied()
}

/// Refreshes step-up on `session` with the account's next TOTP code.
async fn step_up(world: &World, session: &str, account: &Account) {
    let code = world.next_code(account);
    let reply = world.call("POST", STEP_UP, Some(session), Some(&json!({ "totp": code }).to_string())).await;
    assert_eq!(reply.status, 200, "step-up: {}", reply.text());
}

#[test]
fn oa_36_factors_lists_password_totp_and_passkeys_without_secrets_and_does_not_renew() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;

        // Unauthenticated is refused.
        assert_eq!(refusal(&world.call("GET", FACTORS, None, None).await), (401, "unauthenticated".to_owned()));

        // An operator with password and confirmed TOTP sees both, even with a stale proof (OA-36).
        let ada = world.operator("ada", false).await;
        let session = world.session(&ada).await;
        world.wall().advance_ms(PROOF);
        let initial = read_factors(world, &session).await;
        assert_eq!(initial, AccountFactors { password: true, totp: true, passkeys: Vec::new() });

        // Q-45: polling `GET /api/v1/account/factors` never renews a session.
        let poller = world.session(&ada).await;
        for _ in 0..2 {
            world.wall().advance_ms(20 * MINUTE);
            assert_eq!(world.call("GET", FACTORS, Some(&poller), None).await.status, 200);
        }
        world.wall().advance_ms(20 * MINUTE);
        assert_eq!(
            refusal(&world.call("GET", FACTORS, Some(&poller), None).await),
            (401, "unauthenticated".to_owned())
        );

        // Passkey-only operator: password=false, totp=false, one passkey listed with no secret/key/cred_id.
        let (_bob_id, bob_session) = operator_without_password(world, "bob").await;
        let mut key = Authenticator::new("bob-key");
        let (stored, _) = register_passkey(world, &bob_session, None, &mut key, "Bob key").await;
        let raw = world.call("GET", FACTORS, Some(&bob_session), None).await;
        assert_eq!(raw.status, 200);
        let raw_text = raw.text();
        assert!(!raw_text.contains(&b64_encode(key.credential_id())), "credential id leaked in factors");
        assert!(!raw_text.contains("credential_id") && !raw_text.contains("public_key"));
        let bob_factors: AccountFactors = serde_json::from_slice(&raw.body).expect("factors");
        assert!(!bob_factors.password && !bob_factors.totp);
        assert_eq!(bob_factors.passkeys, vec![stored]);

        // After setting a password alone (no confirmed TOTP yet): password=true, totp=false.
        let set_pw = world
            .call(
                "PUT",
                PASSWORD,
                Some(&bob_session),
                Some(&json!({ "new_password": "a long password 1" }).to_string()),
            )
            .await;
        assert_eq!(set_pw.status, 204, "{}", set_pw.text());
        let after_pw = read_factors(world, &bob_session).await;
        assert!(after_pw.password && !after_pw.totp && after_pw.passkeys.len() == 1);

        // A revoked session cannot read factors (MT-95).
        assert_eq!(world.call("DELETE", SESSION, Some(&bob_session), None).await.status, 204);
        assert_eq!(
            refusal(&world.call("GET", FACTORS, Some(&bob_session), None).await),
            (401, "unauthenticated".to_owned())
        );

        owned.stop().await;
    });
}

#[test]
fn oa_37_adding_a_passkey_requires_confirmation_stores_only_then_ends_other_sessions_and_writes_one_entry() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let other = world.session(&ada).await;
        let session = world.session(&ada).await;
        let mut auth = Authenticator::new("ada-laptop");
        let before = world.platform_audit().await.len();

        // Step 1: creation options match OA-60 and set the ceremony cookie (OA-17).
        let step1 = world.call("POST", PASSKEY_OPTIONS, Some(&session), Some("{}")).await;
        assert_eq!(step1.status, 200, "{}", step1.text());
        let set_cookie = step1.header("set-cookie").expect("set-cookie");
        assert!(set_cookie.starts_with(&format!("{CEREMONY_COOKIE}=")));
        assert!(set_cookie.ends_with("; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Strict"));
        let ceremony = ceremony_cookie_of(&step1);
        let pk1 = public_key_of(&step1.body);
        assert_eq!(pk1["rp"], json!({ "id": "rmm.example.test", "name": "OwnRMM" }));
        assert_eq!(pk1["user"]["name"], ada.email);
        assert_eq!(pk1["timeout"], 300_000);
        assert_eq!(pk1["excludeCredentials"], json!([]));
        assert_eq!(
            pk1["authenticatorSelection"],
            json!({ "residentKey": "required", "requireResidentKey": true, "userVerification": "required" })
        );
        assert_eq!(pk1["attestation"], "none");

        // Step 2: registration response becomes a candidate; nothing stored, no session ended, no audit entry.
        let both = cookies(&session, &ceremony);
        let reg_cred = auth.register(ORIGIN, &pk1, &Fault::default());
        let step2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&both),
                Some(
                    &json!({ "ceremony_id": id_of(&step1.body), "label": "Work laptop", "credential": reg_cred })
                        .to_string(),
                ),
            )
            .await;
        assert_eq!(step2.status, 200, "{}", step2.text());
        assert_eq!(ceremony_cookie_of(&step2), ceremony);
        let pk2 = public_key_of(&step2.body);
        assert_eq!(pk2["allowCredentials"], json!([{ "type": "public-key", "id": b64_encode(auth.credential_id()) }]));
        assert_eq!(pk2["userVerification"], "required");
        assert!(read_factors(world, &session).await.passkeys.is_empty(), "candidate is not stored yet (OA-68)");
        assert_eq!(world.call("GET", SESSION, Some(&other), None).await.status, 200, "other session still live");
        assert!(entries_since(world, before).await.is_empty(), "no audit entry before confirmation");

        // Step 3: confirming assertion stores the passkey, ends other sessions and writes one entry.
        let assert_cred = auth.assert(ORIGIN, &pk2, &Fault::default());
        let step3 = world
            .call(
                "POST",
                PASSKEY_CONFIRM,
                Some(&both),
                Some(&json!({ "ceremony_id": id_of(&step2.body), "credential": assert_cred }).to_string()),
            )
            .await;
        assert_eq!(step3.status, 201, "{}", step3.text());
        let created: PasskeyInfo = serde_json::from_slice(&step3.body).expect("PasskeyInfo");
        assert_eq!(created.label, "Work laptop");
        assert_eq!(created.algorithm, PasskeyAlgorithm::Es256);
        assert!(!created.backup_eligible && !created.backup_state);
        assert_eq!(created.last_used_ms, Some(created.created_ms));

        // Listed in factors, other session ended, acting session stays live.
        assert_eq!(read_factors(world, &session).await.passkeys, vec![created.clone()]);
        assert_eq!(world.call("GET", SESSION, Some(&session), None).await.status, 200);
        assert_eq!(world.call("GET", SESSION, Some(&other), None).await.status, 401);

        // Next registration options list the stored credential in `excludeCredentials` (OA-60).
        let again = world.call("POST", PASSKEY_OPTIONS, Some(&both), Some("{}")).await;
        assert_eq!(again.status, 200);
        assert_eq!(
            public_key_of(&again.body)["excludeCredentials"],
            json!([{ "type": "public-key", "id": b64_encode(auth.credential_id()) }])
        );

        // Exactly one `operator.passkey_add` audit entry (OA-75), with no credential id or cookie leaked.
        let added = entries_since(world, before).await;
        assert_eq!(actions(&added), ["operator.passkey_add"]);
        let entry = &added[0];
        assert_eq!(entry.entry.actor, AuditActor::Operator(ada.id.clone()));
        assert_eq!(entry.entry.target, Some(("operator".to_owned(), Some(ada.id.clone()))));
        assert_eq!(entry_text(entry, "passkey"), Some(created.id.as_str()));
        assert_eq!(entry_text(entry, "algorithm"), Some("ES256"));
        assert_eq!(entry_bool(entry, "backup_eligible"), Some(false));
        assert_eq!(entry_int(entry, "sessions_ended"), Some(1));

        let cred_b64 = b64_encode(auth.credential_id());
        let ceremony_val = ceremony.split_once('=').expect("cookie").1;
        for line in world.server.log.lines() {
            assert!(!line.contains(&cred_b64) && !line.contains(ceremony_val), "leaked in log: {line}");
        }
        let audit_text = format!("{added:?}");
        assert!(!audit_text.contains(&cred_b64) && !audit_text.contains(ceremony_val));
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|report| report.problem.is_none()), "{reports:?}");

        owned.stop().await;
    });
}

#[test]
fn oa_37_refused_registration_and_confirmation_leave_no_passkey_no_entry_and_consume_only_when_matched() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let bob = world.operator("bob", false).await;
        let other = world.session(&ada).await;
        let session = world.session(&ada).await;
        let bob_session = world.session(&bob).await;
        let before = world.platform_audit().await.len();

        // Bad body / unknown fields -> 400 bad_request.
        assert_eq!(
            refusal(&world.call("POST", PASSKEY_OPTIONS, Some(&session), Some(r#"{"extra":1}"#)).await),
            (400, "bad_request".to_owned())
        );

        // Begin a registration ceremony.
        let step1 = world.call("POST", PASSKEY_OPTIONS, Some(&session), Some("{}")).await;
        assert_eq!(step1.status, 200);
        let ceremony = ceremony_cookie_of(&step1);
        let reg_id = id_of(&step1.body);
        let pk1 = public_key_of(&step1.body);
        let both = cookies(&session, &ceremony);
        let mut auth = Authenticator::new("ada-good");
        let valid_reg = auth.register(ORIGIN, &pk1, &Fault::default());

        // Bad label -> 400 bad_request, does NOT consume the ceremony (OA-14, OA-21).
        for bad_label in ["", "a\nb", "a\u{0}b", "a\u{7f}", &"x".repeat(65)] {
            let reply = world
                .call(
                    "POST",
                    PASSKEYS,
                    Some(&both),
                    Some(&json!({ "ceremony_id": reg_id, "label": bad_label, "credential": valid_reg }).to_string()),
                )
                .await;
            assert_eq!(refusal(&reply), (400, "bad_request".to_owned()), "label={bad_label:?}");
        }

        // Body over 16 KiB -> 413 too_large, does NOT consume the ceremony.
        let huge = format!(
            "{{\"ceremony_id\":\"{reg_id}\",\"label\":\"x\",\"credential\":{{\"pad\":\"{}\"}}}}",
            "a".repeat(17 * 1024)
        );
        assert_eq!(
            refusal(&world.call("POST", PASSKEYS, Some(&both), Some(&huge)).await),
            (413, "too_large".to_owned())
        );

        // Missing cookie, wrong browser cookie, another session of the same operator, and wrong purpose:
        // each is `400 passkey_refused` and consumes NOTHING (OA-11, OA-12, OA-14).
        let wrong_browser = format!("{CEREMONY_COOKIE}=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc");
        let reg_body = json!({ "ceremony_id": reg_id, "label": "Key", "credential": valid_reg }).to_string();
        for bad_cookie in [session.clone(), cookies(&session, &wrong_browser), cookies(&other, &ceremony)] {
            assert_eq!(
                refusal(&world.call("POST", PASSKEYS, Some(&bad_cookie), Some(&reg_body)).await),
                (400, "passkey_refused".to_owned())
            );
        }
        // Wrong purpose: sending the `passkey_register` ceremony id to `/confirm` or `/totp` consumes nothing.
        assert_eq!(
            refusal(
                &world
                    .call(
                        "POST",
                        PASSKEY_CONFIRM,
                        Some(&both),
                        Some(&json!({ "ceremony_id": reg_id, "credential": valid_reg }).to_string()),
                    )
                    .await
            ),
            (400, "passkey_refused".to_owned())
        );
        assert_eq!(
            refusal(
                &world
                    .call(
                        "PUT",
                        TOTP,
                        Some(&both),
                        Some(&json!({ "ceremony_id": reg_id, "totp": "000000" }).to_string())
                    )
                    .await
            ),
            (403, "step_up_failed".to_owned())
        );

        // A fault on the matched browser & session DOES consume the ceremony (OA-14, OA-69):
        // bad origin -> 400 passkey_refused, and retrying with the valid response now fails too.
        let bad_origin =
            auth.register(ORIGIN, &pk1, &Fault { origin: Some("https://evil.test".to_owned()), ..Fault::default() });
        assert_eq!(
            refusal(
                &world
                    .call(
                        "POST",
                        PASSKEYS,
                        Some(&both),
                        Some(&json!({ "ceremony_id": reg_id, "label": "Key", "credential": bad_origin }).to_string()),
                    )
                    .await
            ),
            (400, "passkey_refused".to_owned())
        );
        assert_eq!(
            refusal(&world.call("POST", PASSKEYS, Some(&both), Some(&reg_body)).await),
            (400, "passkey_refused".to_owned()),
            "consumed ceremony cannot be reused"
        );

        // Faults at confirmation (wrong key signature, UV=0, wrong handle): consume `passkey_confirm`, store
        // nothing, end no other session, write no audit entry.
        for fault in [
            Fault { signed_by: Some(ownrmm_db::credentials::SoftwareKey::of_label(b"other")), ..Fault::default() },
            Fault { unverified: true, ..Fault::default() },
            Fault { user_handle: Some(vec![0xaa; 16]), ..Fault::default() },
            Fault { challenge: Some(b64_encode(&[9_u8; 32])), ..Fault::default() },
        ] {
            let s1 = world.call("POST", PASSKEY_OPTIONS, Some(&both), Some("{}")).await;
            assert_eq!(s1.status, 200);
            let mut candidate = Authenticator::new("ada-confirm-fault");
            let reg = candidate.register(ORIGIN, &public_key_of(&s1.body), &Fault::default());
            let s2 = world
                .call(
                    "POST",
                    PASSKEYS,
                    Some(&both),
                    Some(&json!({ "ceremony_id": id_of(&s1.body), "label": "Faulty", "credential": reg }).to_string()),
                )
                .await;
            assert_eq!(s2.status, 200);
            let confirm_id = id_of(&s2.body);
            let pk2 = public_key_of(&s2.body);
            let bad_assert = candidate.assert(ORIGIN, &pk2, &fault);
            let s3 = world
                .call(
                    "POST",
                    PASSKEY_CONFIRM,
                    Some(&both),
                    Some(&json!({ "ceremony_id": confirm_id, "credential": bad_assert }).to_string()),
                )
                .await;
            assert_eq!(refusal(&s3), (400, "passkey_refused".to_owned()), "{fault:?}");
            // Retrying with a valid assertion fails because `confirm_id` was consumed.
            let good_assert = candidate.assert(ORIGIN, &pk2, &Fault::default());
            let retry = world
                .call(
                    "POST",
                    PASSKEY_CONFIRM,
                    Some(&both),
                    Some(&json!({ "ceremony_id": confirm_id, "credential": good_assert }).to_string()),
                )
                .await;
            assert_eq!(refusal(&retry), (400, "passkey_refused".to_owned()));
        }
        assert!(read_factors(world, &session).await.passkeys.is_empty());
        assert_eq!(world.call("GET", SESSION, Some(&other), None).await.status, 200);
        assert!(entries_since(world, before).await.is_empty());

        // OA-16: beginning 5 `passkey_register` ceremonies removes the oldest (1st), while 2nd..5th stay open;
        // two tabs share the same ceremony cookie without unbinding each other.
        let mut ids = Vec::new();
        let mut opts = Vec::new();
        for _ in 0..5 {
            let reply = world.call("POST", PASSKEY_OPTIONS, Some(&both), Some("{}")).await;
            assert_eq!(reply.status, 200);
            assert_eq!(ceremony_cookie_of(&reply), ceremony, "same browser keeps its cookie");
            ids.push(id_of(&reply.body));
            opts.push(public_key_of(&reply.body));
        }
        let mut evicted_auth = Authenticator::new("evicted");
        let evicted_reg = evicted_auth.register(ORIGIN, &opts[0], &Fault::default());
        assert_eq!(
            refusal(
                &world
                    .call(
                        "POST",
                        PASSKEYS,
                        Some(&both),
                        Some(
                            &json!({ "ceremony_id": ids[0], "label": "Evicted", "credential": evicted_reg })
                                .to_string()
                        ),
                    )
                    .await
            ),
            (400, "passkey_refused".to_owned()),
            "oldest of 5 was evicted"
        );
        // The 2nd ceremony is still open and succeeds.
        let mut tab_auth = Authenticator::new("tab-2");
        let tab_reg = tab_auth.register(ORIGIN, &opts[1], &Fault::default());
        let tab_s2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&both),
                Some(&json!({ "ceremony_id": ids[1], "label": "Tab 2", "credential": tab_reg }).to_string()),
            )
            .await;
        assert_eq!(tab_s2.status, 200);

        // OA-13: expiry to the millisecond with the wall clock stopped: `expires_ms` is refused, while
        // `expires_ms - 1` is accepted.
        let mut exp_auth = Authenticator::new("expiry-key");
        let _ = world.wall().stop();
        let exp_s1 = world.call("POST", PASSKEY_OPTIONS, Some(&both), Some("{}")).await;
        assert_eq!(exp_s1.status, 200);
        let exp_reg = exp_auth.register(ORIGIN, &public_key_of(&exp_s1.body), &Fault::default());
        let exp_s2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&both),
                Some(
                    &json!({ "ceremony_id": id_of(&exp_s1.body), "label": "Exact", "credential": exp_reg }).to_string(),
                ),
            )
            .await;
        assert_eq!(exp_s2.status, 200);
        // Advance to exact `expires_ms`: step-up is refreshed first so step-up is fresh while ceremony expires!
        world.wall().advance_ms(CEREMONY_LIFE - 30_000);
        step_up(world, &session, &ada).await;
        // `next_code` advanced 30_000 ms -> wall is now at exact `expires_ms`!
        let exp_assert = exp_auth.assert(ORIGIN, &public_key_of(&exp_s2.body), &Fault::default());
        let at_expiry = world
            .call(
                "POST",
                PASSKEY_CONFIRM,
                Some(&both),
                Some(&json!({ "ceremony_id": id_of(&exp_s2.body), "credential": exp_assert }).to_string()),
            )
            .await;
        assert_eq!(refusal(&at_expiry), (400, "passkey_refused".to_owned()), "refused at exact expires_ms");

        // One millisecond before `expires_ms`: accepted!
        let mut edge_auth = Authenticator::new("edge-ms-key");
        let edge_s1 = world.call("POST", PASSKEY_OPTIONS, Some(&both), Some("{}")).await;
        assert_eq!(edge_s1.status, 200);
        let edge_reg = edge_auth.register(ORIGIN, &public_key_of(&edge_s1.body), &Fault::default());
        let edge_s2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&both),
                Some(
                    &json!({ "ceremony_id": id_of(&edge_s1.body), "label": "Before edge", "credential": edge_reg })
                        .to_string(),
                ),
            )
            .await;
        assert_eq!(edge_s2.status, 200);
        world.wall().advance_ms(CEREMONY_LIFE - 30_001);
        step_up(world, &session, &ada).await;
        // Wall is now `expires_ms - 1`.
        let edge_assert = edge_auth.assert(ORIGIN, &public_key_of(&edge_s2.body), &Fault::default());
        let before_expiry = world
            .call(
                "POST",
                PASSKEY_CONFIRM,
                Some(&both),
                Some(&json!({ "ceremony_id": id_of(&edge_s2.body), "credential": edge_assert }).to_string()),
            )
            .await;
        assert_eq!(before_expiry.status, 201, "accepted 1 ms before expiry: {}", before_expiry.text());

        // Duplicate credential: both operators register the SAME credential before either confirms; the first
        // confirms (201) and the second gets 400 passkey_refused without ending Bob's other session.
        let bob_other = world.session(&bob).await;
        step_up(world, &session, &ada).await;
        step_up(world, &bob_session, &bob).await;
        let a1 = world.call("POST", PASSKEY_OPTIONS, Some(&both), Some("{}")).await;
        let b1 = world.call("POST", PASSKEY_OPTIONS, Some(&bob_session), Some("{}")).await;
        let bob_ceremony = ceremony_cookie_of(&b1);
        let bob_both = cookies(&bob_session, &bob_ceremony);
        let mut shared_a = Authenticator::new("shared-cred");
        let mut shared_b = Authenticator::new("shared-cred");
        assert_eq!(shared_a.credential_id(), shared_b.credential_id());
        let a_reg = shared_a.register(ORIGIN, &public_key_of(&a1.body), &Fault::default());
        let b_reg = shared_b.register(ORIGIN, &public_key_of(&b1.body), &Fault::default());
        let a2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&both),
                Some(
                    &json!({ "ceremony_id": id_of(&a1.body), "label": "Ada shared", "credential": a_reg }).to_string(),
                ),
            )
            .await;
        let b2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&bob_both),
                Some(
                    &json!({ "ceremony_id": id_of(&b1.body), "label": "Bob shared", "credential": b_reg }).to_string(),
                ),
            )
            .await;
        assert_eq!((a2.status, b2.status), (200, 200));
        let a_assert = shared_a.assert(ORIGIN, &public_key_of(&a2.body), &Fault::default());
        let b_assert = shared_b.assert(ORIGIN, &public_key_of(&b2.body), &Fault::default());
        let a3 = world
            .call(
                "POST",
                PASSKEY_CONFIRM,
                Some(&both),
                Some(&json!({ "ceremony_id": id_of(&a2.body), "credential": a_assert }).to_string()),
            )
            .await;
        assert_eq!(a3.status, 201);
        let b3 = world
            .call(
                "POST",
                PASSKEY_CONFIRM,
                Some(&bob_both),
                Some(&json!({ "ceremony_id": id_of(&b2.body), "credential": b_assert }).to_string()),
            )
            .await;
        assert_eq!(refusal(&b3), (400, "passkey_refused".to_owned()), "duplicate credential refused at confirm");
        assert_eq!(
            world.call("GET", SESSION, Some(&bob_other), None).await.status,
            200,
            "Bob's other session untouched"
        );
        assert!(read_factors(world, &bob_session).await.passkeys.is_empty());

        // And a fresh registration attempt for the already-stored credential id is refused at step 2.
        let dup1 = world.call("POST", PASSKEY_OPTIONS, Some(&bob_both), Some("{}")).await;
        let dup_reg = shared_b.register(ORIGIN, &public_key_of(&dup1.body), &Fault::default());
        let dup2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&bob_both),
                Some(&json!({ "ceremony_id": id_of(&dup1.body), "label": "Dup", "credential": dup_reg }).to_string()),
            )
            .await;
        assert_eq!(refusal(&dup2), (400, "passkey_refused".to_owned()));

        owned.stop().await;

        // OA-3: an operator origin whose host is an IP address has no RP ID, so the three passkey ceremony
        // routes answer `404 not_found`, while factors and TOTP still work.
        let ip_origin = "http://127.0.0.1:4197";
        let Some(ip_owned) = World::start_at_origin(roomy_bounds(), ip_origin).await else { return };
        let ip_world = &ip_owned;
        let carol = ip_world.operator("carol", false).await;
        let code = ip_world.next_code(&carol);
        let sign_in = ip_world
            .server
            .via_proxy(
                Listener::Operator,
                request("POST", SESSION).origin(ip_origin).header("content-type", "application/json").payload(
                    super::client::Payload::Sized(World::sign_in_body(&carol, &carol.password, &code).into_bytes()),
                ),
            )
            .await;
        assert_eq!(sign_in.status, 200);
        let carol_cookie = cookie_of(&sign_in);
        let ip_call = |method: &str, path: &str, body: Option<&str>| {
            let mut req = request(method, path).header("cookie", &carol_cookie);
            if !matches!(method, "GET" | "HEAD") {
                req = req.origin(ip_origin);
            }
            if let Some(body) = body {
                req = req
                    .header("content-type", "application/json")
                    .payload(super::client::Payload::Sized(body.as_bytes().to_vec()));
            }
            ip_world.server.via_proxy(Listener::Operator, req)
        };
        for path in [PASSKEY_OPTIONS, PASSKEYS, PASSKEY_CONFIRM] {
            assert_eq!(refusal(&ip_call("POST", path, Some("{}")).await), (404, "not_found".to_owned()), "{path}");
        }
        assert_eq!(ip_call("GET", FACTORS, None).await.status, 200);
        assert_eq!(ip_call("POST", TOTP, Some("{}")).await.status, 200);
        ip_owned.stop().await;
    });
}

#[test]
fn oa_38_removing_a_passkey_ends_other_sessions_refuses_another_operators_and_keeps_the_last_usable_method() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let bob = world.operator("bob", false).await;
        let ada_session = world.session(&ada).await;
        let bob_session = world.session(&bob).await;

        let mut ada_key = Authenticator::new("ada-rm");
        let (stored, _) = register_passkey(world, &ada_session, None, &mut ada_key, "Ada key").await;

        // Another operator cannot remove Ada's passkey (404, no entry).
        let before_bob = world.platform_audit().await.len();
        assert_eq!(
            refusal(&world.call("DELETE", &passkey_path(&stored.id), Some(&bob_session), None).await),
            (404, "not_found".to_owned())
        );
        assert!(entries_since(world, before_bob).await.is_empty());
        assert_eq!(read_factors(world, &ada_session).await.passkeys.len(), 1);

        // Invalid UUID -> 404.
        assert_eq!(
            refusal(&world.call("DELETE", "/api/v1/account/passkeys/not-a-uuid", Some(&ada_session), None).await),
            (404, "not_found".to_owned())
        );

        // Ada has password + TOTP as well, so removing her passkey succeeds, ends her other session, and
        // writes `operator.passkey_remove`.
        let ada_other = world.session(&ada).await;
        step_up(world, &ada_session, &ada).await;
        let before = world.platform_audit().await.len();
        let removed = world.call("DELETE", &passkey_path(&stored.id), Some(&ada_session), None).await;
        assert_eq!((removed.status, removed.body.len()), (204, 0));
        assert_eq!(world.call("GET", SESSION, Some(&ada_other), None).await.status, 401);
        assert_eq!(world.call("GET", SESSION, Some(&ada_session), None).await.status, 200);
        assert!(read_factors(world, &ada_session).await.passkeys.is_empty());

        let entries = entries_since(world, before).await;
        assert_eq!(actions(&entries), ["operator.passkey_remove"]);
        assert_eq!(entry_text(&entries[0], "passkey"), Some(stored.id.as_str()));
        assert_eq!(entry_text(&entries[0], "algorithm"), Some("ES256"));
        assert_eq!(entry_bool(&entries[0], "backup_eligible"), Some(false));
        assert_eq!(entry_int(&entries[0], "sessions_ended"), Some(1));

        // Removing the same passkey again is 404 and writes nothing.
        let before_again = world.platform_audit().await.len();
        assert_eq!(
            refusal(&world.call("DELETE", &passkey_path(&stored.id), Some(&ada_session), None).await),
            (404, "not_found".to_owned())
        );
        assert!(entries_since(world, before_again).await.is_empty());

        // Passkey-only operator: cannot remove their only passkey (409), even with an unconfirmed second
        // passkey, a password without TOTP, or a pending TOTP seed; CAN remove it once TOTP is confirmed!
        let (dan_id, dan_session) = operator_without_password(world, "dan").await;
        let mut dan_key1 = Authenticator::new("dan-1");
        let (pk1, ceremony) = register_passkey(world, &dan_session, None, &mut dan_key1, "Dan 1").await;
        let dan_other = direct_session(world, &dan_id).await;

        assert_eq!(
            refusal(&world.call("DELETE", &passkey_path(&pk1.id), Some(&dan_session), None).await),
            (409, "conflict".to_owned()),
            "last usable method"
        );
        assert_eq!(world.call("GET", SESSION, Some(&dan_other), None).await.status, 200);

        // An unconfirmed candidate passkey does not count as a usable method (OA-1, OA-68).
        let dan_both = cookies(&dan_session, &ceremony);
        let opt = world.call("POST", PASSKEY_OPTIONS, Some(&dan_both), Some("{}")).await;
        let mut dan_key2 = Authenticator::new("dan-2");
        let reg2 = dan_key2.register(ORIGIN, &public_key_of(&opt.body), &Fault::default());
        assert_eq!(
            world
                .call(
                    "POST",
                    PASSKEYS,
                    Some(&dan_both),
                    Some(
                        &json!({ "ceremony_id": id_of(&opt.body), "label": "Pending", "credential": reg2 }).to_string()
                    ),
                )
                .await
                .status,
            200
        );
        assert_eq!(
            refusal(&world.call("DELETE", &passkey_path(&pk1.id), Some(&dan_session), None).await),
            (409, "conflict".to_owned()),
            "unconfirmed candidate is not usable"
        );

        // Password alone (without confirmed TOTP) is not usable either (OA-1).
        assert_eq!(
            world
                .call(
                    "PUT",
                    PASSWORD,
                    Some(&dan_session),
                    Some(&json!({ "new_password": "dan long password" }).to_string())
                )
                .await
                .status,
            204
        );
        assert_eq!(
            refusal(&world.call("DELETE", &passkey_path(&pk1.id), Some(&dan_session), None).await),
            (409, "conflict".to_owned()),
            "password without TOTP is not usable"
        );

        // Pending TOTP seed is not usable until confirmed (OA-1, OA-39).
        let begin_totp = world.call("POST", TOTP, Some(&dan_both), Some("{}")).await;
        assert_eq!(begin_totp.status, 200);
        let pending: PendingTotp = serde_json::from_slice(&begin_totp.body).expect("PendingTotp");
        assert_eq!(
            refusal(&world.call("DELETE", &passkey_path(&pk1.id), Some(&dan_session), None).await),
            (409, "conflict".to_owned()),
            "pending TOTP is not usable"
        );

        // Once the TOTP seed IS confirmed, password+TOTP is usable and the passkey can be removed!
        let seed = seed_of(&pending.totp_secret);
        let code = seed.code_text_at(TotpSeed::step_at(world.now_ms()));
        let confirm_totp = world
            .call(
                "PUT",
                TOTP,
                Some(&dan_both),
                Some(&json!({ "ceremony_id": pending.ceremony_id, "totp": code }).to_string()),
            )
            .await;
        assert_eq!(confirm_totp.status, 204, "{}", confirm_totp.text());
        assert_eq!(world.call("DELETE", &passkey_path(&pk1.id), Some(&dan_session), None).await.status, 204);
        let final_factors = read_factors(world, &dan_session).await;
        assert!(final_factors.password && final_factors.totp && final_factors.passkeys.is_empty());

        owned.stop().await;
    });
}

#[test]
fn oa_89_concurrent_removals_of_the_last_two_passkeys_keep_one() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let (eve_id, session) = operator_without_password(world, "eve").await;

        // Same-session race across four rounds: exactly one succeeds (204) and the other gets 409 conflict.
        let mut ceremony: Option<String> = None;
        for round in 0..4_u32 {
            while read_factors(world, &session).await.passkeys.len() < 2 {
                let mut auth = Authenticator::new(&format!(
                    "eve-same-{round}-{}",
                    read_factors(world, &session).await.passkeys.len()
                ));
                let (_, c) = register_passkey(world, &session, ceremony.as_deref(), &mut auth, "Key").await;
                ceremony = Some(c);
            }
            let have = read_factors(world, &session).await.passkeys;
            assert_eq!(have.len(), 2);
            let before = world.platform_audit().await.len();
            let a = flight(world, "DELETE", &passkey_path(&have[0].id), &session, None);
            let b = flight(world, "DELETE", &passkey_path(&have[1].id), &session, None);
            let mut statuses = [landed(a).await.status, landed(b).await.status];
            statuses.sort_unstable();
            assert_eq!(statuses, [204, 409], "round {round}");
            assert_eq!(read_factors(world, &session).await.passkeys.len(), 1);
            assert_eq!(actions(&entries_since(world, before).await), ["operator.passkey_remove"]);
        }

        // Two-session race: the winner revokes the loser's session, leaving one passkey and [204, 401].
        let mut auth = Authenticator::new("eve-two-sess");
        let (_, _) = register_passkey(world, &session, ceremony.as_deref(), &mut auth, "Key").await;
        let session_b = direct_session(world, &eve_id).await;
        let have = read_factors(world, &session).await.passkeys;
        assert_eq!(have.len(), 2);
        let a = flight(world, "DELETE", &passkey_path(&have[0].id), &session, None);
        let b = flight(world, "DELETE", &passkey_path(&have[1].id), &session_b, None);
        let mut statuses = [landed(a).await.status, landed(b).await.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [204, 401]);
        let live =
            if world.call("GET", SESSION, Some(&session), None).await.status == 200 { &session } else { &session_b };
        assert_eq!(read_factors(world, live).await.passkeys.len(), 1);

        owned.stop().await;
    });
}

#[test]
fn oa_89_two_confirmations_at_nine_passkeys_store_one_and_a_tenth_cannot_register_an_eleventh() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let session = world.session(&ada).await;
        let mut ceremony: Option<String> = None;

        // Register nine passkeys.
        for index in 0..9_u32 {
            let mut auth = Authenticator::new(&format!("ada-nine-{index}"));
            let (_, c) =
                register_passkey(world, &session, ceremony.as_deref(), &mut auth, &format!("Key {index}")).await;
            ceremony = Some(c);
        }
        assert_eq!(read_factors(world, &session).await.passkeys.len(), 9);
        let both = cookies(&session, ceremony.as_deref().expect("ceremony"));

        // Race two confirmations at nine passkeys across three rounds (removing the 10th between rounds).
        async fn prepare_confirm(world: &World, both: &str, auth: &mut Authenticator, label: &str) -> String {
            let s1 = world.call("POST", PASSKEY_OPTIONS, Some(both), Some("{}")).await;
            assert_eq!(s1.status, 200);
            let reg = auth.register(ORIGIN, &public_key_of(&s1.body), &Fault::default());
            let s2 = world
                .call(
                    "POST",
                    PASSKEYS,
                    Some(both),
                    Some(&json!({ "ceremony_id": id_of(&s1.body), "label": label, "credential": reg }).to_string()),
                )
                .await;
            assert_eq!(s2.status, 200);
            let cid = id_of(&s2.body);
            let cred = auth.assert(ORIGIN, &public_key_of(&s2.body), &Fault::default());
            json!({ "ceremony_id": cid, "credential": cred }).to_string()
        }
        for round in 0..3_u32 {
            let mut auth_a = Authenticator::new(&format!("ada-race-{round}-a"));
            let mut auth_b = Authenticator::new(&format!("ada-race-{round}-b"));
            let body_a = prepare_confirm(world, &both, &mut auth_a, "Tenth A").await;
            let body_b = prepare_confirm(world, &both, &mut auth_b, "Tenth B").await;

            // Hold both confirmations at their body's last byte, then release together.
            let req_a = operator_request("POST", PASSKEY_CONFIRM, Some(&both), Some(&body_a));
            let req_b = operator_request("POST", PASSKEY_CONFIRM, Some(&both), Some(&body_b));
            let held = hold(world.server.address(Listener::Operator), &[req_a, req_b]).await;
            until("both confirmations held", || bodies_arriving(world) == 2).await;

            let before = world.platform_audit().await.len();
            let replies = held.release().await;
            let mut statuses = [replies[0].status, replies[1].status];
            statuses.sort_unstable();
            assert_eq!(statuses, [201, 409], "round {round}");
            assert_eq!(read_factors(world, &session).await.passkeys.len(), 10);
            assert_eq!(actions(&entries_since(world, before).await), ["operator.passkey_add"]);

            if round < 2 {
                let tenth = read_factors(world, &session).await.passkeys.pop().expect("tenth");
                assert_eq!(world.call("DELETE", &passkey_path(&tenth.id), Some(&session), None).await.status, 204);
                assert_eq!(read_factors(world, &session).await.passkeys.len(), 9);
            }
        }

        // At 10 passkeys, attempting to register an 11th is refused with 409 conflict at step 2 (OA-67, OA-69).
        let before = world.platform_audit().await.len();
        let s1 = world.call("POST", PASSKEY_OPTIONS, Some(&both), Some("{}")).await;
        assert_eq!(s1.status, 200);
        let mut eleventh = Authenticator::new("ada-eleventh");
        let reg = eleventh.register(ORIGIN, &public_key_of(&s1.body), &Fault::default());
        let s2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&both),
                Some(&json!({ "ceremony_id": id_of(&s1.body), "label": "Eleventh", "credential": reg }).to_string()),
            )
            .await;
        assert_eq!(refusal(&s2), (409, "conflict".to_owned()));
        assert!(entries_since(world, before).await.is_empty());

        owned.stop().await;
    });
}

#[test]
fn oa_39_replacing_totp_seed_keeps_the_old_until_confirmed_rejects_wrong_code_without_entry_or_limit_and_refuses_without_password()
 {
    ownrmm_db::testing::run(async {
        // Low step-up limit (2) to prove wrong codes for a pending seed do NOT count against step-up (OA-39).
        let bounds = Bounds { step_up_attempts: Rule { limit: 2, window_ms: 5 * MINUTE }, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;

        // OA-39: operator with no password gets 409 conflict and no seed.
        let (_nopw_id, nopw_session) = operator_without_password(world, "nopw").await;
        let before_nopw = world.platform_audit().await.len();
        assert_eq!(
            refusal(&world.call("POST", TOTP, Some(&nopw_session), Some("{}")).await),
            (409, "conflict".to_owned())
        );
        assert!(entries_since(world, before_nopw).await.is_empty());

        let ada = world.operator("ada", false).await;
        let other = world.session(&ada).await;
        let session = world.session(&ada).await;

        // Begin TOTP replacement: returns a pending seed once and sets the ceremony cookie.
        let begin = world.call("POST", TOTP, Some(&session), Some("{}")).await;
        assert_eq!(begin.status, 200, "{}", begin.text());
        let ceremony = ceremony_cookie_of(&begin);
        let both = cookies(&session, &ceremony);
        let pending: PendingTotp = serde_json::from_slice(&begin.body).expect("PendingTotp");
        let pending_seed = seed_of(&pending.totp_secret);

        // Abandoned / pending: pending seed signs nobody in and proves no step-up; old seed still works!
        let pending_code = pending_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
        assert_eq!(
            refusal(
                &world
                    .call("POST", SESSION, None, Some(&World::sign_in_body(&ada, &ada.password, &pending_code)))
                    .await
            ),
            (401, "sign_in_failed".to_owned())
        );
        let old_sign_in = world.sign_in(&ada).await;
        assert_eq!(old_sign_in.status, 200, "old seed still signs in");
        let extra_session = cookie_of(&old_sign_in);

        // Missing cookie, wrong browser, wrong session -> 403 step_up_failed, does NOT consume ceremony.
        let right_code = pending_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
        let confirm_body = json!({ "ceremony_id": pending.ceremony_id, "totp": right_code }).to_string();
        assert_eq!(
            refusal(&world.call("PUT", TOTP, Some(&session), Some(&confirm_body)).await),
            (403, "step_up_failed".to_owned())
        );
        assert_eq!(
            refusal(&world.call("PUT", TOTP, Some(&cookies(&other, &ceremony)), Some(&confirm_body)).await),
            (403, "step_up_failed".to_owned())
        );

        // Wrong codes (3 times, over the step-up limit of 2): each returns 403 step_up_failed, consumes its
        // ceremony, writes NO audit entry, ends NO other sessions, and does NOT count against step-up limit!
        let before_wrong = world.platform_audit().await.len();
        for i in 0..3_u32 {
            let b = world.call("POST", TOTP, Some(&both), Some("{}")).await;
            assert_eq!(b.status, 200);
            let p: PendingTotp = serde_json::from_slice(&b.body).expect("PendingTotp");
            let s = seed_of(&p.totp_secret);
            let good = s.code_text_at(TotpSeed::step_at(world.now_ms()));
            let wrong = if good == "000000" { "111111" } else { "000000" };
            let r = world
                .call(
                    "PUT",
                    TOTP,
                    Some(&both),
                    Some(&json!({ "ceremony_id": p.ceremony_id, "totp": wrong }).to_string()),
                )
                .await;
            assert_eq!(refusal(&r), (403, "step_up_failed".to_owned()), "wrong attempt {i}");
            // Ceremony is consumed: sending the right code now also fails.
            let retry = world
                .call(
                    "PUT",
                    TOTP,
                    Some(&both),
                    Some(&json!({ "ceremony_id": p.ceremony_id, "totp": good }).to_string()),
                )
                .await;
            assert_eq!(refusal(&retry), (403, "step_up_failed".to_owned()), "consumed attempt {i}");
        }
        assert!(entries_since(world, before_wrong).await.is_empty(), "wrong pending codes write no audit entry");
        assert_eq!(world.call("GET", SESSION, Some(&other), None).await.status, 200);

        // Step-up with the old seed still succeeds (NOT 429 rate_limited!).
        step_up(world, &session, &ada).await;

        // Expiry at exact `expires_ms` with stopped wall clock (OA-13).
        let _ = world.wall().stop();
        let b_exp = world.call("POST", TOTP, Some(&both), Some("{}")).await;
        assert_eq!(b_exp.status, 200);
        let p_exp: PendingTotp = serde_json::from_slice(&b_exp.body).expect("PendingTotp");
        let s_exp = seed_of(&p_exp.totp_secret);
        world.wall().advance_ms(CEREMONY_LIFE - 30_000);
        step_up(world, &session, &ada).await;
        // Now wall == p_exp.expires_ms.
        let exp_code = s_exp.code_text_at(TotpSeed::step_at(world.now_ms()));
        assert_eq!(
            refusal(
                &world
                    .call(
                        "PUT",
                        TOTP,
                        Some(&both),
                        Some(&json!({ "ceremony_id": p_exp.ceremony_id, "totp": exp_code }).to_string())
                    )
                    .await
            ),
            (403, "step_up_failed".to_owned()),
            "expired pending seed refused"
        );

        // Now confirm a replacement seed with the right code!
        let b_ok = world.call("POST", TOTP, Some(&both), Some("{}")).await;
        assert_eq!(b_ok.status, 200);
        let p_ok: PendingTotp = serde_json::from_slice(&b_ok.body).expect("PendingTotp");
        let new_seed = seed_of(&p_ok.totp_secret);
        let confirm_code = new_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
        let before_confirm = world.platform_audit().await.len();
        let confirmed = world
            .call(
                "PUT",
                TOTP,
                Some(&both),
                Some(&json!({ "ceremony_id": p_ok.ceremony_id, "totp": confirm_code }).to_string()),
            )
            .await;
        assert_eq!((confirmed.status, confirmed.body.len()), (204, 0));

        // Other sessions ended (both `other` and `extra_session`), acting session stays live!
        assert_eq!(world.call("GET", SESSION, Some(&session), None).await.status, 200);
        assert_eq!(world.call("GET", SESSION, Some(&other), None).await.status, 401);
        assert_eq!(world.call("GET", SESSION, Some(&extra_session), None).await.status, 401);

        // One `operator.totp_replace` entry with `sessions_ended = 2`, and neither seed leaked.
        let entries = entries_since(world, before_confirm).await;
        assert_eq!(actions(&entries), ["operator.totp_replace"]);
        assert_eq!(entry_int(&entries[0], "sessions_ended"), Some(2));
        let audit_text = format!("{entries:?}");
        assert!(!audit_text.contains(&p_ok.totp_secret) && !audit_text.contains(&ada.seed.base32()));
        for line in world.server.log.lines() {
            assert!(!line.contains(&p_ok.totp_secret) && !line.contains(&ada.seed.base32()), "seed in log: {line}");
        }

        // OA-39: the confirming code's time step is recorded as `last_step`, so that same code signs nobody in.
        assert_eq!(
            refusal(
                &world
                    .call("POST", SESSION, None, Some(&World::sign_in_body(&ada, &ada.password, &confirm_code)))
                    .await
            ),
            (401, "sign_in_failed".to_owned()),
            "confirming code cannot be reused"
        );
        // After advancing one step, the NEW seed signs in and the OLD seed fails.
        world.wall().advance_ms(30_000);
        let old_next = ada.seed.code_text_at(TotpSeed::step_at(world.now_ms()));
        assert_eq!(
            refusal(
                &world.call("POST", SESSION, None, Some(&World::sign_in_body(&ada, &ada.password, &old_next))).await
            ),
            (401, "sign_in_failed".to_owned()),
            "old seed no longer works"
        );
        let new_next = new_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
        assert_eq!(
            world.call("POST", SESSION, None, Some(&World::sign_in_body(&ada, &ada.password, &new_next))).await.status,
            200,
            "new seed signs in"
        );

        owned.stop().await;
    });
}

#[test]
fn oa_89_a_factor_change_held_past_step_up_or_ceremony_expiry_commits_nothing() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let other = world.session(&ada).await;
        let session = world.session(&ada).await;

        // 1. Confirmation held at body past the 5-minute step-up window -> 403 step_up_required, ceremony NOT
        // consumed, passkey NOT stored, other session NOT ended (OA-14, OA-89, MT-95).
        let s1 = world.call("POST", PASSKEY_OPTIONS, Some(&session), Some("{}")).await;
        assert_eq!(s1.status, 200);
        let ceremony = ceremony_cookie_of(&s1);
        let both = cookies(&session, &ceremony);
        let mut auth = Authenticator::new("ada-held-stepup");
        let reg = auth.register(ORIGIN, &public_key_of(&s1.body), &Fault::default());
        let s2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&both),
                Some(&json!({ "ceremony_id": id_of(&s1.body), "label": "Held", "credential": reg }).to_string()),
            )
            .await;
        assert_eq!(s2.status, 200);
        let confirm_id = id_of(&s2.body);
        let assert_cred = auth.assert(ORIGIN, &public_key_of(&s2.body), &Fault::default());
        let confirm_body = json!({ "ceremony_id": confirm_id, "credential": assert_cred }).to_string();

        let held = hold(
            world.server.address(Listener::Operator),
            &[operator_request("POST", PASSKEY_CONFIRM, Some(&both), Some(&confirm_body))],
        )
        .await;
        until("body held", || bodies_arriving(world) == 1).await;
        world.wall().advance_ms(PROOF);
        let held_reply = held.release().await.remove(0);
        assert_eq!(refusal(&held_reply), refused(403, "step_up_required"));
        assert!(read_factors(world, &session).await.passkeys.is_empty());
        assert_eq!(world.call("GET", SESSION, Some(&other), None).await.status, 200);

        // After stepping up again, the same `confirm_id` STILL succeeds because it was not consumed!
        step_up(world, &session, &ada).await;
        let replay = world.call("POST", PASSKEY_CONFIRM, Some(&both), Some(&confirm_body)).await;
        assert_eq!(replay.status, 201, "unconsumed ceremony still works after fresh step-up: {}", replay.text());
        assert_eq!(read_factors(world, &session).await.passkeys.len(), 1);

        // 2. Confirmation held at the platform audit chain head past ceremony expiry while step-up is STILL
        // fresh -> 400 passkey_refused, passkey NOT stored, other session NOT ended (OA-13, OA-77).
        let other2 = world.session(&ada).await;
        step_up(world, &session, &ada).await;
        let _ = world.wall().stop();
        let h1 = world.call("POST", PASSKEY_OPTIONS, Some(&both), Some("{}")).await;
        assert_eq!(h1.status, 200);
        let mut head_auth = Authenticator::new("ada-head-expiry");
        let h_reg = head_auth.register(ORIGIN, &public_key_of(&h1.body), &Fault::default());
        let h2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&both),
                Some(&json!({ "ceremony_id": id_of(&h1.body), "label": "Head", "credential": h_reg }).to_string()),
            )
            .await;
        assert_eq!(h2.status, 200);
        let head_confirm_id = id_of(&h2.body);
        let head_assert = head_auth.assert(ORIGIN, &public_key_of(&h2.body), &Fault::default());
        let head_body = json!({ "ceremony_id": head_confirm_id, "credential": head_assert }).to_string();

        // Advance to 1 second before ceremony expiry, with a fresh step-up.
        world.wall().advance_ms(CEREMONY_LIFE - 31_000);
        step_up(world, &session, &ada).await;
        // Now wall == expires_ms - 1_000 (1s before ceremony expires, step-up is brand new).
        let mut head_lock = PlatformTx::begin(&world.db).await.expect("tx");
        head_lock.lock_audit_chain().await.expect("lock head");
        let waiting = flight(world, "POST", PASSKEY_CONFIRM, &both, Some(&head_body));
        until_waiting(&world.db, 1).await;
        // Move clock to exact `expires_ms` while it waits at the platform head.
        world.wall().advance_ms(1_000);
        drop(head_lock);
        assert_eq!(refusal(&landed(waiting).await), refused(400, "passkey_refused"));
        assert_eq!(read_factors(world, &session).await.passkeys.len(), 1, "head-expired passkey was not stored");
        assert_eq!(world.call("GET", SESSION, Some(&other2), None).await.status, 200, "other session was not ended");

        // 3. TOTP confirmation held at the platform audit chain head past ceremony expiry -> 403 step_up_failed,
        // old seed untouched, other session NOT ended.
        let _ = world.wall().stop();
        let t_begin = world.call("POST", TOTP, Some(&both), Some("{}")).await;
        assert_eq!(t_begin.status, 200);
        let t_pending: PendingTotp = serde_json::from_slice(&t_begin.body).expect("PendingTotp");
        let t_seed = seed_of(&t_pending.totp_secret);
        world.wall().advance_ms(CEREMONY_LIFE - 31_000);
        step_up(world, &session, &ada).await;
        let t_code = t_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
        let t_body = json!({ "ceremony_id": t_pending.ceremony_id, "totp": t_code }).to_string();

        let mut head_lock2 = PlatformTx::begin(&world.db).await.expect("tx");
        head_lock2.lock_audit_chain().await.expect("lock head");
        let t_waiting = flight(world, "PUT", TOTP, &both, Some(&t_body));
        until_waiting(&world.db, 1).await;
        world.wall().advance_ms(1_000);
        drop(head_lock2);
        assert_eq!(refusal(&landed(t_waiting).await), refused(403, "step_up_failed"));
        assert_eq!(world.call("GET", SESSION, Some(&other2), None).await.status, 200);
        assert_eq!(count_of(world, "operator.totp_replace").await, 0);

        // 4. OA-89: two concurrent finishes of the SAME passkey confirmation ceremony -> [201, 400], one
        // passkey stored and one `operator.passkey_add` entry.
        step_up(world, &session, &ada).await;
        let r1 = world.call("POST", PASSKEY_OPTIONS, Some(&both), Some("{}")).await;
        assert_eq!(r1.status, 200);
        let mut same_auth = Authenticator::new("ada-same-ceremony");
        let r_reg = same_auth.register(ORIGIN, &public_key_of(&r1.body), &Fault::default());
        let r2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&both),
                Some(&json!({ "ceremony_id": id_of(&r1.body), "label": "Race same", "credential": r_reg }).to_string()),
            )
            .await;
        assert_eq!(r2.status, 200);
        let same_assert = same_auth.assert(ORIGIN, &public_key_of(&r2.body), &Fault::default());
        let same_body = json!({ "ceremony_id": id_of(&r2.body), "credential": same_assert }).to_string();
        let req1 = operator_request("POST", PASSKEY_CONFIRM, Some(&both), Some(&same_body));
        let req2 = operator_request("POST", PASSKEY_CONFIRM, Some(&both), Some(&same_body));
        let held_same = hold(world.server.address(Listener::Operator), &[req1, req2]).await;
        until("two finishes of one passkey ceremony held", || bodies_arriving(world) == 2).await;
        let before_same = world.platform_audit().await.len();
        let same_replies = held_same.release().await;
        let mut same_statuses = [same_replies[0].status, same_replies[1].status];
        same_statuses.sort_unstable();
        assert_eq!(same_statuses, [201, 400]);
        assert_eq!(actions(&entries_since(world, before_same).await), ["operator.passkey_add"]);

        // 5. OA-89: two concurrent finishes of the SAME TOTP replacement ceremony -> [204, 403], one entry.
        let tb = world.call("POST", TOTP, Some(&both), Some("{}")).await;
        assert_eq!(tb.status, 200);
        let tp: PendingTotp = serde_json::from_slice(&tb.body).expect("PendingTotp");
        let ts = seed_of(&tp.totp_secret);
        let tc = ts.code_text_at(TotpSeed::step_at(world.now_ms()));
        let tbody = json!({ "ceremony_id": tp.ceremony_id, "totp": tc }).to_string();
        let treq1 = operator_request("PUT", TOTP, Some(&both), Some(&tbody));
        let treq2 = operator_request("PUT", TOTP, Some(&both), Some(&tbody));
        let held_totp = hold(world.server.address(Listener::Operator), &[treq1, treq2]).await;
        until("two finishes of one totp ceremony held", || bodies_arriving(world) == 2).await;
        let before_totp = world.platform_audit().await.len();
        let totp_replies = held_totp.release().await;
        let mut totp_statuses = [totp_replies[0].status, totp_replies[1].status];
        totp_statuses.sort_unstable();
        assert_eq!(totp_statuses, [204, 403]);
        assert_eq!(actions(&entries_since(world, before_totp).await), ["operator.totp_replace"]);

        owned.stop().await;
    });
}
