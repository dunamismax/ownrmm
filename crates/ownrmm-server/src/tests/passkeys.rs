//! Signing in and stepping up with passkeys (`docs/spec/operator-accounts.md`, OA-41 to OA-59, OA-70 to
//! OA-77, OA-83, OA-89, OA-90, OA-92; TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98), on real sockets with
//! the production roles.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::platform::{
    CeremonyBinding, CeremonyBounds, CeremonyCarries, CeremonyPurpose, NewCeremony, NewOperator, NewPasskey,
    NewSession, OperatorChange, PlatformTx,
};
use ownrmm_proto::api::{AccountFactors, PASSKEY_REQUEST_BYTES, PasskeyInfo, SessionInfo};
use ownrmm_proto::audit::{AuditActor, StoredEntry};
use ownrmm_proto::encoding::{Id, b64_decode, b64_encode, sha256};
use serde_json::json;

use super::authenticator::{Authenticator, Fault};
use super::authority::{flight, landed, operator_request, refusal, until, until_waiting};
use super::client::{Payload, hold};
use super::world::{World, actions, cookie_of, detail_of};
use super::*;
use crate::ceremony::{Browser, COOKIE_NAME as CEREMONY_COOKIE};
use crate::entropy::{new_id, random_bytes};
use crate::room::Stage;
use crate::session::{COOKIE_NAME as SESSION_COOKIE, Token};

const SIGN_IN: &str = "/api/v1/session";
const SIGN_IN_PASSKEY_OPTIONS: &str = "/api/v1/session/passkey/options";
const SIGN_IN_PASSKEY: &str = "/api/v1/session/passkey";
const STEP_UP: &str = "/api/v1/session/step-up";
const STEP_UP_PASSKEY_OPTIONS: &str = "/api/v1/session/step-up/passkey/options";
const STEP_UP_PASSKEY: &str = "/api/v1/session/step-up/passkey";
const FACTORS: &str = "/api/v1/account/factors";
const PASSKEY_OPTIONS: &str = "/api/v1/account/passkeys/options";
const PASSKEYS: &str = "/api/v1/account/passkeys";
const PASSKEY_CONFIRM: &str = "/api/v1/account/passkeys/confirm";
const SETUP_PASSKEY_OPTIONS: &str = "/api/v1/setup/passkey/options";
const SETUP_PASSKEY: &str = "/api/v1/setup/passkey";
const SETUP_PASSKEY_CONFIRM: &str = "/api/v1/setup/passkey/confirm";

const MINUTE: u64 = 60_000;
const PROOF: u64 = 5 * MINUTE;
const CEREMONY_LIFE: u64 = 10 * MINUTE;

const FIXTURES: &str = include_str!("../../../ownrmm-proto/fixtures/webauthn/cases.json");

fn cookies(session: &str, ceremony: &str) -> String {
    format!("{session}; {ceremony}")
}

fn ceremony_cookie_of(reply: &Reply) -> String {
    let set = reply.header("set-cookie").expect("a set-cookie header");
    assert!(set.starts_with(&format!("{CEREMONY_COOKIE}=")), "expected ceremony cookie, got {set}");
    set.split(';').next().expect("name=value").to_owned()
}

fn id_of(body: &[u8]) -> Id {
    let parsed: serde_json::Value = serde_json::from_slice(body).expect("JSON");
    Id::parse(parsed["ceremony_id"].as_str().expect("ceremony_id")).expect("a UUID")
}

fn public_key_of(body: &[u8]) -> serde_json::Value {
    let parsed: serde_json::Value = serde_json::from_slice(body).expect("JSON");
    parsed["public_key"].clone()
}

fn session_info(reply: &Reply) -> SessionInfo {
    serde_json::from_slice(&reply.body).expect("a SessionInfo body")
}

fn verifications(world: &World) -> u64 {
    world.state().0.passkey_verifications.load(Ordering::Acquire)
}

fn bodies_arriving(world: &World) -> usize {
    world.state().room(Stage::Body, Listener::Operator).occupied()
}

async fn entries_since(world: &World, before: usize) -> Vec<StoredEntry> {
    world.platform_audit().await.into_iter().skip(before).collect()
}

async fn assert_audit_chains_intact(world: &World) {
    let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
    assert!(reports.iter().all(|report| report.problem.is_none()), "{reports:?}");
}

/// Registers a passkey on an existing signed-in session (three-request flow of OA-37/OA-68).
async fn register_passkey(
    world: &World,
    session: &str,
    auth: &mut Authenticator,
    label: &str,
) -> (PasskeyInfo, String) {
    let step1 = world.call("POST", PASSKEY_OPTIONS, Some(session), Some("{}")).await;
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

/// Creates a passkey-only operator through `POST /api/v1/operators` and completes setup with a passkey
/// (no password, no TOTP seed), returning `(operator_id, email)`.
async fn setup_passkey_only_operator(
    world: &World,
    admin_cookie: &str,
    email: &str,
    display_name: &str,
    is_super_admin: bool,
    auth: &mut Authenticator,
) -> Id {
    let create = world
        .call(
            "POST",
            "/api/v1/operators",
            Some(admin_cookie),
            Some(
                &json!({
                    "email": email,
                    "display_name": display_name,
                    "is_super_admin": is_super_admin,
                    "setup_lifetime_s": null
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(create.status, 201, "create operator: {}", create.text());
    let created: serde_json::Value = serde_json::from_slice(&create.body).expect("created");
    let operator_id = Id::parse(created["operator"]["id"].as_str().expect("id")).expect("uuid");
    let token = created["setup_token"].as_str().expect("setup_token");

    let step1 =
        world.call("POST", SETUP_PASSKEY_OPTIONS, None, Some(&json!({ "setup_token": token }).to_string())).await;
    assert_eq!(step1.status, 200, "setup options: {}", step1.text());
    let ceremony = ceremony_cookie_of(&step1);
    let reg_id = id_of(&step1.body);
    let reg_cred = auth.register(ORIGIN, &public_key_of(&step1.body), &Fault::default());

    let step2 = world
        .call(
            "POST",
            SETUP_PASSKEY,
            Some(&ceremony),
            Some(
                &json!({
                    "setup_token": token,
                    "ceremony_id": reg_id,
                    "label": "Setup passkey",
                    "credential": reg_cred
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(step2.status, 200, "setup register: {}", step2.text());
    let confirm_id = id_of(&step2.body);
    let assert_cred = auth.assert(ORIGIN, &public_key_of(&step2.body), &Fault::default());

    let step3 = world
        .call(
            "POST",
            SETUP_PASSKEY_CONFIRM,
            Some(&ceremony),
            Some(
                &json!({
                    "setup_token": token,
                    "ceremony_id": confirm_id,
                    "credential": assert_cred
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(step3.status, 204, "setup confirm: {}", step3.text());
    operator_id
}

/// Begins a `sign_in` ceremony and returns `(ceremony_id, public_key, ceremony_cookie, reply)`.
async fn begin_sign_in(world: &World, cookie: Option<&str>) -> (Id, serde_json::Value, String, Reply) {
    let reply = world.call("POST", SIGN_IN_PASSKEY_OPTIONS, cookie, Some("{}")).await;
    assert_eq!(reply.status, 200, "sign-in options: {}", reply.text());
    let ceremony = ceremony_cookie_of(&reply);
    let id = id_of(&reply.body);
    let public_key = public_key_of(&reply.body);
    (id, public_key, ceremony, reply)
}

/// Begins a `step_up` ceremony for `session` and returns `(ceremony_id, public_key, ceremony_cookie, reply)`.
async fn begin_step_up(
    world: &World,
    session: &str,
    existing_ceremony: Option<&str>,
) -> (Id, serde_json::Value, String, Reply) {
    let cookie = match existing_ceremony {
        Some(ceremony) => cookies(session, ceremony),
        None => session.to_owned(),
    };
    let reply = world.call("POST", STEP_UP_PASSKEY_OPTIONS, Some(&cookie), Some("{}")).await;
    assert_eq!(reply.status, 200, "step-up options: {}", reply.text());
    let ceremony = ceremony_cookie_of(&reply);
    let id = id_of(&reply.body);
    let public_key = public_key_of(&reply.body);
    (id, public_key, ceremony, reply)
}

async fn send_from(world: &World, client_ip: &str, path: &str, cookie: Option<&str>, body: &str) -> Reply {
    let built = World::build("POST", path, cookie, Some(body)).mark(OPERATOR_MARK).from(client_ip);
    world.server.send(Listener::Operator, &built).await
}

#[test]
fn oa_41_a_passkey_signs_in_by_itself_grants_fresh_step_up_and_ignores_any_existing_session() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let admin_cookie = world.session(&admin).await;

        // A passkey-only operator (no password, no TOTP seed) created and set up through the real API.
        let mut grace_key = Authenticator::new("grace-key");
        let grace_id =
            setup_passkey_only_operator(world, &admin_cookie, "grace@example.test", "Grace", true, &mut grace_key)
                .await;

        // Begin a sign-in ceremony: verify options shape (OA-41) and ceremony cookie (OA-17).
        let (ceremony_id, options, ceremony_cookie, opt_reply) = begin_sign_in(world, None).await;
        assert_baseline_headers(&opt_reply);
        assert_eq!(options["rpId"], "rmm.example.test");
        assert_eq!(options["timeout"], 300_000);
        assert_eq!(options["userVerification"], "required");
        assert_eq!(options["allowCredentials"], json!([]));
        assert!(options.get("extensions").is_none());
        let set_ceremony = opt_reply.header("set-cookie").expect("ceremony cookie");
        assert!(set_ceremony.ends_with("; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Strict"));

        // Beginning a second ceremony from the same browser keeps the ceremony cookie value (OA-17).
        let (_, _, same_cookie, _) = begin_sign_in(world, Some(&ceremony_cookie)).await;
        assert_eq!(same_cookie, ceremony_cookie);

        // Sign in with the passkey alone (OA-41, Q-44).
        let audit_before = world.platform_audit().await.len();
        let ver_before = verifications(world);
        let started = world.now_ms();
        let cred = grace_key.assert(ORIGIN, &options, &Fault::default());
        let body = json!({ "ceremony_id": ceremony_id, "credential": cred }).to_string();
        let reply = world.call("POST", SIGN_IN_PASSKEY, Some(&ceremony_cookie), Some(&body)).await;
        assert_eq!(reply.status, 200, "passkey sign-in: {}", reply.text());
        assert_baseline_headers(&reply);
        assert_eq!(verifications(world) - ver_before, 1);

        // Same session cookie attributes and SessionInfo shape as password sign-in.
        let set_cookie = reply.header("set-cookie").expect("a session cookie");
        let token_text = set_cookie.strip_prefix(&format!("{SESSION_COOKIE}=")).expect("session cookie name");
        let (token_text, attributes) = token_text.split_once("; ").expect("attributes");
        assert_eq!(attributes, "Path=/; Max-Age=43200; Secure; HttpOnly; SameSite=Lax");
        assert!(!reply.text().contains(token_text));
        let info = session_info(&reply);
        assert_eq!((info.operator.id.clone(), info.operator.email.as_str()), (grace_id.clone(), "grace@example.test"));
        assert!(info.operator.is_super_admin);
        assert!(info.expires_ms >= started + 43_200_000 && info.expires_ms < started + 43_300_000);
        // Q-44: a verified local WebAuthn sign-in is a fresh proof of a second factor.
        let until_ms = info.step_up_until_ms.expect("fresh step-up from passkey sign-in");
        assert_eq!(until_ms + 43_200_000 - 300_000, info.expires_ms);

        // The session cookie works immediately for GET /api/v1/session and a high-risk action that demands
        // step-up (`POST /api/v1/operators`, OA-70 / MT-71).
        let grace_session = cookie_of(&reply);
        let whoami = world.call("GET", SIGN_IN, Some(&grace_session), None).await;
        assert_eq!(whoami.status, 200);
        assert_eq!(session_info(&whoami), info);
        let created_op = world
            .call(
                "POST",
                "/api/v1/operators",
                Some(&grace_session),
                Some(
                    &json!({
                        "email": "peer@example.test",
                        "display_name": "Peer",
                        "is_super_admin": false,
                        "setup_lifetime_s": null
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(created_op.status, 201, "high-risk action with passkey sign-in proof: {}", created_op.text());

        // Check `GET /api/v1/account/factors`: no password, no TOTP, one passkey with updated `last_used_ms` (OA-59).
        let factors_reply = world.call("GET", FACTORS, Some(&grace_session), None).await;
        assert_eq!(factors_reply.status, 200);
        let factors: AccountFactors = serde_json::from_slice(&factors_reply.body).expect("factors");
        assert!(!factors.password && !factors.totp && factors.passkeys.len() == 1);
        let passkey_id = factors.passkeys[0].id.clone();
        assert!(factors.passkeys[0].last_used_ms.expect("last_used_ms") >= started);

        // Audit entry: `operator.sign_in`, actor = Grace, method = "passkey", session & passkey identifiers (OA-75).
        let added = entries_since(world, audit_before).await;
        let sign_in_entry = &added[0];
        assert_eq!(sign_in_entry.entry.action, "operator.sign_in");
        assert_eq!(sign_in_entry.entry.actor, AuditActor::Operator(grace_id.clone()));
        assert_eq!(sign_in_entry.entry.target, Some(("operator".to_owned(), Some(grace_id.clone()))));
        assert_eq!(detail_of(sign_in_entry, "method"), Some("passkey"));
        assert_eq!(detail_of(sign_in_entry, "passkey"), Some(passkey_id.as_str()));
        let session_id_logged = detail_of(sign_in_entry, "session").expect("session id");
        let token = Token::parse(token_text).expect("valid session token");
        let stored_session =
            ownrmm_db::platform::session_by_token(&world.db, &token.sha256()).await.expect("lookup").expect("session");
        assert_eq!(stored_session.id.as_str(), session_id_logged);

        // OA-41: neither sign-in route reads a session cookie. Sending an active (or bogus) session cookie
        // alongside the ceremony cookie still signs in cleanly and does not renew the other session.
        let before_admin_seen = ownrmm_db::platform::session_by_token(
            &world.db,
            &Token::parse(admin_cookie.split_once('=').expect("=").1).expect("tok").sha256(),
        )
        .await
        .expect("lookup")
        .expect("admin session")
        .last_seen_ms;
        world.wall().advance_ms(2 * MINUTE);
        let (c2, opt2, cc2, _) = begin_sign_in(world, Some(&admin_cookie)).await;
        let cred2 = grace_key.assert(ORIGIN, &opt2, &Fault::default());
        let with_other_session = cookies(&admin_cookie, &cc2);
        let r2 = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&with_other_session),
                Some(&json!({ "ceremony_id": c2, "credential": cred2 }).to_string()),
            )
            .await;
        assert_eq!(r2.status, 200, "sign-in with existing session cookie: {}", r2.text());
        let after_admin_seen = ownrmm_db::platform::session_by_token(
            &world.db,
            &Token::parse(admin_cookie.split_once('=').expect("=").1).expect("tok").sha256(),
        )
        .await
        .expect("lookup")
        .expect("admin session")
        .last_seen_ms;
        assert_eq!(after_admin_seen, before_admin_seen, "sign-in routes must not read or renew any session");

        // TM-27: unsafe methods require exact operator origin.
        for path in [SIGN_IN_PASSKEY_OPTIONS, SIGN_IN_PASSKEY] {
            let no_origin = request("POST", path).payload(Payload::Sized(b"{}".to_vec()));
            let reply = world.server.via_proxy(Listener::Operator, no_origin).await;
            assert_eq!(refusal(&reply), (403, "origin_refused".to_owned()), "{path} without origin");
            let wrong_origin =
                request("POST", path).origin("https://evil.example.test").payload(Payload::Sized(b"{}".to_vec()));
            let reply = world.server.via_proxy(Listener::Operator, wrong_origin).await;
            assert_eq!(refusal(&reply), (403, "origin_refused".to_owned()), "{path} wrong origin");
        }

        // OA-73: body larger than PASSKEY_REQUEST_BYTES (16 KiB) is 413 too_large; malformed outer JSON is
        // 400 bad_request, consumes nothing, computes 0 verifications and writes 0 audit entries (OA-46).
        let (c3, opt3, cc3, _) = begin_sign_in(world, None).await;
        let big = format!(r#"{{"ceremony_id":"{c3}","credential":{{"pad":"{}"}}}}"#, "a".repeat(PASSKEY_REQUEST_BYTES));
        assert!(big.len() > PASSKEY_REQUEST_BYTES);
        let too_big = world.call("POST", SIGN_IN_PASSKEY, Some(&cc3), Some(&big)).await;
        assert_eq!(refusal(&too_big), (413, "too_large".to_owned()));
        let ver_before = verifications(world);
        let audit_before = world.platform_audit().await.len();
        for bad in [
            "{}",
            &json!({ "ceremony_id": c3, "credential": "not-an-object" }).to_string(),
            &json!({ "ceremony_id": c3, "credential": {}, "extra": 1 }).to_string(),
        ] {
            let reply = world.call("POST", SIGN_IN_PASSKEY, Some(&cc3), Some(bad)).await;
            assert_eq!(refusal(&reply), (400, "bad_request".to_owned()), "{bad}");
        }
        assert_eq!(verifications(world), ver_before, "400 bad_request verifies nothing");
        assert_eq!(world.platform_audit().await.len(), audit_before, "400 bad_request audits nothing");
        // Ceremony c3 was NOT consumed by the 400s and still signs in.
        let cred3 = grace_key.assert(ORIGIN, &opt3, &Fault::default());
        let ok3 = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc3),
                Some(&json!({ "ceremony_id": c3, "credential": cred3 }).to_string()),
            )
            .await;
        assert_eq!(ok3.status, 200, "ceremony survived 400 bad_request: {}", ok3.text());

        // TM-34 / OA-75: no session token, credential id, public key, or email leaks into logs or audit chain.
        let audit = world.platform_audit().await;
        let logged = world.server.log.lines().join("\n");
        let audited = format!("{audit:?}");
        for secret in [token_text, &b64_encode(grace_key.credential_id()), OPERATOR_MARK, CLIENT] {
            assert!(!logged.contains(secret), "log leaked {secret}");
            assert!(!audited.contains(secret), "audit leaked {secret}");
        }
        assert!(!logged.contains("example.test"), "log leaked email domain");
        assert!(!audited.contains("example.test"), "audit leaked email domain");
        assert_audit_chains_intact(world).await;
        owned.stop().await;

        // OA-3: an operator origin whose host is an IP address has no valid RP ID -> all four routes answer 404.
        let Some(ip_owned) = World::start_at_origin(roomy_bounds(), "http://127.0.0.1:4197").await else { return };
        let ip_world = &ip_owned;
        let ip_admin = ip_world.operator("ipadmin", true).await;
        let ip_code = ip_world.next_code(&ip_admin);
        let ip_login_body = World::sign_in_body(&ip_admin, &ip_admin.password, &ip_code);
        let ip_login_req = request("POST", SIGN_IN)
            .origin("http://127.0.0.1:4197")
            .header("content-type", "application/json")
            .payload(Payload::Sized(ip_login_body.into_bytes()));
        let ip_login = ip_world.server.via_proxy(Listener::Operator, ip_login_req).await;
        assert_eq!(ip_login.status, 200);
        let ip_cookie = cookie_of(&ip_login);
        for (path, cookie) in [
            (SIGN_IN_PASSKEY_OPTIONS, None),
            (SIGN_IN_PASSKEY, None),
            (STEP_UP_PASSKEY_OPTIONS, Some(ip_cookie.as_str())),
            (STEP_UP_PASSKEY, Some(ip_cookie.as_str())),
        ] {
            let mut req = request("POST", path)
                .origin("http://127.0.0.1:4197")
                .header("content-type", "application/json")
                .payload(Payload::Sized(b"{}".to_vec()));
            if let Some(cookie) = cookie {
                req = req.header("cookie", cookie);
            }
            let reply = ip_world.server.via_proxy(Listener::Operator, req).await;
            assert_eq!(refusal(&reply), (404, "not_found".to_owned()), "{path} on IP origin");
        }
        ip_owned.stop().await;
    });
}

#[test]
fn oa_42_oa_90_every_failed_passkey_sign_in_answers_the_same_bytes_as_password_sign_in_after_one_verification() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let bob = world.operator("bob", false).await;
        let gone = world.operator("gone", false).await;

        let ada_session = world.session(&ada).await;
        let bob_session = world.session(&bob).await;
        let gone_session = world.session(&gone).await;

        let mut ada_key = Authenticator::new("ada-key");
        let mut bob_key = Authenticator::new("bob-key");
        let mut gone_key = Authenticator::new("gone-key");
        let mut unregistered_key = Authenticator::new("unregistered-key");
        register_passkey(world, &ada_session, &mut ada_key, "Ada").await;
        register_passkey(world, &bob_session, &mut bob_key, "Bob").await;
        register_passkey(world, &gone_session, &mut gone_key, "Gone").await;

        // Disable `gone`.
        let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
        assert!(tx.disable_operator(&gone.id, world.now_ms()).await.expect("disable"));
        tx.commit().await.expect("commit");

        // Reference failure from password sign-in (`POST /api/v1/session`).
        let password_refusal =
            world.call("POST", SIGN_IN, None, Some(&World::sign_in_body(&ada, "ada: wrong password", "123456"))).await;
        assert_eq!(password_refusal.status, 401);
        // Move past the second boundary so `client::same_answer` proves header+body identity across seconds.
        client::second_after(password_refusal.date().expect("date")).await;

        // Helper: send one passkey sign-in attempt and check exact byte equality, 1 verification, and exact audit.
        let check_failure = |label: &'static str,
                             reply: Reply,
                             ver_delta: u64,
                             audit: &[StoredEntry],
                             expected_reason: &'static str,
                             expected_target: Option<Id>| {
            assert_eq!(reply.status, 401, "{label}: {}", reply.text());
            assert_eq!(client::same_answer(&reply, &password_refusal), Ok(()), "{label}: must match password failure");
            assert_eq!(ver_delta, 1, "{label}: must compute exactly one verification");
            assert_eq!(audit.len(), 1, "{label}: exactly one audit entry");
            let entry = &audit[0];
            assert_eq!(entry.entry.action, "operator.sign_in_failed", "{label}");
            assert_eq!(entry.entry.actor, AuditActor::System, "{label}");
            assert_eq!(entry.entry.target, Some(("operator".to_owned(), expected_target)), "{label}");
            assert_eq!(detail_of(entry, "method"), Some("passkey"), "{label}");
            assert_eq!(detail_of(entry, "reason"), Some(expected_reason), "{label}");
            assert_eq!(detail_of(entry, "client").map(str::len), Some(8), "{label}");
        };

        // 1. Unknown ceremony (`ceremony`, names nobody).
        let (c_id, opts, c_cookie, _) = begin_sign_in(world, None).await;
        let valid_cred = ada_key.assert(ORIGIN, &opts, &Fault::default());
        let before_v = verifications(world);
        let before_a = world.platform_audit().await.len();
        let reply = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&c_cookie),
                Some(&json!({ "ceremony_id": new_id().expect("id"), "credential": valid_cred }).to_string()),
            )
            .await;
        check_failure(
            "unknown ceremony",
            reply,
            verifications(world) - before_v,
            &entries_since(world, before_a).await,
            "ceremony",
            None,
        );

        // 2. Wrong browser cookie (`ceremony`, names nobody; real ceremony stays unconsumed!).
        let (_, _, other_browser_cookie, _) = begin_sign_in(world, None).await;
        let before_v = verifications(world);
        let before_a = world.platform_audit().await.len();
        let reply = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&other_browser_cookie),
                Some(&json!({ "ceremony_id": c_id, "credential": valid_cred }).to_string()),
            )
            .await;
        check_failure(
            "wrong browser",
            reply,
            verifications(world) - before_v,
            &entries_since(world, before_a).await,
            "ceremony",
            None,
        );
        // Real ceremony still succeeds!
        let ok = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&c_cookie),
                Some(&json!({ "ceremony_id": c_id, "credential": valid_cred }).to_string()),
            )
            .await;
        assert_eq!(ok.status, 200, "ceremony was not consumed by wrong browser");

        // 3. Consumed ceremony (`ceremony`, names nobody).
        let before_v = verifications(world);
        let before_a = world.platform_audit().await.len();
        let reply = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&c_cookie),
                Some(&json!({ "ceremony_id": c_id, "credential": valid_cred }).to_string()),
            )
            .await;
        check_failure(
            "consumed ceremony",
            reply,
            verifications(world) - before_v,
            &entries_since(world, before_a).await,
            "ceremony",
            None,
        );

        // 4. OA-46 encoding error inside `credential` (`encoding`, names nobody, ceremony IS consumed).
        let (c_enc, _, cc_enc, _) = begin_sign_in(world, None).await;
        let before_v = verifications(world);
        let before_a = world.platform_audit().await.len();
        let reply = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc_enc),
                Some(&json!({ "ceremony_id": c_enc, "credential": { "type": "public-key" } }).to_string()),
            )
            .await;
        check_failure(
            "oa-46 encoding",
            reply,
            verifications(world) - before_v,
            &entries_since(world, before_a).await,
            "encoding",
            None,
        );

        // 5. OA-47 encoding error in `clientDataJSON` (`encoding`, names Ada because OA-46 succeeded!).
        let (c_cd, opts_cd, cc_cd, _) = begin_sign_in(world, None).await;
        let mut bad_cd = ada_key.assert(ORIGIN, &opts_cd, &Fault::default());
        bad_cd["response"]["clientDataJSON"] = json!(b64_encode(b"{not-json"));
        let before_v = verifications(world);
        let before_a = world.platform_audit().await.len();
        let reply = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc_cd),
                Some(&json!({ "ceremony_id": c_cd, "credential": bad_cd }).to_string()),
            )
            .await;
        check_failure(
            "oa-47 clientDataJSON encoding",
            reply,
            verifications(world) - before_v,
            &entries_since(world, before_a).await,
            "encoding",
            Some(ada.id.clone()),
        );

        // 6. All fault-based assertion failures in OA-44 order, checking exact reason & OA-42 target naming.
        let bob_handle = {
            let (_, o, _, _) = begin_sign_in(world, None).await;
            let sample = bob_key.assert(ORIGIN, &o, &Fault::default());
            b64_decode(sample["response"]["userHandle"].as_str().expect("handle"), 64).expect("bytes")
        };
        let unknown_handle = vec![0xaa; 16];
        let wrong_signer = ownrmm_db::credentials::SoftwareKey::of_label(b"other-signer");

        #[derive(Clone, Copy)]
        enum KeyPick {
            Ada,
            Gone,
            Unregistered,
        }

        let fault_cases: Vec<(&'static str, KeyPick, Fault, &'static str, Option<Id>)> = vec![
            (
                "wrong type",
                KeyPick::Ada,
                Fault { client_type: Some("webauthn.create".to_owned()), ..Fault::default() },
                "type",
                Some(ada.id.clone()),
            ),
            (
                "wrong challenge",
                KeyPick::Ada,
                Fault { challenge: Some(b64_encode(&[9; 32])), ..Fault::default() },
                "challenge",
                Some(ada.id.clone()),
            ),
            (
                "wrong origin",
                KeyPick::Ada,
                Fault { origin: Some("https://evil.example.test".to_owned()), ..Fault::default() },
                "origin",
                Some(ada.id.clone()),
            ),
            (
                "cross origin",
                KeyPick::Ada,
                Fault { cross_origin: true, ..Fault::default() },
                "cross_origin",
                Some(ada.id.clone()),
            ),
            (
                "wrong rp id",
                KeyPick::Ada,
                Fault { rp_id: Some("example.test".to_owned()), ..Fault::default() },
                "rp_id",
                Some(ada.id.clone()),
            ),
            (
                "user not present",
                KeyPick::Ada,
                Fault { not_present: true, ..Fault::default() },
                "user_presence",
                Some(ada.id.clone()),
            ),
            (
                "user not verified",
                KeyPick::Ada,
                Fault { unverified: true, ..Fault::default() },
                "user_verification",
                Some(ada.id.clone()),
            ),
            (
                "unexpected extension",
                KeyPick::Ada,
                Fault { client_extensions: Some(json!({ "credProps": { "rk": true } })), ..Fault::default() },
                "extension",
                Some(ada.id.clone()),
            ),
            (
                "missing user handle names credential owner",
                KeyPick::Ada,
                Fault { omit_user_handle: true, ..Fault::default() },
                "user_handle",
                Some(ada.id.clone()),
            ),
            (
                "unknown user handle falls back to credential owner",
                KeyPick::Ada,
                Fault { user_handle: Some(unknown_handle.clone()), ..Fault::default() },
                "unknown_credential",
                Some(ada.id.clone()),
            ),
            (
                "unknown credential with known handle names handle owner",
                KeyPick::Ada,
                Fault { raw_id: Some(vec![0xfe; 20]), ..Fault::default() },
                "unknown_credential",
                Some(ada.id.clone()),
            ),
            (
                "unknown credential and unknown handle names nobody",
                KeyPick::Unregistered,
                Fault { user_handle: Some(unknown_handle), ..Fault::default() },
                "unknown_credential",
                None,
            ),
            // OA-42: swapped userHandle -> `ownership`, audit names the HANDLE's operator (Bob), not Ada!
            (
                "swapped user handle names handle owner",
                KeyPick::Ada,
                Fault { user_handle: Some(bob_handle), ..Fault::default() },
                "ownership",
                Some(bob.id.clone()),
            ),
            ("disabled operator", KeyPick::Gone, Fault::default(), "disabled", Some(gone.id.clone())),
            (
                "backup eligibility changed",
                KeyPick::Ada,
                Fault { backup_eligible: Some(true), ..Fault::default() },
                "backup_flags",
                Some(ada.id.clone()),
            ),
            (
                "wrong signature",
                KeyPick::Ada,
                Fault { signed_by: Some(wrong_signer), ..Fault::default() },
                "signature",
                Some(ada.id.clone()),
            ),
        ];

        for (label, pick, fault, expected_reason, expected_target) in fault_cases {
            let (cid, opts, cc, _) = begin_sign_in(world, None).await;
            let key = match pick {
                KeyPick::Ada => &mut ada_key,
                KeyPick::Gone => &mut gone_key,
                KeyPick::Unregistered => &mut unregistered_key,
            };
            let cred = key.assert(ORIGIN, &opts, &fault);
            let before_v = verifications(world);
            let before_a = world.platform_audit().await.len();
            let reply = world
                .call(
                    "POST",
                    SIGN_IN_PASSKEY,
                    Some(&cc),
                    Some(&json!({ "ceremony_id": cid, "credential": cred }).to_string()),
                )
                .await;
            check_failure(
                label,
                reply,
                verifications(world) - before_v,
                &entries_since(world, before_a).await,
                expected_reason,
                expected_target,
            );
        }

        assert_audit_chains_intact(world).await;
        owned.stop().await;
    });
}

#[test]
fn oa_43_passkey_step_up_grants_five_minute_proof_bound_to_the_session_beside_totp() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", true).await;
        let bob = world.operator("bob", false).await;

        let ada_s1 = world.session(&ada).await;
        let bob_s = world.session(&bob).await;

        // OA-43: operator with no passkey gets 409 conflict on step-up/passkey/options, writing no entry.
        let before_a = world.platform_audit().await.len();
        let no_pk = world.call("POST", STEP_UP_PASSKEY_OPTIONS, Some(&ada_s1), Some("{}")).await;
        assert_eq!(refusal(&no_pk), (409, "conflict".to_owned()));
        assert_eq!(world.platform_audit().await.len(), before_a);

        // Register a passkey for Ada and one for Bob.
        let mut ada_key = Authenticator::new("ada-step-up");
        let mut bob_key = Authenticator::new("bob-step-up");
        let (ada_pk_info, _) = register_passkey(world, &ada_s1, &mut ada_key, "Ada key").await;
        register_passkey(world, &bob_s, &mut bob_key, "Bob key").await;

        // Create a tenant to exercise a step-up-gated action (`PUT /api/v1/tenants/{id}/roles`).
        let tenant_id = world.tenant(&ada_s1, "StepUp Tenant").await;
        let roles_path = format!("/api/v1/tenants/{tenant_id}/roles");
        let role_body = json!({ "email": bob.email, "role": "auditor" }).to_string();

        // Create a second session for Ada after registration (so it isn't revoked by OA-40).
        let ada_s2 = world.session(&ada).await;
        // Let both sessions' proofs go stale.
        world.wall().advance_ms(PROOF);
        let stale_role = world.call("PUT", &roles_path, Some(&ada_s1), Some(&role_body)).await;
        assert_eq!(refusal(&stale_role), (403, "step_up_required".to_owned()));

        // Begin passkey step-up on session 1: options list Ada's passkeys (no transports) and require UV.
        let (cid, opts, cc, opt_reply) = begin_step_up(world, &ada_s1, None).await;
        assert_baseline_headers(&opt_reply);
        assert_eq!(opts["rpId"], "rmm.example.test");
        assert_eq!(opts["timeout"], 300_000);
        assert_eq!(opts["userVerification"], "required");
        assert_eq!(
            opts["allowCredentials"],
            json!([{ "type": "public-key", "id": b64_encode(ada_key.credential_id()) }])
        );

        // Stop the clock to test the exact 5-minute boundary (MT-67).
        let proved_at = world.wall().stop();
        let before_a = world.platform_audit().await.len();
        let cred = ada_key.assert(ORIGIN, &opts, &Fault::default());
        let step_reply = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&ada_s1, &cc)),
                Some(&json!({ "ceremony_id": cid, "credential": cred }).to_string()),
            )
            .await;
        assert_eq!(step_reply.status, 200, "passkey step-up: {}", step_reply.text());
        let info = session_info(&step_reply);
        assert_eq!(info.step_up_until_ms, Some(proved_at + PROOF));

        // Audit entry: `operator.step_up`, method = "passkey", passkey id & session id (OA-75).
        let added = entries_since(world, before_a).await;
        assert_eq!(actions(&added), ["operator.step_up"]);
        assert_eq!(added[0].entry.actor, AuditActor::Operator(ada.id.clone()));
        assert_eq!(detail_of(&added[0], "method"), Some("passkey"));
        assert_eq!(detail_of(&added[0], "passkey"), Some(ada_pk_info.id.as_str()));
        assert!(detail_of(&added[0], "session").is_some());

        // Session 2 of the SAME operator still has no fresh proof (bound to the session, OA-43 / MT-67).
        let s2_refused = world.call("PUT", &roles_path, Some(&ada_s2), Some(&role_body)).await;
        assert_eq!(refusal(&s2_refused), (403, "step_up_required".to_owned()));

        // At 299,999 ms session 1's proof still holds; at 300,000 ms it is stale!
        world.wall().advance_ms(PROOF - 1);
        let at_edge = world.call("PUT", &roles_path, Some(&ada_s1), Some(&role_body)).await;
        assert_eq!(at_edge.status, 204, "at 299,999 ms: {}", at_edge.text());
        world.wall().advance_ms(1);
        let expired = world.call("PUT", &roles_path, Some(&ada_s1), Some(&role_body)).await;
        assert_eq!(refusal(&expired), (403, "step_up_required".to_owned()));

        // OA-55: step-up accepts an assertion with `userHandle` omitted!
        let (cid2, opts2, cc2, _) = begin_step_up(world, &ada_s1, Some(&cc)).await;
        let cred_no_handle = ada_key.assert(ORIGIN, &opts2, &Fault { omit_user_handle: true, ..Fault::default() });
        let ok_no_handle = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&ada_s1, &cc2)),
                Some(&json!({ "ceremony_id": cid2, "credential": cred_no_handle }).to_string()),
            )
            .await;
        assert_eq!(ok_no_handle.status, 200, "step-up without userHandle: {}", ok_no_handle.text());

        // OA-55: a passkey confirmed by the SAME session after `options` was begun is accepted; one removed
        // after `options` was begun is refused with `unknown_credential`.
        let (cid_later, opts_later, cc_later, _) = begin_step_up(world, &ada_s1, Some(&cc2)).await;
        let mut ada_key2 = Authenticator::new("ada-step-up-2");
        let (ada_pk2_info, _) = register_passkey(world, &ada_s1, &mut ada_key2, "Ada key 2").await;
        let cred_new_pk = ada_key2.assert(ORIGIN, &opts_later, &Fault::default());
        let ok_new_pk = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&ada_s1, &cc_later)),
                Some(&json!({ "ceremony_id": cid_later, "credential": cred_new_pk }).to_string()),
            )
            .await;
        assert_eq!(ok_new_pk.status, 200, "passkey confirmed after options: {}", ok_new_pk.text());

        let (cid_removed, opts_removed, cc_removed, _) = begin_step_up(world, &ada_s1, Some(&cc_later)).await;
        let del = world.call("DELETE", &format!("{PASSKEYS}/{}", ada_pk2_info.id), Some(&ada_s1), None).await;
        assert_eq!(del.status, 204);
        let before_a = world.platform_audit().await.len();
        let cred_removed = ada_key2.assert(ORIGIN, &opts_removed, &Fault::default());
        let fail_removed = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&ada_s1, &cc_removed)),
                Some(&json!({ "ceremony_id": cid_removed, "credential": cred_removed }).to_string()),
            )
            .await;
        assert_eq!(refusal(&fail_removed), (403, "step_up_failed".to_owned()));
        let added = entries_since(world, before_a).await;
        assert_eq!(actions(&added), ["operator.step_up_failed"]);
        assert_eq!(detail_of(&added[0], "reason"), Some("unknown_credential"));

        // Failed passkey step-up cases: another operator's passkey (`ownership`), wrong userHandle
        // (`user_handle`), unverified (`user_verification`), wrong signature (`signature`).
        let bob_handle = b64_decode(
            bob_key.assert(ORIGIN, &opts_removed, &Fault::default())["response"]["userHandle"].as_str().expect("h"),
            64,
        )
        .expect("bytes");
        for (label, use_bob, fault, expected) in [
            ("bob's passkey", true, Fault::default(), "ownership"),
            ("wrong userHandle", false, Fault { user_handle: Some(bob_handle), ..Fault::default() }, "user_handle"),
            ("unverified", false, Fault { unverified: true, ..Fault::default() }, "user_verification"),
            (
                "wrong signature",
                false,
                Fault {
                    signed_by: Some(ownrmm_db::credentials::SoftwareKey::of_label(b"bad-step-up")),
                    ..Fault::default()
                },
                "signature",
            ),
        ] {
            let (cid, opts, cc, _) = begin_step_up(world, &ada_s1, Some(&cc_removed)).await;
            let before_a = world.platform_audit().await.len();
            let key = if use_bob { &mut bob_key } else { &mut ada_key };
            let cred = key.assert(ORIGIN, &opts, &fault);
            let reply = world
                .call(
                    "POST",
                    STEP_UP_PASSKEY,
                    Some(&cookies(&ada_s1, &cc)),
                    Some(&json!({ "ceremony_id": cid, "credential": cred }).to_string()),
                )
                .await;
            assert_eq!(refusal(&reply), (403, "step_up_failed".to_owned()), "{label}");
            let added = entries_since(world, before_a).await;
            assert_eq!(actions(&added), ["operator.step_up_failed"], "{label}");
            assert_eq!(detail_of(&added[0], "method"), Some("passkey"), "{label}");
            assert_eq!(detail_of(&added[0], "reason"), Some(expected), "{label}");
        }

        // OA-79: TOTP step-up still works beside passkey step-up.
        world.wall().advance_ms(PROOF);
        let totp_code = world.next_code(&ada);
        let totp_ok = world.call("POST", STEP_UP, Some(&ada_s1), Some(&json!({ "totp": totp_code }).to_string())).await;
        assert_eq!(totp_ok.status, 200, "TOTP step-up beside passkey: {}", totp_ok.text());

        assert_audit_chains_intact(world).await;
        owned.stop().await;
    });
}

#[test]
fn oa_11_oa_12_oa_16_cross_tab_cross_session_cross_purpose_replay_and_ceremony_bounds() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { ceremonies_without_session: 3, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let s1 = world.session(&ada).await;
        let mut ada_key = Authenticator::new("ada-replay");
        register_passkey(world, &s1, &mut ada_key, "Ada").await;
        let s2 = world.session(&ada).await;

        // 1. Cross-purpose: `sign_in` ceremony sent to `step-up/passkey` is refused and NOT consumed.
        let (si_id, si_opts, cc, _) = begin_sign_in(world, None).await;
        let si_cred = ada_key.assert(ORIGIN, &si_opts, &Fault::default());
        let cross1 = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&s1, &cc)),
                Some(&json!({ "ceremony_id": si_id, "credential": si_cred }).to_string()),
            )
            .await;
        assert_eq!(refusal(&cross1), (403, "step_up_failed".to_owned()));
        // The `sign_in` ceremony is still open and succeeds on its own route!
        let si_ok = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc),
                Some(&json!({ "ceremony_id": si_id, "credential": si_cred }).to_string()),
            )
            .await;
        assert_eq!(si_ok.status, 200, "sign_in ceremony survived cross-purpose attempt: {}", si_ok.text());

        // 2. Cross-purpose: `step_up` ceremony sent to `session/passkey` is refused and NOT consumed.
        let (su_id, su_opts, cc, _) = begin_step_up(world, &s1, Some(&cc)).await;
        let su_cred = ada_key.assert(ORIGIN, &su_opts, &Fault::default());
        let cross2 = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc),
                Some(&json!({ "ceremony_id": su_id, "credential": su_cred }).to_string()),
            )
            .await;
        assert_eq!(refusal(&cross2), (401, "sign_in_failed".to_owned()));
        // 3. Cross-session: `step_up` ceremony of s1 sent with s2 (same browser, same operator) is refused and
        // NOT consumed!
        let cross_sess = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&s2, &cc)),
                Some(&json!({ "ceremony_id": su_id, "credential": su_cred }).to_string()),
            )
            .await;
        assert_eq!(refusal(&cross_sess), (403, "step_up_failed".to_owned()));
        // Original session s1 still completes it!
        let su_ok = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&s1, &cc)),
                Some(&json!({ "ceremony_id": su_id, "credential": su_cred }).to_string()),
            )
            .await;
        assert_eq!(su_ok.status, 200, "step_up ceremony survived cross-purpose & cross-session: {}", su_ok.text());

        // 4. Cross-tab (same browser, two open ceremonies): proof for tab 2 sent to tab 1 fails with `challenge`,
        // consuming tab 1 while leaving tab 2 usable.
        let (tab1_id, _, cc, _) = begin_step_up(world, &s1, Some(&cc)).await;
        let (tab2_id, tab2_opts, cc, _) = begin_step_up(world, &s1, Some(&cc)).await;
        let tab2_cred = ada_key.assert(ORIGIN, &tab2_opts, &Fault::default());
        let before_a = world.platform_audit().await.len();
        let wrong_tab = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&s1, &cc)),
                Some(&json!({ "ceremony_id": tab1_id, "credential": tab2_cred }).to_string()),
            )
            .await;
        assert_eq!(refusal(&wrong_tab), (403, "step_up_failed".to_owned()));
        assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("challenge"));
        // Tab 2 still works!
        let tab2_ok = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&s1, &cc)),
                Some(&json!({ "ceremony_id": tab2_id, "credential": tab2_cred }).to_string()),
            )
            .await;
        assert_eq!(tab2_ok.status, 200, "tab 2 survived cross-tab attempt: {}", tab2_ok.text());

        // 5. Cross-purpose: `passkey_confirm` ceremony refused on both sign-in and step-up, and NOT consumed.
        let mut temp_key = Authenticator::new("ada-temp-confirm");
        let reg1 = world.call("POST", PASSKEY_OPTIONS, Some(&cookies(&s1, &cc)), Some("{}")).await;
        assert_eq!(reg1.status, 200);
        let reg_cred = temp_key.register(ORIGIN, &public_key_of(&reg1.body), &Fault::default());
        let reg2 = world
            .call(
                "POST",
                PASSKEYS,
                Some(&cookies(&s1, &cc)),
                Some(&json!({ "ceremony_id": id_of(&reg1.body), "label": "Temp", "credential": reg_cred }).to_string()),
            )
            .await;
        assert_eq!(reg2.status, 200);
        let conf_id = id_of(&reg2.body);
        let conf_cred = temp_key.assert(ORIGIN, &public_key_of(&reg2.body), &Fault::default());
        assert_eq!(
            refusal(
                &world
                    .call(
                        "POST",
                        SIGN_IN_PASSKEY,
                        Some(&cc),
                        Some(&json!({ "ceremony_id": conf_id, "credential": conf_cred }).to_string()),
                    )
                    .await
            ),
            (401, "sign_in_failed".to_owned())
        );
        assert_eq!(
            refusal(
                &world
                    .call(
                        "POST",
                        STEP_UP_PASSKEY,
                        Some(&cookies(&s1, &cc)),
                        Some(&json!({ "ceremony_id": conf_id, "credential": conf_cred }).to_string()),
                    )
                    .await
            ),
            (403, "step_up_failed".to_owned())
        );
        let conf_ok = world
            .call(
                "POST",
                PASSKEY_CONFIRM,
                Some(&cookies(&s1, &cc)),
                Some(&json!({ "ceremony_id": conf_id, "credential": conf_cred }).to_string()),
            )
            .await;
        assert_eq!(conf_ok.status, 201, "passkey_confirm survived cross-purpose attempts");

        // 6. OA-16 bounds: `ceremonies_without_session = 3` evicts the oldest `sign_in` ceremony across browsers.
        let mut sign_ins = Vec::new();
        for _ in 0..4 {
            world.wall().advance_ms(10);
            sign_ins.push(begin_sign_in(world, None).await);
        }
        // The first was evicted when the fourth began.
        let (evicted_id, evicted_opts, evicted_cc, _) = &sign_ins[0];
        let evicted_cred = ada_key.assert(ORIGIN, evicted_opts, &Fault::default());
        let evicted_reply = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(evicted_cc),
                Some(&json!({ "ceremony_id": evicted_id, "credential": evicted_cred }).to_string()),
            )
            .await;
        assert_eq!(refusal(&evicted_reply), (401, "sign_in_failed".to_owned()));
        // The newest three are still open.
        for (cid, opts, cc, _) in &sign_ins[1..] {
            let cred = ada_key.assert(ORIGIN, opts, &Fault::default());
            let reply = world
                .call(
                    "POST",
                    SIGN_IN_PASSKEY,
                    Some(cc),
                    Some(&json!({ "ceremony_id": cid, "credential": cred }).to_string()),
                )
                .await;
            assert_eq!(reply.status, 200, "un-evicted sign_in ceremony failed");
        }

        // 7. OA-16 per-session bound (4 open `step_up` ceremonies): 5th evicts the 1st.
        let mut step_ups = Vec::new();
        for _ in 0..5 {
            world.wall().advance_ms(10);
            step_ups.push(begin_step_up(world, &s1, Some(&cc)).await);
        }
        let (evicted_su, evicted_su_opts, evicted_su_cc, _) = &step_ups[0];
        let cred = ada_key.assert(ORIGIN, evicted_su_opts, &Fault::default());
        assert_eq!(
            refusal(
                &world
                    .call(
                        "POST",
                        STEP_UP_PASSKEY,
                        Some(&cookies(&s1, evicted_su_cc)),
                        Some(&json!({ "ceremony_id": evicted_su, "credential": cred }).to_string()),
                    )
                    .await
            ),
            (403, "step_up_failed".to_owned())
        );
        let (kept_su, kept_su_opts, kept_su_cc, _) = &step_ups[1];
        let cred = ada_key.assert(ORIGIN, kept_su_opts, &Fault::default());
        let ok = world
            .call(
                "POST",
                STEP_UP_PASSKEY,
                Some(&cookies(&s1, kept_su_cc)),
                Some(&json!({ "ceremony_id": kept_su, "credential": cred }).to_string()),
            )
            .await;
        assert_eq!(ok.status, 200);

        owned.stop().await;
    });
}

#[test]
fn oa_53_oa_58_counter_enforcement_and_synced_passkey_backup_flags() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let session = world.session(&ada).await;

        // Hardware-like key with incrementing counter (confirmed at sign_count = 1).
        let mut hw = Authenticator::new("ada-hw");
        let (hw_info, _) = register_passkey(world, &session, &mut hw, "Hardware").await;
        assert_eq!(hw.sign_count(), 1);

        // Counter 1 -> 2 succeeds.
        let (cid, opts, cc, _) = begin_sign_in(world, None).await;
        let cred = hw.assert(ORIGIN, &opts, &Fault::default());
        assert_eq!(hw.sign_count(), 2);
        let ok = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc),
                Some(&json!({ "ceremony_id": cid, "credential": cred }).to_string()),
            )
            .await;
        assert_eq!(ok.status, 200);

        // Equal (2), lower (1), and zero (0) counters are all refused with `counter` on both sign-in and step-up,
        // and leave stored sign_count and last_used_ms unchanged (OA-58, OA-59).
        let before_factors: AccountFactors =
            serde_json::from_slice(&world.call("GET", FACTORS, Some(&session), None).await.body).expect("factors");
        let hw_before_used = before_factors.passkeys.iter().find(|p| p.id == hw_info.id).expect("hw").last_used_ms;
        world.wall().advance_ms(5_000);
        for bad_count in [2_u32, 1, 0] {
            let (cid, opts, cc, _) = begin_sign_in(world, None).await;
            let before_a = world.platform_audit().await.len();
            let cred = hw.assert(ORIGIN, &opts, &Fault { sign_count: Some(bad_count), ..Fault::default() });
            let reply = world
                .call(
                    "POST",
                    SIGN_IN_PASSKEY,
                    Some(&cc),
                    Some(&json!({ "ceremony_id": cid, "credential": cred }).to_string()),
                )
                .await;
            assert_eq!(refusal(&reply), (401, "sign_in_failed".to_owned()), "sign-in counter {bad_count}");
            assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("counter"));

            let (scid, sopts, scc, _) = begin_step_up(world, &session, None).await;
            let before_a = world.platform_audit().await.len();
            let scred = hw.assert(ORIGIN, &sopts, &Fault { sign_count: Some(bad_count), ..Fault::default() });
            let sreply = world
                .call(
                    "POST",
                    STEP_UP_PASSKEY,
                    Some(&cookies(&session, &scc)),
                    Some(&json!({ "ceremony_id": scid, "credential": scred }).to_string()),
                )
                .await;
            assert_eq!(refusal(&sreply), (403, "step_up_failed".to_owned()), "step-up counter {bad_count}");
            assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("counter"));
        }
        let after_refusals: AccountFactors =
            serde_json::from_slice(&world.call("GET", FACTORS, Some(&session), None).await.body).expect("factors");
        assert_eq!(
            after_refusals.passkeys.iter().find(|p| p.id == hw_info.id).expect("hw").last_used_ms,
            hw_before_used,
            "refused assertions must not update last_used_ms"
        );

        // Counter 2 -> 3 succeeds.
        let (cid, opts, cc, _) = begin_sign_in(world, None).await;
        let cred = hw.assert(ORIGIN, &opts, &Fault::default());
        assert_eq!(hw.sign_count(), 3);
        let ok = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc),
                Some(&json!({ "ceremony_id": cid, "credential": cred }).to_string()),
            )
            .await;
        assert_eq!(ok.status, 200);

        // Synced passkey (BE=true, BS=true, sign_count=0): repeated 0->0 succeeds and BS can toggle (OA-53, OA-58).
        let mut synced = Authenticator::synced("ada-synced");
        let (synced_info, _) = register_passkey(world, &session, &mut synced, "Synced").await;
        assert!(synced_info.backup_eligible && synced_info.backup_state);

        // Repeated 0 -> 0 with BS flipped to false succeeds and updates stored backup_state.
        synced.set_backup_state(false);
        let (cid, opts, cc, _) = begin_sign_in(world, None).await;
        let cred = synced.assert(ORIGIN, &opts, &Fault::default());
        let ok = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc),
                Some(&json!({ "ceremony_id": cid, "credential": cred }).to_string()),
            )
            .await;
        assert_eq!(ok.status, 200, "synced 0->0 with BS=false: {}", ok.text());
        let factors: AccountFactors =
            serde_json::from_slice(&world.call("GET", FACTORS, Some(&session), None).await.body).expect("factors");
        let stored_synced = factors.passkeys.iter().find(|p| p.id == synced_info.id).expect("synced");
        assert!(stored_synced.backup_eligible && !stored_synced.backup_state);

        // Flipping BE from true to false is refused as `backup_flags`.
        let (cid, opts, cc, _) = begin_sign_in(world, None).await;
        let before_a = world.platform_audit().await.len();
        let cred = synced.assert(
            ORIGIN,
            &opts,
            &Fault { backup_eligible: Some(false), backup_state: Some(false), ..Fault::default() },
        );
        let bad_be = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc),
                Some(&json!({ "ceremony_id": cid, "credential": cred }).to_string()),
            )
            .await;
        assert_eq!(refusal(&bad_be), (401, "sign_in_failed".to_owned()));
        assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("backup_flags"));

        owned.stop().await;
    });
}

#[test]
fn oa_74_oa_90_passkey_rate_limits_hold_at_their_numbers_and_are_shared() {
    ownrmm_db::testing::run(async {
        // Production limit rules: 30 ceremonies / 5 min, 10 sign-in client / 5 min, 10 sign-in account / 15 min,
        // 10 step-up / 5 min.
        let Some(owned) = World::start(quick_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let bob = world.operator("bob", false).await;

        // Register a passkey for Ada and Bob from an administrative client IP so our test IPs start clean.
        let setup_ip = "198.51.100.1";
        let ada_login = send_from(
            world,
            setup_ip,
            SIGN_IN,
            None,
            &World::sign_in_body(&ada, &ada.password, &world.next_code(&ada)),
        )
        .await;
        assert_eq!(ada_login.status, 200);
        let ada_s1 = cookie_of(&ada_login);
        let bob_login = send_from(
            world,
            setup_ip,
            SIGN_IN,
            None,
            &World::sign_in_body(&bob, &bob.password, &world.next_code(&bob)),
        )
        .await;
        assert_eq!(bob_login.status, 200);
        let bob_s = cookie_of(&bob_login);

        let mut ada_key = Authenticator::new("ada-limit");
        let mut bob_key = Authenticator::new("bob-limit");
        register_passkey(world, &ada_s1, &mut ada_key, "Ada").await;
        register_passkey(world, &bob_s, &mut bob_key, "Bob").await;

        // 1. `sign_in_ceremonies`: 30 in 5 minutes from one address; 31st is 429 before body is read.
        let cer_ip = "203.0.113.10";
        for n in 0..30 {
            let reply = send_from(world, cer_ip, SIGN_IN_PASSKEY_OPTIONS, None, "{}").await;
            assert_eq!(reply.status, 200, "ceremony {n}");
        }
        // Even an invalid body gets 429 because the limit runs before reading the body.
        let over = send_from(world, cer_ip, SIGN_IN_PASSKEY_OPTIONS, None, "{not-json").await;
        assert_eq!(refusal(&over), (429, "rate_limited".to_owned()));
        assert!(over.header("retry-after").is_some());
        // Another address is unaffected.
        assert_eq!(send_from(world, "203.0.113.11", SIGN_IN_PASSKEY_OPTIONS, None, "{}").await.status, 200);

        // 2. `sign_in_client`: 10 in 5 minutes shared between password sign-in and passkey sign-in.
        let shared_ip = "203.0.113.20";
        let (cid_kept, opts_kept, cc_kept, _) = begin_sign_in(world, None).await;
        for n in 0..5 {
            let nobody = json!({ "email": format!("nobody{n}@example.test"), "password": "wrong", "totp": "000000" });
            assert_eq!(send_from(world, shared_ip, SIGN_IN, None, &nobody.to_string()).await.status, 401);
        }
        for _ in 0..5 {
            let body = json!({ "ceremony_id": new_id().expect("id"), "credential": {} }).to_string();
            assert_eq!(send_from(world, shared_ip, SIGN_IN_PASSKEY, None, &body).await.status, 401);
        }
        let ver_before = verifications(world);
        let audit_before = world.platform_audit().await.len();
        let cred_kept = ada_key.assert(ORIGIN, &opts_kept, &Fault::default());
        let limited_pk = send_from(
            world,
            shared_ip,
            SIGN_IN_PASSKEY,
            Some(&cc_kept),
            &json!({ "ceremony_id": cid_kept, "credential": cred_kept }).to_string(),
        )
        .await;
        assert_eq!(refusal(&limited_pk), (429, "rate_limited".to_owned()));
        assert!(limited_pk.header("retry-after").is_some());
        assert_eq!(verifications(world), ver_before, "429 client limit verifies nothing");
        assert_eq!(world.platform_audit().await.len(), audit_before, "429 client limit writes no audit entry");
        // The ceremony was NOT consumed and still signs in from another address!
        let ok_kept = send_from(
            world,
            "203.0.113.21",
            SIGN_IN_PASSKEY,
            Some(&cc_kept),
            &json!({ "ceremony_id": cid_kept, "credential": cred_kept }).to_string(),
        )
        .await;
        assert_eq!(ok_kept.status, 200, "ceremony survived client 429: {}", ok_kept.text());

        // 3. `sign_in_account`: 10 in 15 minutes shared between password sign-ins and passkey sign-ins naming Bob,
        // from distinct client addresses! Bob already had 1 password sign-in above (setup_ip).
        // Add 4 password sign-in failures + 5 passkey sign-in failures = 10 total for Bob.
        let wrong_signer = ownrmm_db::credentials::SoftwareKey::of_label(b"limit-wrong");
        for n in 0..4 {
            let ip = format!("203.0.113.{}", 40 + n);
            let body = World::sign_in_body(&bob, "bob: wrong", "000000");
            assert_eq!(send_from(world, &ip, SIGN_IN, None, &body).await.status, 401);
        }
        for n in 0..5 {
            let ip = format!("203.0.113.{}", 50 + n);
            let (cid, opts, cc, _) = begin_sign_in(world, None).await;
            let cred =
                bob_key.assert(ORIGIN, &opts, &Fault { signed_by: Some(wrong_signer.clone()), ..Fault::default() });
            let reply = send_from(
                world,
                &ip,
                SIGN_IN_PASSKEY,
                Some(&cc),
                &json!({ "ceremony_id": cid, "credential": cred }).to_string(),
            )
            .await;
            assert_eq!(reply.status, 401, "bob passkey failure {n}");
        }
        // 11th attempt naming Bob from a brand new IP gets 429, verifies NOTHING, writes NO audit entry, and
        // abandons its transaction so the ceremony stays UNCONSUMED (OA-14, OA-74)!
        let (bob_cid, bob_opts, bob_cc, _) = begin_sign_in(world, None).await;
        let bob_cred = bob_key.assert(ORIGIN, &bob_opts, &Fault::default());
        let ver_before = verifications(world);
        let audit_before = world.platform_audit().await.len();
        let bob_limited = send_from(
            world,
            "203.0.113.60",
            SIGN_IN_PASSKEY,
            Some(&bob_cc),
            &json!({ "ceremony_id": bob_cid, "credential": bob_cred }).to_string(),
        )
        .await;
        assert_eq!(refusal(&bob_limited), (429, "rate_limited".to_owned()));
        assert!(bob_limited.header("retry-after").is_some());
        assert_eq!(verifications(world), ver_before, "429 account limit verifies nothing");
        assert_eq!(world.platform_audit().await.len(), audit_before, "429 account limit writes no audit entry");
        // Prove the ceremony was NOT consumed: another operator (Ada) can still finish `bob_cid`!
        let ada_cred_on_bob_cid = ada_key.assert(ORIGIN, &bob_opts, &Fault::default());
        let ada_ok = send_from(
            world,
            "203.0.113.61",
            SIGN_IN_PASSKEY,
            Some(&bob_cc),
            &json!({ "ceremony_id": bob_cid, "credential": ada_cred_on_bob_cid }).to_string(),
        )
        .await;
        assert_eq!(ada_ok.status, 200, "ceremony was rolled back on account 429: {}", ada_ok.text());

        // 4. `sign_in_account` with raw userHandle bytes (naming no operator) has its own domain (`NameKind::UserHandle`),
        // so sending `"ada@example.test"` (16 bytes!) as a userHandle does NOT eat Ada's account limit, and
        // omitting userHandle with an unknown credential has NO account key (OA-74).
        let email_as_handle = b"ada@example.test".to_vec();
        assert_eq!(email_as_handle.len(), 16);
        let mut fake = Authenticator::new("unregistered-handle-test");
        for n in 0..10 {
            let ip = format!("203.0.113.{}", 80 + n);
            let (cid, opts, cc, _) = begin_sign_in(world, None).await;
            let cred =
                fake.assert(ORIGIN, &opts, &Fault { user_handle: Some(email_as_handle.clone()), ..Fault::default() });
            let reply = send_from(
                world,
                &ip,
                SIGN_IN_PASSKEY,
                Some(&cc),
                &json!({ "ceremony_id": cid, "credential": cred }).to_string(),
            )
            .await;
            assert_eq!(reply.status, 401, "unknown handle {n}");
        }
        // 11th with the same unknown handle is 429!
        let (cid, opts, cc, _) = begin_sign_in(world, None).await;
        let cred = fake.assert(ORIGIN, &opts, &Fault { user_handle: Some(email_as_handle), ..Fault::default() });
        let handle_429 = send_from(
            world,
            "203.0.113.95",
            SIGN_IN_PASSKEY,
            Some(&cc),
            &json!({ "ceremony_id": cid, "credential": cred }).to_string(),
        )
        .await;
        assert_eq!(refusal(&handle_429), (429, "rate_limited".to_owned()));
        // Meanwhile Ada's real account is NOT rate limited!
        let ada_real = send_from(
            world,
            "203.0.113.96",
            SIGN_IN_PASSKEY,
            Some(&cc),
            &json!({ "ceremony_id": cid, "credential": ada_key.assert(ORIGIN, &opts, &Fault::default()) }).to_string(),
        )
        .await;
        assert_eq!(ada_real.status, 200, "unknown handle bytes must not collide with Ada's email bucket");
        // No userHandle + unknown credential has no account key: 12 attempts from distinct IPs never hit account 429.
        for n in 0..12 {
            let ip = format!("203.0.113.{}", 100 + n);
            let (cid, opts, cc, _) = begin_sign_in(world, None).await;
            let cred = fake.assert(ORIGIN, &opts, &Fault { omit_user_handle: true, ..Fault::default() });
            let reply = send_from(
                world,
                &ip,
                SIGN_IN_PASSKEY,
                Some(&cc),
                &json!({ "ceremony_id": cid, "credential": cred }).to_string(),
            )
            .await;
            assert_eq!(reply.status, 401, "no handle + unknown cred {n} must not hit account limit");
        }

        // 5. `step_up_attempts`: 10 in 5 minutes per operator across sessions, shared between TOTP and passkey.
        let ada_s2 = cookie_of(&ada_real);
        for n in 0..5 {
            let r = send_from(world, "203.0.113.150", STEP_UP, Some(&ada_s1), r#"{"totp":"000000"}"#).await;
            assert_eq!(r.status, 403, "totp step-up {n}");
        }
        for n in 0..5 {
            let (cid, opts, cc, _) = begin_step_up(world, &ada_s2, None).await;
            let cred =
                ada_key.assert(ORIGIN, &opts, &Fault { signed_by: Some(wrong_signer.clone()), ..Fault::default() });
            let r = send_from(
                world,
                "203.0.113.151",
                STEP_UP_PASSKEY,
                Some(&cookies(&ada_s2, &cc)),
                &json!({ "ceremony_id": cid, "credential": cred }).to_string(),
            )
            .await;
            assert_eq!(r.status, 403, "passkey step-up {n}");
        }
        let (su_kept, su_opts, su_cc, _) = begin_step_up(world, &ada_s1, None).await;
        let ver_before = verifications(world);
        let audit_before = world.platform_audit().await.len();
        let su_cred = ada_key.assert(ORIGIN, &su_opts, &Fault::default());
        let su_429 = send_from(
            world,
            "203.0.113.152",
            STEP_UP_PASSKEY,
            Some(&cookies(&ada_s1, &su_cc)),
            &json!({ "ceremony_id": su_kept, "credential": su_cred }).to_string(),
        )
        .await;
        assert_eq!(refusal(&su_429), (429, "rate_limited".to_owned()));
        assert!(su_429.header("retry-after").is_some());
        assert_eq!(verifications(world), ver_before, "429 step-up verifies nothing");
        assert_eq!(world.platform_audit().await.len(), audit_before, "429 step-up writes no audit entry");
        // TOTP step-up on the other session is limited too!
        let totp_429 = send_from(world, "203.0.113.153", STEP_UP, Some(&ada_s2), r#"{"totp":"000000"}"#).await;
        assert_eq!(refusal(&totp_429), (429, "rate_limited".to_owned()));
        // OA-14 / OA-74: `su_kept` was NOT consumed by the 429 (probed in an uncommitted transaction).
        {
            let su_session_token = Token::parse(ada_s1.split_once('=').expect("session cookie").1).expect("token");
            let su_session = ownrmm_db::platform::session_by_token(&world.db, &su_session_token.sha256())
                .await
                .expect("lookup")
                .expect("session");
            let su_browser = crate::ceremony::Browser::parse(su_cc.split_once('=').expect("ceremony cookie").1)
                .expect("browser")
                .sha256();
            let mut probe = PlatformTx::begin(&world.db).await.expect("tx");
            probe.lock_actor(&ada.id, &su_session.id).await.expect("lock actor");
            let binding = CeremonyBinding::Session { session: su_session.id, operator: ada.id.clone() };
            let still_open = probe
                .consume_ceremony(&su_kept, CeremonyPurpose::StepUp, &su_browser, &binding, world.wall().now_ms())
                .await
                .expect("probe");
            assert!(still_open.is_some(), "step-up ceremony must stay unconsumed after 429");
            drop(probe);
        }

        owned.stop().await;
    });
}

#[test]
fn oa_77_mt_95_q_85_passkey_sign_in_takes_turn_only_with_matching_credential_and_races_cleanly() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let ada = world.operator("ada", false).await;
        let bob = world.operator("bob", false).await;

        let admin_cookie = world.session(&admin).await;
        let ada_session = world.session(&ada).await;
        let bob_session = world.session(&bob).await;

        let mut ada_key = Authenticator::new("ada-race");
        let mut bob_key = Authenticator::new("bob-race");
        let (ada_pk_info, _) = register_passkey(world, &ada_session, &mut ada_key, "Ada").await;
        register_passkey(world, &bob_session, &mut bob_key, "Bob").await;

        // 1. Q-85: holding Ada's turn (via a held row lock on Ada + one change of Ada waiting at the row) blocks
        // a passkey sign-in with Ada's matching `(userHandle, rawId)`, while a passkey sign-in with Ada's
        // `userHandle` + a non-matching `rawId` takes NO turn and answers 401 at once!
        let mut blocker = PlatformTx::begin(&world.db).await.expect("tx");
        blocker.lock_operator(&ada.id).await.expect("lock ada");

        let holder = flight(
            world,
            "PUT",
            "/api/v1/account/password",
            &ada_session,
            Some(r#"{"new_password":"ada: a newer password"}"#),
        );
        until_waiting(&world.db, 1).await;

        let (cid_match, opts_match, cc_match, _) = begin_sign_in(world, None).await;
        let cred_match = ada_key.assert(ORIGIN, &opts_match, &Fault::default());
        let match_body = json!({ "ceremony_id": cid_match, "credential": cred_match }).to_string();
        let matching_signin = flight(world, "POST", SIGN_IN_PASSKEY, &cc_match, Some(&match_body));
        until("matching passkey sign-in queues for Ada's turn", || world.state().0.turns.waiting_for(&ada.id) == 1)
            .await;

        // A request with Ada's userHandle and an unknown credential id takes NO turn and answers at once!
        let (cid_nomatch, opts_nomatch, cc_nomatch, _) = begin_sign_in(world, None).await;
        let cred_nomatch =
            ada_key.assert(ORIGIN, &opts_nomatch, &Fault { raw_id: Some(vec![0x77; 20]), ..Fault::default() });
        let nomatch_reply = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc_nomatch),
                Some(&json!({ "ceremony_id": cid_nomatch, "credential": cred_nomatch }).to_string()),
            )
            .await;
        assert_eq!(refusal(&nomatch_reply), (401, "sign_in_failed".to_owned()));
        assert_eq!(world.state().0.turns.waiting_for(&ada.id), 1, "non-matching credential took no turn");

        drop(blocker);
        assert_eq!(landed(holder).await.status, 204);
        assert_eq!(landed(matching_signin).await.status, 200, "queued passkey sign-in completed after turn freed");

        // 2. TM-51 / OA-89: passkey sign-in held at body while passkey is removed -> 401 (`unknown_credential`).
        let (cid_del, opts_del, cc_del, _) = begin_sign_in(world, None).await;
        let cred_del = ada_key.assert(ORIGIN, &opts_del, &Fault::default());
        let del_body = json!({ "ceremony_id": cid_del, "credential": cred_del }).to_string();
        let held = hold(
            world.server.address(Listener::Operator),
            &[operator_request("POST", SIGN_IN_PASSKEY, Some(&cc_del), Some(&del_body))],
        )
        .await;
        until("sign-in body arriving", || bodies_arriving(world) == 1).await;
        let removed = world.call("DELETE", &format!("{PASSKEYS}/{}", ada_pk_info.id), Some(&ada_session), None).await;
        assert_eq!(removed.status, 204);
        let before_a = world.platform_audit().await.len();
        let replies = held.release().await;
        assert_eq!(refusal(&replies[0]), (401, "sign_in_failed".to_owned()));
        assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("unknown_credential"));

        // Re-register Ada's key for the remaining race tests.
        let mut ada_key2 = Authenticator::new("ada-race-2");
        register_passkey(world, &ada_session, &mut ada_key2, "Ada 2").await;

        // 3. OA-89: passkey sign-in held at body while operator is disabled -> 401 (`disabled`).
        let (cid_dis, opts_dis, cc_dis, _) = begin_sign_in(world, None).await;
        let cred_dis = ada_key2.assert(ORIGIN, &opts_dis, &Fault::default());
        let dis_body = json!({ "ceremony_id": cid_dis, "credential": cred_dis }).to_string();
        let held = hold(
            world.server.address(Listener::Operator),
            &[operator_request("POST", SIGN_IN_PASSKEY, Some(&cc_dis), Some(&dis_body))],
        )
        .await;
        until("disable sign-in body arriving", || bodies_arriving(world) == 1).await;
        let disable_reply = world
            .call(
                "PUT",
                &format!("/api/v1/operators/{}", ada.id),
                Some(&admin_cookie),
                Some(
                    &json!({
                        "email": ada.email,
                        "display_name": "ada",
                        "is_super_admin": false,
                        "disabled": true
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(disable_reply.status, 200);
        let before_a = world.platform_audit().await.len();
        let replies = held.release().await;
        assert_eq!(refusal(&replies[0]), (401, "sign_in_failed".to_owned()));
        assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("disabled"));

        // Re-enable Ada.
        let reenable = world
            .call(
                "PUT",
                &format!("/api/v1/operators/{}", ada.id),
                Some(&admin_cookie),
                Some(
                    &json!({
                        "email": ada.email,
                        "display_name": "ada",
                        "is_super_admin": false,
                        "disabled": false
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(reenable.status, 200);

        // 4. OA-13 exact millisecond boundary (with `Wall::stop()`): expires_ms - 1 succeeds, expires_ms fails.
        let t0 = world.wall().stop();
        let (c_edge_ok, opts_ok, cc_ok, _) = begin_sign_in(world, None).await;
        let (c_edge_exp, opts_exp, cc_exp, _) = begin_sign_in(world, Some(&cc_ok)).await;
        world.wall().set_ms(t0 + CEREMONY_LIFE - 1);
        let cred_ok = ada_key2.assert(ORIGIN, &opts_ok, &Fault::default());
        let r_ok = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc_ok),
                Some(&json!({ "ceremony_id": c_edge_ok, "credential": cred_ok }).to_string()),
            )
            .await;
        assert_eq!(r_ok.status, 200, "1 ms before ceremony expiry");
        world.wall().set_ms(t0 + CEREMONY_LIFE);
        let cred_exp = ada_key2.assert(ORIGIN, &opts_exp, &Fault::default());
        let before_a = world.platform_audit().await.len();
        let r_exp = world
            .call(
                "POST",
                SIGN_IN_PASSKEY,
                Some(&cc_exp),
                Some(&json!({ "ceremony_id": c_edge_exp, "credential": cred_exp }).to_string()),
            )
            .await;
        assert_eq!(refusal(&r_exp), (401, "sign_in_failed".to_owned()));
        assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("ceremony"));

        // 5. OA-13 / MT-95: passkey sign-in held at platform audit chain head past ceremony expiry rolls back
        // the session & counter update and records `operator.sign_in_failed` (`ceremony`, target None).
        let t_head = world.wall().stop();
        let (c_head, opts_head, cc_head, _) = begin_sign_in(world, None).await;
        let mut head_tx = PlatformTx::begin(&world.db).await.expect("tx");
        head_tx.lock_audit_chain().await.expect("lock head");
        let cred_head = ada_key2.assert(ORIGIN, &opts_head, &Fault::default());
        let before_v = verifications(world);
        let head_body = json!({ "ceremony_id": c_head, "credential": cred_head }).to_string();
        let inflight = flight(world, "POST", SIGN_IN_PASSKEY, &cc_head, Some(&head_body));
        until_waiting(&world.db, 1).await;
        world.wall().set_ms(t_head + CEREMONY_LIFE);
        drop(head_tx);
        let head_reply = landed(inflight).await;
        assert_eq!(refusal(&head_reply), (401, "sign_in_failed".to_owned()));
        assert!(head_reply.header("set-cookie").is_none());
        assert_eq!(verifications(world) - before_v, 1, "must not spend decoy a second time");
        let last_entry = world.platform_audit().await.pop().expect("audit");
        assert_eq!(last_entry.entry.action, "operator.sign_in_failed");
        assert_eq!(last_entry.entry.target, Some(("operator".to_owned(), None)));
        assert_eq!(detail_of(&last_entry, "reason"), Some("ceremony"));

        // 6. OA-13 / MT-95: passkey step-up held at platform audit chain head past ceremony expiry rolls back
        // the proof and records `operator.step_up_failed` (`ceremony`).
        let ada_fresh = cookie_of(&r_ok);
        world.wall().advance_ms(PROOF);
        let t_su = world.wall().stop();
        let (c_su_head, opts_su_head, cc_su_head, _) = begin_step_up(world, &ada_fresh, None).await;
        let mut head_tx = PlatformTx::begin(&world.db).await.expect("tx");
        head_tx.lock_audit_chain().await.expect("lock head");
        let cred_su_head = ada_key2.assert(ORIGIN, &opts_su_head, &Fault::default());
        let su_head_cookie = cookies(&ada_fresh, &cc_su_head);
        let su_head_body = json!({ "ceremony_id": c_su_head, "credential": cred_su_head }).to_string();
        let inflight_su = flight(world, "POST", STEP_UP_PASSKEY, &su_head_cookie, Some(&su_head_body));
        until_waiting(&world.db, 1).await;
        world.wall().set_ms(t_su + CEREMONY_LIFE);
        drop(head_tx);
        let su_head_reply = landed(inflight_su).await;
        assert_eq!(refusal(&su_head_reply), (403, "step_up_failed".to_owned()));
        let last_entry = world.platform_audit().await.pop().expect("audit");
        assert_eq!(last_entry.entry.action, "operator.step_up_failed");
        assert_eq!(detail_of(&last_entry, "reason"), Some("ceremony"));
        // Proof was NOT refreshed!
        let who = session_info(&world.call("GET", SIGN_IN, Some(&ada_fresh), None).await);
        assert_eq!(who.step_up_until_ms, None);

        // 7. OA-14 / OA-89: passkey step-up held at body while session signs out -> 401, ceremony NOT consumed,
        // no `operator.step_up_failed` written.
        let (c_so, opts_so, cc_so, _) = begin_step_up(world, &ada_fresh, None).await;
        let cred_so = ada_key2.assert(ORIGIN, &opts_so, &Fault::default());
        let so_body = json!({ "ceremony_id": c_so, "credential": cred_so }).to_string();
        let held = hold(
            world.server.address(Listener::Operator),
            &[operator_request("POST", STEP_UP_PASSKEY, Some(&cookies(&ada_fresh, &cc_so)), Some(&so_body))],
        )
        .await;
        until("step-up body arriving", || bodies_arriving(world) == 1).await;
        assert_eq!(world.call("DELETE", SIGN_IN, Some(&ada_fresh), None).await.status, 204);
        let before_a = world.platform_audit().await.len();
        let replies = held.release().await;
        assert_eq!(refusal(&replies[0]), (401, "unauthenticated".to_owned()));
        assert!(entries_since(world, before_a).await.is_empty(), "signed-out step-up writes no audit entry");

        // 8. OA-89: two concurrent finishes of one `sign_in` ceremony -> exactly one succeeds and one fails.
        for _ in 0..4 {
            let (cid, opts, cc, _) = begin_sign_in(world, None).await;
            let cred = ada_key2.assert(ORIGIN, &opts, &Fault::default());
            let body = json!({ "ceremony_id": cid, "credential": cred }).to_string();
            let reqs = [
                operator_request("POST", SIGN_IN_PASSKEY, Some(&cc), Some(&body)),
                operator_request("POST", SIGN_IN_PASSKEY, Some(&cc), Some(&body)),
            ];
            let held = hold(world.server.address(Listener::Operator), &reqs).await;
            let replies = held.release().await;
            let wins = replies.iter().filter(|reply| reply.status == 200).count();
            let loses = replies.iter().filter(|reply| reply.status == 401).count();
            assert_eq!((wins, loses), (1, 1), "exactly one sign-in wins: {replies:?}");
        }

        // 8a. Post-`passkey_of` (`turn_operator = Some`) races while blocked at `lock_operator`:
        // (i) ceremony expires while waiting at `lock_operator` -> 401 (`ceremony`, target None, 1 verification);
        // (ii) backwards clock jump while waiting at `lock_operator` rolls back so `consumed_at` is NOT kept;
        // (iii) passkey removed while waiting at `lock_operator` -> 401 (`unknown_credential`).
        {
            let t_lock = world.wall().stop();
            let (cid_exp, opts_exp, cc_exp, _) = begin_sign_in(world, None).await;
            let cred_exp = ada_key2.assert(ORIGIN, &opts_exp, &Fault::default());
            let body_exp = json!({ "ceremony_id": cid_exp, "credential": cred_exp }).to_string();
            let mut blocker = PlatformTx::begin(&world.db).await.expect("tx");
            blocker.lock_operator(&ada.id).await.expect("lock ada");
            let before_v = verifications(world);
            let before_a = world.platform_audit().await.len();
            let inflight = flight(world, "POST", SIGN_IN_PASSKEY, &cc_exp, Some(&body_exp));
            until("passkey sign-in took Ada's turn", || world.state().0.turns.is_held(&ada.id)).await;
            until_waiting(&world.db, 1).await;
            world.wall().set_ms(t_lock + CEREMONY_LIFE);
            drop(blocker);
            let reply = landed(inflight).await;
            assert_eq!(refusal(&reply), (401, "sign_in_failed".to_owned()));
            assert_eq!(verifications(world) - before_v, 1);
            let entry = entries_since(world, before_a).await.pop().expect("audit");
            assert_eq!(entry.entry.target, Some(("operator".to_owned(), None)));
            assert_eq!(detail_of(&entry, "reason"), Some("ceremony"));
        }
        {
            let t_back = world.wall().stop();
            let (cid_back, opts_back, cc_back, _) = begin_sign_in(world, None).await;
            let cred_back = ada_key2.assert(ORIGIN, &opts_back, &Fault::default());
            let body_back = json!({ "ceremony_id": cid_back, "credential": cred_back }).to_string();
            let mut blocker = PlatformTx::begin(&world.db).await.expect("tx");
            blocker.lock_operator(&ada.id).await.expect("lock ada");
            let before_a = world.platform_audit().await.len();
            let inflight = flight(world, "POST", SIGN_IN_PASSKEY, &cc_back, Some(&body_back));
            until("backwards-jump sign-in took Ada's turn", || world.state().0.turns.is_held(&ada.id)).await;
            until_waiting(&world.db, 1).await;
            world.wall().set_ms(t_back - 1_000);
            drop(blocker);
            let reply = landed(inflight).await;
            assert_eq!(refusal(&reply), (401, "sign_in_failed".to_owned()));
            assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("ceremony"));
            // Restoring the clock proves `consumed_at` was rolled back and the ceremony still works (OA-14).
            world.wall().set_ms(t_back + 1_000);
            let retry = world.call("POST", SIGN_IN_PASSKEY, Some(&cc_back), Some(&body_back)).await;
            assert_eq!(retry.status, 200, "ceremony survived backwards clock jump: {}", retry.text());
            let ada_live = cookie_of(&retry);
            let mut ada_key3 = Authenticator::new("ada-race-3");
            let (ada_pk3, _) = register_passkey(world, &ada_live, &mut ada_key3, "Ada 3").await;
            let (cid_rm, opts_rm, cc_rm, _) = begin_sign_in(world, None).await;
            let cred_rm = ada_key3.assert(ORIGIN, &opts_rm, &Fault::default());
            let body_rm = json!({ "ceremony_id": cid_rm, "credential": cred_rm }).to_string();
            let mut blocker = PlatformTx::begin(&world.db).await.expect("tx");
            blocker.lock_operator(&ada.id).await.expect("lock ada");
            let before_a = world.platform_audit().await.len();
            let inflight = flight(world, "POST", SIGN_IN_PASSKEY, &cc_rm, Some(&body_rm));
            until("remove-race sign-in took Ada's turn", || world.state().0.turns.is_held(&ada.id)).await;
            until_waiting(&world.db, 1).await;
            assert!(blocker.remove_passkey(&ada.id, &ada_pk3.id).await.expect("delete").is_some());
            blocker.commit().await.expect("commit");
            let reply = landed(inflight).await;
            assert_eq!(refusal(&reply), (401, "sign_in_failed".to_owned()));
            assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("unknown_credential"));

            // 8b. OA-77: passkey inserted AFTER `passkey_of` returned None takes no turn and fails at OA-55
            // (`unknown_credential`) rather than signing in without holding the turn and operator row.
            {
                let mut ada_late = Authenticator::new("ada-late");
                let (cid_late, opts_late, cc_late, _) = begin_sign_in(world, None).await;
                let late_browser = crate::ceremony::Browser::parse(cc_late.split_once('=').expect("cookie").1)
                    .expect("browser")
                    .sha256();
                let mut ada_handle = [0_u8; 16];
                let mut digits = ada.id.as_str().bytes().filter_map(|b| char::from(b).to_digit(16));
                for slot in &mut ada_handle {
                    *slot = u8::try_from(digits.next().unwrap_or(0) * 16 + digits.next().unwrap_or(0)).unwrap_or(0);
                }
                let cred_late = ada_late.assert(
                    ORIGIN,
                    &opts_late,
                    &Fault { user_handle: Some(ada_handle.to_vec()), ..Fault::default() },
                );
                let body_late = json!({ "ceremony_id": cid_late, "credential": cred_late }).to_string();

                // Lock the `sign_in` ceremony row in an uncommitted transaction so the sign-in blocks right
                // after `passkey_of` returns `None`.
                let mut hold_ceremony = PlatformTx::begin(&world.db).await.expect("tx");
                let held_row = hold_ceremony
                    .consume_ceremony(
                        &cid_late,
                        CeremonyPurpose::SignIn,
                        &late_browser,
                        &CeremonyBinding::Browser,
                        world.wall().now_ms(),
                    )
                    .await
                    .expect("consume");
                assert!(held_row.is_some());

                let before_a = world.platform_audit().await.len();
                let inflight = flight(world, "POST", SIGN_IN_PASSKEY, &cc_late, Some(&body_late));
                until_waiting(&world.db, 1).await;
                assert!(!world.state().0.turns.is_held(&ada.id), "late-insert sign-in holds no turn");

                // Register `ada_late` for Ada while the sign-in is blocked at `consume_ceremony`.
                register_passkey(world, &ada_live, &mut ada_late, "Ada Late").await;
                // Roll back `hold_ceremony` so the sign-in now consumes `cid_late` and sees the newly stored key.
                drop(hold_ceremony);
                let reply = landed(inflight).await;
                assert_eq!(refusal(&reply), (401, "sign_in_failed".to_owned()));
                let added = entries_since(world, before_a).await;
                let failed =
                    added.iter().find(|e| e.entry.action == "operator.sign_in_failed").expect("sign_in_failed");
                assert_eq!(detail_of(failed, "reason"), Some("unknown_credential"));
            }

            // 8c. `step_up_passkey` head-lock dual expiry: when BOTH the session and ceremony expire while
            // waiting at `platform_audit_chain_head`, session expiry takes precedence (`401 unauthenticated`,
            // no failure audit).
            {
                let (c_dual, opts_dual, cc_dual, _) = begin_step_up(world, &ada_live, None).await;
                let mut head_tx = PlatformTx::begin(&world.db).await.expect("tx");
                head_tx.lock_audit_chain().await.expect("lock head");
                let cred_dual = ada_key2.assert(ORIGIN, &opts_dual, &Fault::default());
                let dual_cookie = cookies(&ada_live, &cc_dual);
                let dual_body = json!({ "ceremony_id": c_dual, "credential": cred_dual }).to_string();
                let before_a = world.platform_audit().await.len();
                let inflight = flight(world, "POST", STEP_UP_PASSKEY, &dual_cookie, Some(&dual_body));
                until_waiting(&world.db, 1).await;
                // Advance past both ceremony lifetime (10 min) and session lifetime (12 hours).
                world.wall().advance_ms(24 * 60 * 60 * 1_000);
                drop(head_tx);
                let reply = landed(inflight).await;
                assert_eq!(refusal(&reply), (401, "unauthenticated".to_owned()));
                assert!(
                    entries_since(world, before_a).await.is_empty(),
                    "expired session writes no operator.step_up_failed"
                );
            }
        }

        // 9. OA-89: passkey sign-in held while recovery runs -> 401 (`unknown_credential`), no session created.
        let admin_cookie = world.session(&admin).await;
        let (cid_rec, opts_rec, cc_rec, _) = begin_sign_in(world, None).await;
        let cred_rec = ada_key2.assert(ORIGIN, &opts_rec, &Fault::default());
        let rec_body = json!({ "ceremony_id": cid_rec, "credential": cred_rec }).to_string();
        let held = hold(
            world.server.address(Listener::Operator),
            &[operator_request("POST", SIGN_IN_PASSKEY, Some(&cc_rec), Some(&rec_body))],
        )
        .await;
        until("recovery sign-in body arriving", || bodies_arriving(world) == 1).await;
        let recover = world
            .call(
                "POST",
                &format!("/api/v1/operators/{}/setup-token", ada.id),
                Some(&admin_cookie),
                Some(r#"{"recover":true,"setup_lifetime_s":null}"#),
            )
            .await;
        assert_eq!(recover.status, 201, "recover ada: {}", recover.text());
        let before_a = world.platform_audit().await.len();
        let replies = held.release().await;
        assert_eq!(refusal(&replies[0]), (401, "sign_in_failed".to_owned()));
        assert_eq!(detail_of(&entries_since(world, before_a).await[0], "reason"), Some("unknown_credential"));

        assert_audit_chains_intact(world).await;
        owned.stop().await;

        // 10. MT-95: `step_up_passkey` head-lock ceremony expiry keeps its single turn when recording
        // `operator.step_up_failed` — even when the operator's turn wait queue is full (`per_operator == 1`).
        let tight = Bounds { turn_waiting_per_operator: 1, ..roomy_bounds() };
        let Some(tight_owned) = World::start_with_pool(tight, 4).await else { return };
        let tw = &tight_owned;
        let eve = tw.operator("eve", false).await;
        let eve_session = tw.session(&eve).await;
        let mut eve_key = Authenticator::new("eve-turn");
        register_passkey(tw, &eve_session, &mut eve_key, "Eve").await;
        let t_tight = tw.wall().stop();
        let (c_tight, opts_tight, cc_tight, _) = begin_step_up(tw, &eve_session, None).await;
        let mut head_tx = PlatformTx::begin(&tw.db).await.expect("tx");
        head_tx.lock_audit_chain().await.expect("lock head");
        let cred_tight = eve_key.assert(ORIGIN, &opts_tight, &Fault::default());
        let tight_cookie = cookies(&eve_session, &cc_tight);
        let tight_body = json!({ "ceremony_id": c_tight, "credential": cred_tight }).to_string();
        let inflight_su = flight(tw, "POST", STEP_UP_PASSKEY, &tight_cookie, Some(&tight_body));
        until("step-up holds Eve's turn", || tw.state().0.turns.is_held(&eve.id)).await;
        until_waiting(&tw.db, 1).await;
        // Fill Eve's turn wait queue (`1/1`) while `inflight_su` waits at the audit chain head.
        let waiter = flight(tw, "POST", STEP_UP_PASSKEY_OPTIONS, &eve_session, Some("{}"));
        until("Eve's turn queue is full", || tw.state().0.turns.waiting_for(&eve.id) == 1).await;
        let before_a = tw.platform_audit().await.len();
        tw.wall().set_ms(t_tight + CEREMONY_LIFE);
        drop(head_tx);
        let su_reply = landed(inflight_su).await;
        assert_eq!(refusal(&su_reply), (403, "step_up_failed".to_owned()));
        let waiter_reply = landed(waiter).await;
        assert_eq!(waiter_reply.status, 200, "queued waiter succeeded after step-up finished: {}", waiter_reply.text());
        let added = entries_since(tw, before_a).await;
        let failed = added.iter().find(|e| e.entry.action == "operator.step_up_failed").expect("step_up_failed");
        assert_eq!(detail_of(failed, "reason"), Some("ceremony"));
        assert_audit_chains_intact(tw).await;
        tight_owned.stop().await;
    });
}

/// Deterministic 32-byte value for a fixture label (`b1`, `s1`, etc.).
fn fixture_bytes(label: &str) -> [u8; 32] {
    sha256(format!("oa-83-socket-fixture:{label}").as_bytes())
}

#[test]
fn oa_83_every_sign_in_and_step_up_fixture_gets_its_expect_through_real_sockets() {
    ownrmm_db::testing::run(async {
        let parsed: serde_json::Value = serde_json::from_str(FIXTURES).expect("cases.json");
        let fixture_origin = parsed["relying_party"]["origin"].as_str().expect("origin");
        let Some(owned) = World::start_at_origin(roomy_bounds(), fixture_origin).await else { return };
        let world = &owned;

        let cases = parsed["cases"].as_array().expect("cases array");
        let mut run_count = 0_usize;
        let mut sign_in_count = 0_usize;
        let mut step_up_count = 0_usize;
        let mut created_operators: HashMap<String, Id> = HashMap::new();
        let mut operator_emails: HashMap<Id, String> = HashMap::new();

        for case in cases {
            let presented = &case["presented"];
            let presented_purpose = presented["purpose"].as_str().expect("presented.purpose");
            if !matches!(presented_purpose, "sign_in" | "step_up") {
                continue;
            }
            let name = case["name"].as_str().expect("name");
            let expect = case["expect"].as_str().expect("expect");
            let now_ms = case["now_ms"].as_u64().expect("now_ms");

            // Seed operators, passkeys, sessions and ceremony record for this case through `PlatformTx`.
            let mut op_ids_by_name: HashMap<String, Id> = HashMap::new();
            let mut session_ids_by_name: HashMap<String, Id> = HashMap::new();
            let mut session_cookies_by_name: HashMap<String, String> = HashMap::new();

            // Clear previous case's passkeys & sessions across every operator we have created so far.
            for op_id in created_operators.values() {
                let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
                tx.lock_operator(op_id).await.expect("lock");
                tx.revoke_sessions(op_id, now_ms).await.expect("revoke");
                tx.remove_sign_in_methods(op_id).await.expect("remove methods");
                tx.commit().await.expect("clean commit");
            }

            // Ensure every operator named by this case exists with the case's exact `disabled` flag and passkeys.
            let ops = case["operators"].as_array().expect("operators");
            for op in ops {
                let op_name = op["name"].as_str().expect("op name");
                let handle_bytes = b64_decode(op["user_handle"].as_str().expect("handle"), 16).expect("16 bytes");
                let op_id = Id::from_bytes(handle_bytes.try_into().expect("16 bytes"));
                let disabled = op["disabled"].as_bool().expect("disabled");
                let email = format!("{op_name}@fixture.test");

                let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
                if tx.operator(&op_id).await.expect("lookup").is_none() {
                    tx.create_operator(&NewOperator {
                        id: op_id.clone(),
                        email: email.clone(),
                        display_name: op_name.to_owned(),
                        is_super_admin: false,
                        created_ms: 1_700_000_000_000,
                    })
                    .await
                    .expect("create op");
                    created_operators.insert(op_name.to_owned(), op_id.clone());
                    operator_emails.insert(op_id.clone(), email.clone());
                } else {
                    tx.lock_operator(&op_id).await.expect("lock op");
                    let change = OperatorChange {
                        email: operator_emails[&op_id].clone(),
                        display_name: op_name.to_owned(),
                        is_super_admin: false,
                        disabled,
                    };
                    tx.change_operator(&op_id, &change, now_ms).await.expect("change op");
                }
                tx.commit().await.expect("op commit");

                if disabled && tx_is_not_disabled(world, &op_id).await {
                    let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
                    tx.disable_operator(&op_id, now_ms).await.expect("disable");
                    tx.commit().await.expect("disable commit");
                }

                // Store passkeys for this operator.
                let pks = op["passkeys"].as_array().expect("passkeys");
                if !pks.is_empty() {
                    let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
                    tx.lock_operator(&op_id).await.expect("lock op");
                    for (idx, pk) in pks.iter().enumerate() {
                        let new_pk = NewPasskey {
                            id: new_id().expect("pk id"),
                            operator: op_id.clone(),
                            credential_id: b64_decode(pk["id"].as_str().expect("id"), 1023).expect("cred id"),
                            public_key: b64_decode(pk["public_key"].as_str().expect("pk"), 1024).expect("pub key"),
                            sign_count: u32::try_from(pk["sign_count"].as_u64().expect("sc")).expect("u32"),
                            backup_eligible: pk["backup_eligible"].as_bool().expect("be"),
                            backup_state: pk["backup_state"].as_bool().expect("bs"),
                            label: format!("fixture-{idx}"),
                            created_ms: 1_700_000_000_000,
                        };
                        let stored = tx.store_passkey(&new_pk, 10).await.expect("store passkey");
                        assert_eq!(stored, ownrmm_db::platform::StoredPasskey::Stored, "{name}");
                    }
                    tx.commit().await.expect("pks commit");
                }
                op_ids_by_name.insert(op_name.to_owned(), op_id);
            }

            // Create sessions named by this case.
            for sess in case["sessions"].as_array().expect("sessions") {
                let s_name = sess["name"].as_str().expect("s name");
                let op_name = sess["operator"].as_str().expect("s op");
                let op_id = op_ids_by_name[op_name].clone();
                let s_id = new_id().expect("s id");
                let tok = Token::new(random_bytes().expect("token"));
                let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
                tx.create_session(&NewSession {
                    id: s_id.clone(),
                    operator: op_id,
                    token_sha256: tok.sha256(),
                    created_ms: now_ms.saturating_sub(60_000),
                    expires_ms: now_ms + 43_200_000,
                    step_up_ms: None,
                })
                .await
                .expect("create session");
                tx.commit().await.expect("session commit");
                let cookie_str =
                    tok.set_cookie(43_200).to_str().expect("ascii").split(';').next().expect("cookie").to_owned();
                session_ids_by_name.insert(s_name.to_owned(), s_id);
                session_cookies_by_name.insert(s_name.to_owned(), cookie_str);
            }

            // Seed the ceremony record if present.
            let ceremony_id = new_id().expect("ceremony id");
            if let Some(rec) = case["ceremony_record"].as_object() {
                let rec_purpose = match rec["purpose"].as_str().expect("rec purpose") {
                    "sign_in" => CeremonyPurpose::SignIn,
                    "step_up" => CeremonyPurpose::StepUp,
                    other => panic!("{name}: unexpected ceremony_record purpose {other}"),
                };
                let challenge: [u8; 32] =
                    b64_decode(rec["challenge"].as_str().expect("challenge"), 32).expect("32").try_into().expect("32");
                let rec_browser = Browser::new(fixture_bytes(rec["browser"].as_str().expect("browser")));
                let issued_ms = rec["issued_ms"].as_u64().expect("issued_ms");
                let expires_ms = rec["expires_ms"].as_u64().expect("expires_ms");
                let binding = match rec_purpose {
                    CeremonyPurpose::SignIn => CeremonyBinding::Browser,
                    CeremonyPurpose::StepUp => {
                        let s_id = session_ids_by_name[rec["session"].as_str().expect("rec session")].clone();
                        let o_id = op_ids_by_name[rec["operator"].as_str().expect("rec op")].clone();
                        CeremonyBinding::Session { session: s_id, operator: o_id }
                    }
                    _ => unreachable!(),
                };
                let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
                if let Some(op_id) = binding.operator() {
                    tx.lock_operator(op_id).await.expect("lock op for ceremony");
                }
                tx.begin_ceremony(
                    &NewCeremony {
                        id: ceremony_id.clone(),
                        purpose: rec_purpose,
                        browser_sha256: rec_browser.sha256(),
                        binding: binding.clone(),
                        challenge: Some(challenge),
                        carries: CeremonyCarries::Nothing,
                        begun_ms: issued_ms,
                        expires_ms,
                    },
                    CeremonyBounds::OA_16,
                )
                .await
                .expect("begin fixture ceremony");
                if rec["consumed"].as_bool().expect("consumed") {
                    let consumed = tx
                        .consume_ceremony(&ceremony_id, rec_purpose, &rec_browser.sha256(), &binding, issued_ms)
                        .await
                        .expect("consume fixture ceremony");
                    assert!(consumed.is_some(), "{name}: pre-consuming fixture ceremony");
                }
                tx.commit().await.expect("ceremony commit");
            }

            // Set the wall clock to the fixture's exact `now_ms`.
            world.wall().set_ms(now_ms);

            // Build cookies and send the HTTP request over real sockets.
            let pres_browser = Browser::new(fixture_bytes(presented["browser"].as_str().expect("p browser")));
            let pres_ceremony_cookie =
                pres_browser.set_cookie(600).to_str().expect("ascii").split(';').next().expect("cookie").to_owned();
            let (path, cookie_header) = match presented_purpose {
                "sign_in" => {
                    sign_in_count += 1;
                    (SIGN_IN_PASSKEY, pres_ceremony_cookie)
                }
                "step_up" => {
                    step_up_count += 1;
                    let s_name = presented["session"].as_str().expect("p session");
                    (STEP_UP_PASSKEY, cookies(&session_cookies_by_name[s_name], &pres_ceremony_cookie))
                }
                _ => unreachable!(),
            };

            let req_body = json!({ "ceremony_id": ceremony_id, "credential": case["response"] }).to_string();
            let built = request("POST", path)
                .origin(fixture_origin)
                .header("cookie", &cookie_header)
                .header("content-type", "application/json")
                .payload(Payload::Sized(req_body.into_bytes()));

            let ver_before = verifications(world);
            let audit_before = world.platform_audit().await.len();
            let reply = world.server.via_proxy(Listener::Operator, built).await;
            let ver_delta = verifications(world) - ver_before;
            let added = entries_since(world, audit_before).await;

            assert_eq!(ver_delta, 1, "{name}: every assertion fixture costs exactly one verification");
            assert_eq!(added.len(), 1, "{name}: every assertion fixture writes exactly one audit entry");

            if expect == "accept" {
                assert_eq!(reply.status, 200, "{name}: expected 200, got {} {}", reply.status, reply.text());
                let expected_action =
                    if presented_purpose == "sign_in" { "operator.sign_in" } else { "operator.step_up" };
                assert_eq!(added[0].entry.action, expected_action, "{name}");
                assert_eq!(detail_of(&added[0], "method"), Some("passkey"), "{name}");
                // Check stored passkey counter and backup_state match `case["accepted"]`.
                let accepted = &case["accepted"];
                let expected_op = &op_ids_by_name[accepted["operator"].as_str().expect("acc op")];
                let expected_cred =
                    b64_decode(accepted["credential_id"].as_str().expect("acc cid"), 1023).expect("cid");
                let expected_sc = u32::try_from(accepted["sign_count"].as_u64().expect("acc sc")).expect("u32");
                let expected_bs = accepted["backup_state"].as_bool().expect("acc bs");
                let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
                let pk = tx.passkey_by_credential(&expected_cred).await.expect("pk").expect("stored pk");
                assert_eq!(pk.operator, *expected_op, "{name}");
                assert_eq!(pk.sign_count, expected_sc, "{name}: sign_count");
                assert_eq!(pk.backup_state, expected_bs, "{name}: backup_state");
                assert_eq!(pk.last_used_ms, Some(now_ms), "{name}: last_used_ms");
            } else {
                let (expected_status, expected_code, expected_action) = if presented_purpose == "sign_in" {
                    (401, "sign_in_failed", "operator.sign_in_failed")
                } else {
                    (403, "step_up_failed", "operator.step_up_failed")
                };
                assert_eq!(refusal(&reply), (expected_status, expected_code.to_owned()), "{name}");
                assert_eq!(added[0].entry.action, expected_action, "{name}");
                assert_eq!(detail_of(&added[0], "method"), Some("passkey"), "{name}");
                assert_eq!(
                    detail_of(&added[0], "reason"),
                    Some(expect),
                    "{name}: expected reason {expect}, got {:?}",
                    added[0].entry.detail
                );
            }
            run_count += 1;
        }

        // All 105 sign_in (97) and step_up (8) cases from cases.json ran through real sockets.
        assert_eq!((sign_in_count, step_up_count, run_count), (97, 8, 105));
        assert_audit_chains_intact(world).await;
        owned.stop().await;
    });
}

async fn tx_is_not_disabled(world: &World, id: &Id) -> bool {
    let mut tx = PlatformTx::begin(&world.db).await.expect("op");
    tx.operator(id).await.expect("op").is_some_and(|op| !op.disabled)
}

#[test]
fn oa_9_oa_13_mt_95_setup_commit_rejects_backward_clock_and_unconsumed_passkey_error_skips_commit() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;
        let t0 = 1_800_000_000_000u64;
        world.wall().set_ms(t0);
        world.wall().stop();

        let admin = world.operator("setup-clock-admin", true).await;
        let admin_cookie = world.session(&admin).await;

        // Create operator 1 with setup token issued at t0 (valid 1 hour).
        let create1 = world
            .call(
                "POST",
                "/api/v1/operators",
                Some(&admin_cookie),
                Some(
                    &json!({
                        "email": "setup-clock-1@example.test",
                        "display_name": "Setup Clock 1",
                        "is_super_admin": false,
                        "setup_lifetime_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(create1.status, 201, "{}", create1.text());
        let created1: serde_json::Value = serde_json::from_slice(&create1.body).expect("json");
        let token1 = created1["setup_token"].as_str().expect("setup_token").to_owned();
        let t_issued = world.now_ms();

        // Advance clock to t_issued + 5_000 and begin setup/password ceremony (begun_ms = t_issued + 5_000).
        world.wall().set_ms(t_issued + 5_000);
        let begin = world
            .call(
                "POST",
                "/api/v1/setup/password",
                None,
                Some(&json!({ "setup_token": token1, "new_password": "a strong setup password 123" }).to_string()),
            )
            .await;
        assert_eq!(begin.status, 200, "{}", begin.text());
        let ceremony_cookie = ceremony_cookie_of(&begin);
        let pending: serde_json::Value = serde_json::from_slice(&begin.body).expect("pending");
        let ceremony_id = pending["ceremony_id"].as_str().expect("cid").to_owned();
        let totp_secret = pending["totp_secret"].as_str().expect("seed");
        let mut bits = 0u64;
        let mut count = 0u32;
        let mut raw = Vec::new();
        for ch in totp_secret.bytes() {
            let val = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".iter().position(|b| *b == ch).expect("base32") as u64;
            bits = (bits << 5) | val;
            count += 5;
            if count >= 8 {
                count -= 8;
                raw.push((bits >> count) as u8);
            }
        }
        let seed = ownrmm_db::credentials::TotpSeed::from_opened(&raw).expect("seed");
        let code = seed.code_text_at(ownrmm_db::credentials::TotpSeed::step_at(t_issued + 5_000));

        // Hold platform audit chain head so Setup::commit pauses before re-reading the wall clock.
        let mut hold = PlatformTx::begin(&world.db).await.expect("hold");
        hold.lock_audit_chain().await.expect("lock head");

        let confirm_body = json!({ "setup_token": token1, "ceremony_id": ceremony_id, "totp": code }).to_string();
        let in_flight = flight(world, "POST", "/api/v1/setup/password/confirm", &ceremony_cookie, Some(&confirm_body));
        until_waiting(&world.db, 1).await;

        // Step clock backward into [token.issued_ms, ceremony.begun_ms) = t_issued + 2_000, then release head!
        world.wall().set_ms(t_issued + 2_000);
        drop(hold);
        let reply = in_flight.await.expect("join");
        assert_eq!(
            refusal(&reply),
            (403, "step_up_failed".to_owned()),
            "OA-9 / OA-13: Setup::commit must reject now_ms < ceremony.begun_ms, got {} {}",
            reply.status,
            reply.text()
        );

        // Part B: unconsumed POST /api/v1/setup/passkey (unknown ceremony_id) must NOT call setup.commit or
        // wait on app.audit_chain_heads or write a spurious operator.setup_failed entry!
        world.wall().set_ms(t_issued + 10_000);
        let audits_before = world.platform_audit().await.len();
        let mut hold2 = PlatformTx::begin(&world.db).await.expect("hold2");
        hold2.lock_audit_chain().await.expect("lock head 2");
        let bad_passkey_body = json!({
            "setup_token": token1,
            "ceremony_id": new_id().expect("unknown cid"),
            "label": "Test Key",
            "credential": {
                "id": "AA",
                "rawId": "AA",
                "type": "public-key",
                "response": { "clientDataJSON": "AA", "attestationObject": "AA" }
            }
        })
        .to_string();
        let unconsumed = tokio::time::timeout(
            Duration::from_secs(2),
            world.call("POST", SETUP_PASSKEY, None, Some(&bad_passkey_body)),
        )
        .await
        .expect("unconsumed /setup/passkey failure must not call setup.commit or block on audit chain");
        drop(hold2);
        assert_eq!(refusal(&unconsumed), (400, "passkey_refused".to_owned()));
        assert_eq!(
            world.platform_audit().await.len(),
            audits_before,
            "unconsumed /setup/passkey failure must write 0 audit entries"
        );

        owned.stop().await;
    });
}
