//! Signing in, sessions and their limits, on real sockets and a real database (TM-22, TM-25, TM-34).

use std::sync::atomic::Ordering;

use ownrmm_db::platform::{self, PlatformTx};
use ownrmm_proto::api::SessionInfo;
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::sha256;

use super::world::{World, actions, cookie_of, detail_of};
use super::*;
use crate::ratelimit::Rule;
use crate::session::{COOKIE_NAME, Token};

fn info(reply: &Reply) -> SessionInfo {
    serde_json::from_slice(&reply.body).expect("a SessionInfo body")
}

#[test]
fn tm_22_a_password_and_a_code_together_sign_in_and_neither_does_alone() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        // A fresh instance has no operator, and no route makes one: a sign-in simply fails.
        let nobody = serde_json::json!({ "email": "admin@example.test", "password": "admin", "totp": "000000" });
        let reply = world.call("POST", "/api/v1/session", None, Some(&nobody.to_string())).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (401, "sign_in_failed"));

        let ada = world.operator("ada", true).await;
        // Both factors, in one request.
        let started = world.now_ms();
        let reply = world.sign_in(&ada).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        assert_baseline_headers(&reply);
        let set_cookie = reply.header("set-cookie").expect("a session cookie");
        let token_text = set_cookie.strip_prefix(&format!("{COOKIE_NAME}=")).expect("the cookie's name");
        let (token_text, attributes) = token_text.split_once("; ").expect("attributes");
        assert_eq!(attributes, "Path=/; Max-Age=43200; Secure; HttpOnly; SameSite=Lax");
        let signed_in = info(&reply);
        assert_eq!(
            (signed_in.operator.id.clone(), signed_in.operator.email.as_str()),
            (ada.id.clone(), "ada@example.test")
        );
        assert!(signed_in.operator.is_super_admin && signed_in.tenants.is_empty());
        assert!(signed_in.expires_ms >= started + 43_200_000 && signed_in.expires_ms < started + 43_300_000);
        // Signing in proved the second factor: high-risk actions are open for five minutes.
        let until = signed_in.step_up_until_ms.expect("a fresh proof");
        assert_eq!(until + 43_200_000 - 300_000, signed_in.expires_ms);
        // The token never appears in the body.
        assert!(!reply.text().contains(token_text));

        // The database holds the token's SHA-256 and nothing that signs anyone in.
        let token = Token::parse(token_text).expect("43 characters of base64url");
        let stored =
            platform::session_by_token(&world.db, &token.sha256()).await.expect("the lookup").expect("a session");
        assert_eq!(stored.operator.id, ada.id);
        let as_text = sha256(token_text.as_bytes());
        assert_eq!(platform::session_by_token(&world.db, &as_text).await.expect("the lookup"), None);

        // The cookie is the session.
        let cookie = cookie_of(&reply);
        let reply = world.call("GET", "/api/v1/session", Some(&cookie), None).await;
        assert_eq!(reply.status, 200);
        assert_eq!(info(&reply), signed_in);
        for not_a_session in [
            None,
            Some(format!("{COOKIE_NAME}=")),
            Some(format!("{COOKIE_NAME}={}", "A".repeat(43))),
            Some(format!("{COOKIE_NAME}={token_text}x")),
            Some(format!("{cookie}; {cookie}")),
            Some(format!("session={token_text}")),
        ] {
            let reply = world.call("GET", "/api/v1/session", not_a_session.as_deref(), None).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (401, "unauthenticated"), "{not_a_session:?}");
            assert_baseline_headers(&reply);
        }

        // Neither factor alone, a wrong one of either, and the same code twice.
        let attempt = |password: String, code: String| {
            let body = World::sign_in_body(&ada, &password, &code);
            async move { world.call("POST", "/api/v1/session", None, Some(&body)).await }
        };
        let used = world.code(&ada);
        let replayed = attempt(ada.password.clone(), used).await;
        let fresh = world.next_code(&ada);
        let wrong_password = attempt("ada: a wrong password".to_owned(), fresh.clone()).await;
        let wrong_code =
            attempt(ada.password.clone(), if fresh == "000000" { "000001" } else { "000000" }.to_owned()).await;
        let no_code = attempt(ada.password.clone(), String::new()).await;
        for reply in [&replayed, &wrong_password, &wrong_code, &no_code] {
            assert_eq!((reply.status, error_code(reply).as_str()), (401, "sign_in_failed"));
            assert!(reply.header("set-cookie").is_none());
        }
        // The wrong password did not spend the code: with the right one it still signs in, once.
        assert_eq!(attempt(ada.password.clone(), fresh.clone()).await.status, 200);
        assert_eq!(attempt(ada.password.clone(), fresh).await.status, 401);
        // A request that carries no code at all is not a sign-in request.
        let missing = serde_json::json!({ "email": ada.email, "password": ada.password }).to_string();
        let reply = world.call("POST", "/api/v1/session", None, Some(&missing)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"));
        // An operator with a password and no second factor cannot sign in: the password alone is not enough,
        // whatever is sent as the code.
        let pat = ownrmm_db::platform::NewOperator {
            id: crate::entropy::new_id().expect("an identifier"),
            email: "pat@example.test".to_owned(),
            display_name: "Pat".to_owned(),
            is_super_admin: false,
            created_ms: world.now_ms(),
        };
        let hash = ownrmm_db::credentials::PasswordHash::create(
            b"pat: a long password",
            [9; 16],
            ownrmm_db::credentials::PasswordParams { memory_kib: 64, passes: 1, lanes: 1 },
        )
        .expect("a hash");
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        tx.create_operator(&pat).await.expect("an operator");
        tx.set_password(&pat.id, &hash, world.now_ms()).await.expect("a password");
        tx.commit().await.expect("a commit");
        for code in ["", "000000", "123456"] {
            let body = serde_json::json!({ "email": pat.email, "password": "pat: a long password", "totp": code });
            let reply = world.call("POST", "/api/v1/session", None, Some(&body.to_string())).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (401, "sign_in_failed"), "{code:?}");
        }

        // A sign-in is a request that changes something: it needs the console's origin (TM-27).
        let body = World::sign_in_body(&ada, &ada.password, &world.next_code(&ada));
        let no_origin = request("POST", "/api/v1/session").payload(client::Payload::Sized(body.clone().into_bytes()));
        let reply = world.server.via_proxy(Listener::Operator, no_origin).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "origin_refused"));
        let elsewhere = request("POST", "/api/v1/session")
            .origin("https://evil.example.test")
            .payload(client::Payload::Sized(body.into_bytes()));
        assert_eq!(world.server.via_proxy(Listener::Operator, elsewhere).await.status, 403);

        // Signing out ends the session at once, and tells the browser to forget the cookie.
        let reply = world.call("DELETE", "/api/v1/session", Some(&cookie), None).await;
        assert_eq!(reply.status, 204);
        assert_eq!(
            reply.header("set-cookie"),
            Some("__Host-ownrmm_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax")
        );
        assert_eq!(world.call("GET", "/api/v1/session", Some(&cookie), None).await.status, 401);
        assert_eq!(world.call("DELETE", "/api/v1/session", Some(&cookie), None).await.status, 401);

        // Every sign-in, failure and sign-out is in the platform's chain, in order, with who and why.
        let audit = world.platform_audit().await;
        assert_eq!(
            actions(&audit),
            [
                "operator.sign_in_failed",
                "operator.sign_in",
                "operator.sign_in_failed",
                "operator.sign_in_failed",
                "operator.sign_in_failed",
                "operator.sign_in_failed",
                "operator.sign_in",
                "operator.sign_in_failed",
                "operator.sign_in_failed",
                "operator.sign_in_failed",
                "operator.sign_in_failed",
                "operator.sign_out",
            ]
        );
        let reasons: Vec<_> = audit.iter().filter_map(|stored| detail_of(stored, "reason")).collect();
        assert_eq!(reasons, ["unknown_account", "totp", "password", "totp", "totp", "totp", "totp", "totp", "totp"]);
        assert_eq!(audit[0].entry.actor, AuditActor::System);
        assert_eq!(audit[0].entry.target, Some(("operator".to_owned(), None)));
        assert_eq!(audit[1].entry.actor, AuditActor::Operator(ada.id.clone()));
        assert_eq!(audit[2].entry.target, Some(("operator".to_owned(), Some(ada.id.clone()))));
        assert_eq!(detail_of(&audit[1], "session"), Some(stored.id.as_str()));
        assert!(audit.iter().all(|stored| detail_of(stored, "method").is_none_or(|method| method == "password_totp")));

        // TM-34: nothing the log or the audit chain holds is a secret anyone used here.
        let seed = ada.seed.base32();
        let logged = world.server.log.lines().join("\n");
        let audited = format!("{audit:?}");
        for secret in [ada.password.as_str(), token_text, seed.as_str(), "a wrong password", OPERATOR_MARK, CLIENT] {
            assert!(!logged.contains(secret), "the log holds a secret");
            assert!(!audited.contains(secret), "the audit chain holds a secret");
        }
        // And nothing a request sent reached a log line: no address typed at sign-in.
        assert!(!logged.contains("example.test"), "{logged}");
        owned.stop().await;
    });
}

#[test]
fn tm_25_sign_in_answers_the_same_for_a_known_and_an_unknown_account_after_the_same_work() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let gone = world.operator("gone", false).await;
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        assert!(tx.disable_operator(&gone.id, world.now_ms()).await.expect("disabled"));
        tx.commit().await.expect("a commit");

        let checks = || world.state().0.password_checks.load(Ordering::Relaxed);
        let mut answers = Vec::new();
        for (who, body) in [
            ("a wrong password", World::sign_in_body(&ada, "ada: not her password", &world.next_code(&ada))),
            ("a wrong code", World::sign_in_body(&ada, &ada.password, "12345")),
            ("a disabled operator", World::sign_in_body(&gone, &gone.password, &world.next_code(&gone))),
            (
                "an account that does not exist",
                serde_json::json!({ "email": "nobody@example.test", "password": "nobody: a long password", "totp": "123456" })
                    .to_string(),
            ),
            (
                "an address that cannot be one",
                serde_json::json!({ "email": "not an address", "password": "nobody: a long password", "totp": "123456" })
                    .to_string(),
            ),
            (
                "a password longer than any password",
                serde_json::json!({ "email": ada.email, "password": "x".repeat(1000), "totp": "123456" }).to_string(),
            ),
        ] {
            let before = checks();
            let reply = world.call("POST", "/api/v1/session", None, Some(&body)).await;
            assert_eq!(reply.status, 401, "{who}");
            // The same work: exactly one password hash is computed, whoever the attempt names.
            assert_eq!(checks() - before, 1, "{who}");
            answers.push((who, reply));
        }
        // The same answer: status, body and headers, byte for byte.
        let (_, first) = &answers[0];
        assert_eq!(
            first.text(),
            r#"{"error":"sign_in_failed","message":"The e-mail address, password or code is not right."}"#
        );
        for (who, reply) in &answers {
            assert_eq!(reply.body, first.body, "{who}");
            assert_eq!(reply.headers, first.headers, "{who}");
        }
        // The reason is known to the platform's audit log and to nothing else.
        let audit = world.platform_audit().await;
        let reasons: Vec<_> = audit.iter().filter_map(|stored| detail_of(stored, "reason")).collect();
        assert_eq!(reasons, ["password", "totp", "disabled", "unknown_account", "unknown_account", "password"]);

        // The letter case of an address does not matter, and the address is not echoed.
        let shouted =
            serde_json::json!({ "email": "ADA@Example.Test", "password": ada.password, "totp": world.next_code(&ada) });
        let reply = world.call("POST", "/api/v1/session", None, Some(&shouted.to_string())).await;
        assert_eq!(reply.status, 200);
        owned.stop().await;
    });
}

#[test]
fn tm_25_sign_in_is_limited_by_client_address_and_by_account() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            sign_in_client: Rule { limit: 4, window_ms: 600_000 },
            sign_in_account: Rule { limit: 2, window_ms: 600_000 },
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let from = |address: &'static str, body: String| async move {
            let built = World::build("POST", "/api/v1/session", None, Some(&body));
            world.server.send(Listener::Operator, &built.mark(OPERATOR_MARK).from(address)).await
        };
        let wrong = |account: &str| {
            serde_json::json!({ "email": account, "password": "not the password at all", "totp": "123456" }).to_string()
        };

        // By account: two attempts name Ada, from two addresses. The third is refused from a third address,
        // and so is the right password with the right code.
        assert_eq!(from("203.0.113.1", wrong(&ada.email)).await.status, 401);
        assert_eq!(from("203.0.113.2", wrong("ADA@example.test")).await.status, 401);
        let reply = from("203.0.113.3", wrong(&ada.email)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (429, "rate_limited"));
        let retry_after: u64 = reply.header("retry-after").expect("retry-after").parse().expect("seconds");
        assert!((1..=600).contains(&retry_after), "{retry_after}");
        assert_baseline_headers(&reply);
        let right = World::sign_in_body(&ada, &ada.password, &world.next_code(&ada));
        assert_eq!(from("203.0.113.4", right).await.status, 429);
        // An account that does not exist is limited in exactly the same way, so the limit says nothing either.
        assert_eq!(from("203.0.113.1", wrong("nobody@example.test")).await.status, 401);
        assert_eq!(from("203.0.113.2", wrong("nobody@example.test")).await.status, 401);
        let reply = from("203.0.113.3", wrong("nobody@example.test")).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (429, "rate_limited"));

        // By client address: four attempts from one address, each naming another account, and then no more,
        // whatever the fifth names. An address is its IPv6 /64.
        for n in 0..4 {
            let reply = from("2001:db8:0:1::7", wrong(&format!("guess{n}@example.test"))).await;
            assert_eq!(reply.status, 401, "attempt {n}");
        }
        let reply = from("2001:db8:0:1:ffff::9", wrong("guess9@example.test")).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (429, "rate_limited"));
        // The refusal comes before the body is read: a request that is not even JSON gets it too.
        assert_eq!(from("2001:db8:0:1::7", "not json".to_owned()).await.status, 429);
        // Another address is not held back by it.
        assert_eq!(from("2001:db8:0:2::7", wrong("guess9@example.test")).await.status, 401);

        // A refused attempt is not audited: the chain holds one entry for each attempt that was let through,
        // and no more, so the limit bounds what a stranger can add to a log that only grows (MT-45).
        let audit = world.platform_audit().await;
        assert_eq!(audit.len(), 2 + 2 + 4 + 1);
        assert!(actions(&audit).iter().all(|action| *action == "operator.sign_in_failed"));
        // No password hash was computed for a refused attempt either.
        assert_eq!(world.state().0.password_checks.load(Ordering::Relaxed), 9);
        owned.stop().await;
    });
}

#[test]
fn tm_22_a_session_ends_when_it_expires_sits_idle_or_its_operator_is_disabled() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let alive =
            |cookie: String| async move { world.call("GET", "/api/v1/session", Some(&cookie), None).await.status };
        const MINUTE: u64 = 60_000;

        // Unused for an hour: over. Used every fifty minutes: alive, until twelve hours from sign-in.
        let idle = world.session(&ada).await;
        world.wall().advance_ms(60 * MINUTE + 1);
        assert_eq!(alive(idle.clone()).await, 401);

        let busy = world.session(&ada).await;
        let signed_in_at = world.now_ms();
        for _ in 0..14 {
            world.wall().advance_ms(50 * MINUTE);
            assert_eq!(alive(busy.clone()).await, 200, "after {} minutes", (world.now_ms() - signed_in_at) / MINUTE);
        }
        // 700 minutes in, with 20 to go.
        world.wall().advance_ms(19 * MINUTE);
        assert_eq!(alive(busy.clone()).await, 200);
        world.wall().advance_ms(MINUTE);
        assert_eq!(alive(busy.clone()).await, 401);
        // An ended session does not come back when the clock is asked again.
        assert_eq!(alive(busy).await, 401);

        // A disabled operator's session stops at its next request, and they do not sign in again.
        let cookie = world.session(&ada).await;
        assert_eq!(alive(cookie.clone()).await, 200);
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        assert!(tx.disable_operator(&ada.id, world.now_ms()).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        assert_eq!(alive(cookie).await, 401);
        assert_eq!(world.sign_in(&ada).await.status, 401);
        owned.stop().await;
    });
}

#[test]
fn mt_71_a_password_is_changed_only_with_a_fresh_proof_and_ends_every_other_session() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;
        let other = world.session(&ada).await;
        let cookie = world.session(&ada).await;
        let change = |cookie: &str, password: &str| {
            let body = serde_json::json!({ "new_password": password }).to_string();
            let cookie = cookie.to_owned();
            async move { world.call("PUT", "/api/v1/account/password", Some(&cookie), Some(&body)).await }
        };
        let before = world.platform_audit().await.len();

        // Refused: no session, a password under 12 bytes or over 128, and a body that is not the request.
        assert_eq!(world.call("PUT", "/api/v1/account/password", None, Some("{}")).await.status, 401);
        for bad in ["short", "eleven char", &"x".repeat(129)] {
            let reply = change(&cookie, bad).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"), "{}", bad.len());
        }
        assert_eq!(world.call("PUT", "/api/v1/account/password", Some(&cookie), Some("{}")).await.status, 400);
        // Refused: a proof that is five minutes old.
        world.wall().advance_ms(300_000);
        let reply = change(&cookie, "a new and longer password").await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "step_up_required"));
        assert_eq!(world.platform_audit().await.len(), before, "a refusal leaves no audit entry");
        assert_eq!(world.call("GET", "/api/v1/session", Some(&other), None).await.status, 200);

        // A fresh proof, bound to this session, and then the change.
        let step_up = serde_json::json!({ "totp": world.next_code(&ada) }).to_string();
        let reply = world.call("POST", "/api/v1/session/step-up", Some(&cookie), Some(&step_up)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let reply = change(&cookie, "a new and longer password").await;
        assert_eq!((reply.status, reply.body.len()), (204, 0));

        // The session that changed it lives; the other one is over; the old password is no password.
        assert_eq!(world.call("GET", "/api/v1/session", Some(&cookie), None).await.status, 200);
        assert_eq!(world.call("GET", "/api/v1/session", Some(&other), None).await.status, 401);
        assert_eq!(world.sign_in(&ada).await.status, 401);
        let renewed = super::world::Account { password: "a new and longer password".to_owned(), ..ada.clone() };
        assert_eq!(world.sign_in(&renewed).await.status, 200);

        let audit = world.platform_audit().await;
        let changed: Vec<_> = audit.iter().filter(|stored| stored.entry.action == "operator.password_change").collect();
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].entry.actor, AuditActor::Operator(ada.id.clone()));
        assert_eq!(detail_of(changed[0], "other_sessions_ended"), Some("1"));
        assert!(!format!("{audit:?}").contains("longer password"));
        assert!(!world.server.log.lines().join("\n").contains("longer password"));
        owned.stop().await;
    });
}
