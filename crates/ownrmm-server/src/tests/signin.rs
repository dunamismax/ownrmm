//! Signing in, sessions and their limits, on real sockets and a real database (TM-22, TM-25, TM-34).

use ownrmm_db::platform::{self, PlatformTx};
use ownrmm_proto::api::SessionInfo;
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::sha256;

use super::authority::until;
use super::world::{Account, World, actions, cookie_of, detail_of};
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

/// Why the audit log says each of [`refusals`] failed, in their order.
const REFUSAL_REASONS: [&str; 6] = ["password", "totp", "disabled", "unknown_account", "unknown_account", "password"];

/// The six ways a sign-in is refused, as request bodies: `ada` can sign in, and `gone` is disabled.
fn refusals(world: &World, ada: &Account, gone: &Account) -> [(&'static str, String); 6] {
    let nobody = |email: &str| {
        serde_json::json!({ "email": email, "password": "nobody: a long password", "totp": "123456" }).to_string()
    };
    [
        ("a wrong password", World::sign_in_body(ada, "ada: not her password", &world.next_code(ada))),
        ("a wrong code", World::sign_in_body(ada, &ada.password, "12345")),
        ("a disabled operator", World::sign_in_body(gone, &gone.password, &world.next_code(gone))),
        ("an account that does not exist", nobody("nobody@example.test")),
        ("an address that cannot be one", nobody("not an address")),
        (
            "a password longer than any password",
            serde_json::json!({ "email": ada.email, "password": "x".repeat(1000), "totp": "123456" }).to_string(),
        ),
    ]
}

/// The latest second any of these answers says it was written in. Panics on an answer with no valid `Date`.
fn latest_date<'a>(replies: impl IntoIterator<Item = &'a Reply>) -> u64 {
    replies.into_iter().map(|reply| reply.date().expect("a valid date")).max().expect("an answer")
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

        let checks = || world.state().0.password_turns.begun();
        let mut answers: Vec<(String, Reply)> = Vec::new();

        // One after another, and then again in a later second: the second between two answers is what the
        // transport writes into each, and the one thing about them the server's code does not decide.
        for round in ["one after another", "one after another, a second later"] {
            if !answers.is_empty() {
                client::second_after(latest_date(answers.iter().map(|(_, reply)| reply))).await;
            }
            for (who, body) in refusals(world, &ada, &gone) {
                let before = checks();
                let reply = world.call("POST", "/api/v1/session", None, Some(&body)).await;
                assert_eq!(reply.status, 401, "{who}, {round}");
                // The same work: exactly one password hash is computed, whoever the attempt names.
                assert_eq!(checks() - before, 1, "{who}, {round}");
                answers.push((format!("{who}, {round}"), reply));
            }
        }
        // The test did cross the end of a second: as the server sent them, the first answer and the last
        // differ, and in the transport's time alone. Compared as sent, they are not "the same".
        let (first, last) = (answers[0].1.clone(), answers[11].1.clone());
        assert!(latest_date(answers[..6].iter().map(|(_, reply)| reply)) < last.date().expect("a valid date"));
        let differing: Vec<_> = first.headers.iter().zip(&last.headers).filter(|(one, other)| one != other).collect();
        assert_eq!(differing.len(), 1, "{differing:?}");
        assert_eq!((differing[0].0.0.as_str(), differing[0].1.0.as_str()), ("date", "date"));
        assert_eq!((first.headers.len(), &first.body), (last.headers.len(), &last.body));

        // All six at once, held by the server together, and then again in a later second.
        let operator = world.server.address(Listener::Operator);
        for round in ["all at once", "all at once, a second later"] {
            client::second_after(latest_date(answers.iter().map(|(_, reply)| reply))).await;
            let attempts = refusals(world, &ada, &gone);
            let requests: Vec<_> = attempts
                .iter()
                .map(|(_, body)| {
                    World::build("POST", "/api/v1/session", None, Some(body)).mark(OPERATOR_MARK).from(CLIENT)
                })
                .collect();
            let before = checks();
            // Each request is sent but for its last byte. With all six in the server's hands and none of
            // them answerable, no password has been checked; then the six last bytes go out together.
            let held = client::hold(operator, &requests).await;
            assert_eq!(checks() - before, 0, "{round}");
            let replies = held.release().await;
            // Which hash was whose cannot be told when they overlap: six attempts, six hashes.
            assert_eq!(checks() - before, 6, "{round}");
            for ((who, _), reply) in attempts.iter().zip(replies) {
                assert_eq!(reply.status, 401, "{who}, {round}");
                answers.push((format!("{who}, {round}"), reply));
            }
        }
        assert!(
            latest_date(answers[..18].iter().map(|(_, reply)| reply)) < answers[18].1.date().expect("a valid date")
        );

        // The same answer: status, body and headers, byte for byte. The transport's time is the fixture's:
        // each answer's own was checked against the clock and then set to one value (`Reply::stamped`).
        assert_eq!(
            first.text(),
            r#"{"error":"sign_in_failed","message":"The e-mail address, password or code is not right."}"#
        );
        let stamped = first.stamped().expect("a valid date");
        assert_eq!(stamped.header("date"), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
        assert_eq!(answers.len(), 24);
        for (who, reply) in &answers {
            assert_eq!(client::same_answer(reply, &first), Ok(()), "{who}");
            let reply = reply.stamped().expect("a valid date");
            assert_eq!(reply.status, stamped.status, "{who}");
            assert_eq!(reply.body, stamped.body, "{who}");
            assert_eq!(reply.headers, stamped.headers, "{who}");
        }
        // The reason is known to the platform's audit log and to nothing else. Attempts made one after
        // another are in the chain in their order; attempts made at once are in it in the order they ended.
        let audit = world.platform_audit().await;
        let reasons: Vec<_> = audit.iter().filter_map(|stored| detail_of(stored, "reason")).collect();
        assert_eq!(reasons.len(), 24);
        let mut sorted_reasons = REFUSAL_REASONS;
        sorted_reasons.sort_unstable();
        for (round, reasons) in reasons.chunks(6).enumerate() {
            if round < 2 {
                assert_eq!(reasons, REFUSAL_REASONS, "round {round}");
            }
            let mut reasons = reasons.to_vec();
            reasons.sort_unstable();
            assert_eq!(reasons, sorted_reasons, "round {round}");
        }

        // The letter case of an address does not matter, and the address is not echoed.
        let shouted =
            serde_json::json!({ "email": "ADA@Example.Test", "password": ada.password, "totp": world.next_code(&ada) });
        let reply = world.call("POST", "/api/v1/session", None, Some(&shouted.to_string())).await;
        assert_eq!(reply.status, 200);
        owned.stop().await;
    });
}

#[test]
fn tm_25_the_comparison_of_two_answers_fails_when_a_header_the_status_or_the_body_is_changed() {
    ownrmm_db::testing::run(async {
        // No database: the answer compared is the one a request with no session gets, which needs none.
        let server = TestServer::start(quick_bounds()).await;
        let asked = || server.via_proxy(Listener::Operator, get("/api/v1/session"));
        let one = asked().await;
        let sent = one.date().expect("a valid date");
        client::second_after(sent).await;
        let other = asked().await;
        assert_eq!((one.status, error_code(&one).as_str()), (401, "unauthenticated"));
        // Two answers the server means to be the same, written in different seconds, are the same answer.
        assert!(other.date().expect("a valid date") > sent);
        assert_ne!(one.headers, other.headers);
        assert_eq!(client::same_answer(&one, &other), Ok(()));

        let changed = |change: &dyn Fn(&mut Reply)| {
            let mut changed = other.clone();
            change(&mut changed);
            client::same_answer(&one, &changed).and(client::same_answer(&changed, &one))
        };
        assert_eq!(changed(&|_| {}), Ok(()));
        // Every header in turn, the transport's among them: a changed value, a changed name, the header
        // gone, the header twice, and the header one place later.
        let count = other.headers.len();
        assert!(count > crate::headers::SECURITY_HEADERS.len() + 2, "{:?}", other.headers);
        for at in 0..count {
            let name = other.headers[at].0.clone();
            assert!(changed(&|reply| reply.headers[at].1.push('x')).is_err(), "{name}: a longer value");
            assert!(changed(&|reply| reply.headers[at].1.clear()).is_err(), "{name}: an empty value");
            assert!(changed(&|reply| reply.headers[at].0.push('x')).is_err(), "{name}: another name");
            assert!(changed(&|reply| drop(reply.headers.remove(at))).is_err(), "{name}: gone");
            assert!(
                changed(&|reply| reply.headers.insert(at, reply.headers[at].clone())).is_err(),
                "{name}: sent twice"
            );
            if at + 1 < count {
                assert!(changed(&|reply| reply.headers.swap(at, at + 1)).is_err(), "{name}: one place later");
            }
        }
        assert!(changed(&|reply| reply.headers.push(("x-added".to_owned(), "1".to_owned()))).is_err());
        assert!(changed(&|reply| reply.status = 403).is_err());
        assert!(changed(&|reply| reply.body.push(b' ')).is_err());
        assert!(changed(&|reply| reply.body[0] ^= 0x20).is_err());

        // The transport's time is the fixture's to set, and only inside what the clock allows: a `Date`
        // from outside the exchange is a difference, and so is one that is not a date, or not checked.
        let window = other.window.expect("a timed exchange");
        let date_is = |value: String| {
            changed(&|reply| {
                for (name, was) in &mut reply.headers {
                    if name == "date" {
                        was.clone_from(&value);
                    }
                }
            })
        };
        assert_eq!(date_is(client::http_date(window.from)), Ok(()));
        assert_eq!(date_is(client::http_date(window.to)), Ok(()));
        assert!(date_is(client::http_date(window.from - 1)).is_err());
        assert!(date_is(client::http_date(window.to + 1)).is_err());
        assert!(date_is(client::http_date(client::FIXTURE_DATE)).is_err());
        assert!(date_is("Sunday, 06-Nov-94 08:49:37 GMT".to_owned()).is_err());
        assert!(date_is(window.to.to_string()).is_err());
        assert!(changed(&|reply| reply.window = None).is_err());
        assert!(
            changed(&|reply| reply.window = Some(client::Window { from: window.to + 1, to: window.to + 2 })).is_err()
        );
        assert!(server.stop().await);
    });
}

#[test]
fn tm_25_the_running_server_still_sends_one_valid_date_and_it_follows_the_clock() {
    ownrmm_db::testing::run(async {
        let server = TestServer::start(quick_bounds()).await;
        let mut latest = 0;
        for listener in BOTH {
            // An answer a handler wrote, one the router wrote, and one the request guard wrote.
            let health = server.via_proxy(listener, get("/healthz")).await;
            let nowhere = server.via_proxy(listener, get("/no/such/route")).await;
            let unmarked = server.send(listener, &get("/healthz")).await;
            assert_eq!((nowhere.status, unmarked.status), (404, 403));
            for reply in [&health, &nowhere, &unmarked] {
                // Exactly one `Date`, in the one form HTTP writes (RFC 9110, section 5.6.7), naming a second
                // of the system clock between the request and its answer.
                let value = reply.header("date").expect("a date");
                let seconds = reply.date().expect("a valid date");
                assert_eq!(client::parse_http_date(value), Ok(seconds));
                assert_eq!(client::http_date(seconds), value);
                let window = reply.window.expect("a timed exchange");
                assert!(window.from <= seconds && seconds <= window.to, "{value}");
                assert_baseline_headers(reply);
                latest = latest.max(seconds);
            }
        }
        // It is the clock's time and not a fixed one: an answer in a later second says so.
        let turned = client::second_after(latest).await;
        let later = server.via_proxy(Listener::Operator, get("/healthz")).await;
        assert!(later.date().expect("a valid date") >= turned);
        assert!(server.stop().await);
    });
}

#[test]
fn the_fixture_reads_a_date_only_in_the_one_form_http_writes() {
    // Each checked against another implementation when it was written here.
    for (seconds, written) in [
        (0, "Thu, 01 Jan 1970 00:00:00 GMT"),
        (client::FIXTURE_DATE, "Sun, 06 Nov 1994 08:49:37 GMT"),
        (951_782_400, "Tue, 29 Feb 2000 00:00:00 GMT"),
        (1_709_251_199, "Thu, 29 Feb 2024 23:59:59 GMT"),
        (1_709_251_200, "Fri, 01 Mar 2024 00:00:00 GMT"),
        (1_797_094_681, "Sat, 12 Dec 2026 16:58:01 GMT"),
        (1_798_761_599, "Thu, 31 Dec 2026 23:59:59 GMT"),
        (4_107_456_000, "Sun, 28 Feb 2100 00:00:00 GMT"),
        (4_107_542_400, "Mon, 01 Mar 2100 00:00:00 GMT"),
        (253_402_300_799, "Fri, 31 Dec 9999 23:59:59 GMT"),
    ] {
        assert_eq!(client::http_date(seconds), written);
        assert_eq!(client::parse_http_date(written), Ok(seconds));
    }
    // Every day for four centuries and more, at a time that moves through the day: written, read back, one
    // day after the last, and its weekday the next one.
    let mut weekday = String::new();
    for day in 0..150_000_u64 {
        let seconds = day * 86_400 + day * 7_919 % 86_400;
        let written = client::http_date(seconds);
        assert_eq!(client::parse_http_date(&written), Ok(seconds), "{written}");
        assert_eq!(written.len(), 29, "{written}");
        assert_ne!(written[..3], weekday, "{written}");
        weekday = written[..3].to_owned();
    }
    for refused in [
        "",
        "Mon, 06 Nov 1994 08:49:37 GMT",
        "Sun, 6 Nov 1994 08:49:37 GMT",
        "Sun, 6 Nov 1994 08:49:37 GMT ",
        "Sun,  6 Nov 1994 08:49:37 GMT",
        "Sun, +6 Nov 1994 08:49:37 GMT",
        "sun, 06 Nov 1994 08:49:37 GMT",
        "Sun, 06 nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:49:37 UTC",
        "Sun, 06 Nov 1994 08:49:37 gmt",
        "Sun, 06 Nov 1994 08:49:37  GM",
        "Sun, 06 Nov 1994 08.49.37 GMT",
        "Sun, 06 Nov 1994 24:00:00 GMT",
        "Sun, 06 Nov 1994 08:60:00 GMT",
        "Sun, 06 Nov 1994 08:49:60 GMT",
        "Sun, 06 Nov 1994 08:49:37 GMT\r",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
        "Sun Nov  6 08:49:37 1994 GMT.",
        "Wed, 30 Feb 2000 00:00:00 GMT",
        "Thu, 01 Mar 2000 00:00:00 GMT",
        "Mon, 29 Feb 2100 00:00:00 GMT",
        "Tue, 31 Jun 2026 00:00:00 GMT",
        "Thu, 00 Jan 1970 00:00:00 GMT",
        "Wed, 31 Dec 1969 23:59:59 GMT",
        "Sat, 01 Jan 0000 00:00:00 GMT",
        "Sün, 06 Nov 1994 08:49:37 GM",
        "1797094681",
    ] {
        assert!(client::parse_http_date(refused).is_err(), "{refused:?}");
    }
    // A refusal says what it was given, which is the server's own header and no secret.
    assert!(client::parse_http_date("soon").expect_err("not a date").contains("\"soon\""));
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
        assert_eq!(world.state().0.password_turns.begun(), 9);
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

        // Unused for an hour: over. Used every fifty minutes: alive, until twelve hours from sign-in. Being
        // used is the operator acting, which a read is not (MT-95; the tests in `authority` prove that).
        let idle = world.session(&ada).await;
        world.wall().advance_ms(60 * MINUTE + 1);
        assert_eq!(alive(idle.clone()).await, 401);

        let busy = world.session(&ada).await;
        let signed_in_at = world.now_ms();
        for _ in 0..14 {
            world.wall().advance_ms(50 * MINUTE);
            let acted = world.call("POST", "/api/v1/session/activity", Some(&busy), None).await;
            assert_eq!(acted.status, 204, "after {} minutes", (world.now_ms() - signed_in_at) / MINUTE);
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
        let renewed = Account { password: "a new and longer password".to_owned(), ..ada.clone() };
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

/// `OA-22`, `MT-37`, `MT-95` (`F504`): password sign-in and TOTP step-up responses must return the
/// operator's fresh fields read under `lock_operator` / `lock_actor`, not stale pre-lock fields.
#[test]
fn oa_22_mt_37_mt_95_sign_in_and_step_up_return_locked_operator_fields() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let ada = world.operator("ada", false).await;

        // 1. Password sign-in: hold Ada's turn so sign-in reads pre-edit display_name, hashes, and waits on
        //    her turn while admin updates her display_name to "Ada Renamed".
        let hold = world.state().0.turns.take(&ada.id).await.expect("hold ada turn");
        let sign_in_body = World::sign_in_body(&ada, &ada.password, &world.next_code(&ada));
        let op_addr = world.server.running.operator;
        let sign_in_task = tokio::spawn(async move {
            let built = World::build("POST", "/api/v1/session", None, Some(&sign_in_body));
            super::client::send(op_addr, &built.mark(OPERATOR_MARK).from(CLIENT)).await
        });
        until("sign-in queued on ada's turn", || world.state().0.turns.waiting_for(&ada.id) == 1).await;

        let rename1 = serde_json::json!({
            "email": ada.email,
            "display_name": "Ada Renamed",
            "is_super_admin": false,
            "disabled": false,
        })
        .to_string();
        let edit1 =
            world.call("PUT", &format!("/api/v1/operators/{}", ada.id), Some(&admin_cookie), Some(&rename1)).await;
        assert_eq!(edit1.status, 200, "{}", edit1.text());

        drop(hold);
        let sign_in_reply = sign_in_task.await.expect("sign-in join");
        assert_eq!(sign_in_reply.status, 200, "{}", sign_in_reply.text());
        let ada_cookie = cookie_of(&sign_in_reply);
        let sign_in_info = info(&sign_in_reply);
        let get1_info = info(&world.call("GET", "/api/v1/session", Some(&ada_cookie), None).await);
        assert_eq!(sign_in_info.operator.display_name, "Ada Renamed", "POST /session returned stale pre-lock operator");
        assert_eq!(sign_in_info.operator.display_name, get1_info.operator.display_name);

        // 2. TOTP step-up: hold Ada's turn so step-up clears the gate with "Ada Renamed" and waits on her turn
        //    while admin updates her display_name to "Ada Stepped".
        let hold2 = world.state().0.turns.take(&ada.id).await.expect("hold ada turn 2");
        let step_up_body = serde_json::json!({ "totp": world.next_code(&ada) }).to_string();
        let step_up_cookie = ada_cookie.clone();
        let step_up_task = tokio::spawn(async move {
            let built = World::build("POST", "/api/v1/session/step-up", Some(&step_up_cookie), Some(&step_up_body));
            super::client::send(op_addr, &built.mark(OPERATOR_MARK).from(CLIENT)).await
        });
        until("step-up queued on ada's turn", || world.state().0.turns.waiting_for(&ada.id) == 1).await;

        let rename2 = serde_json::json!({
            "email": ada.email,
            "display_name": "Ada Stepped",
            "is_super_admin": false,
            "disabled": false,
        })
        .to_string();
        let edit2 =
            world.call("PUT", &format!("/api/v1/operators/{}", ada.id), Some(&admin_cookie), Some(&rename2)).await;
        assert_eq!(edit2.status, 200, "{}", edit2.text());

        drop(hold2);
        let step_up_reply = step_up_task.await.expect("step-up join");
        assert_eq!(step_up_reply.status, 200, "{}", step_up_reply.text());
        let step_up_info = info(&step_up_reply);
        let get2_info = info(&world.call("GET", "/api/v1/session", Some(&ada_cookie), None).await);
        assert_eq!(
            step_up_info.operator.display_name, "Ada Stepped",
            "POST /session/step-up returned stale pre-lock operator"
        );
        assert_eq!(step_up_info.operator.display_name, get2_info.operator.display_name);

        owned.stop().await;
    });
}
