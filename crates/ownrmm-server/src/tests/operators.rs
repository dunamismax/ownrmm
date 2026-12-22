//! Managing operators and setting one's own credentials (`docs/spec/operator-accounts.md`, OA-20 to OA-35,
//! OA-70 to OA-77, OA-87 to OA-91), on real sockets with the production roles.
//!
//! A `super_admin` creates, changes, disables and recovers operators through the routes, and a new operator
//! sets a password with a TOTP seed, or a passkey, with the setup token they were given. The passkey is a
//! software authenticator of the test's own (`super::authenticator`): it answers the challenge the server
//! drew, as a browser's would.
//!
//! Nothing is shown by sleeping. A request that waits for a lock is seen in `pg_stat_activity`, one that
//! waits for its operator's turn by the server's own count, and two requests that must be judged at once are
//! each held at their body's last byte and released together.

use ownrmm_db::Role;
use ownrmm_db::credentials::TotpSeed;
use ownrmm_db::platform::{
    self, HostRecovery, HostToken, NewOperator, NewSession, NewSetupToken, PlatformTx, judge_setup_token,
};
use ownrmm_db::testing::{in_a_transaction, waiting_for_a_lock};
use ownrmm_proto::api::{CreatedOperator, IssuedSetupToken, OperatorInfo, Page, PendingTotp};
use ownrmm_proto::audit::{AuditActor, StoredEntry};
use ownrmm_proto::encoding::{Id, b64_decode, b64_encode, sha256};
use ownrmm_proto::json::Value;
use serde_json::json;

use super::authenticator::{Authenticator, Fault};
use super::authority::{
    ELSEWHERE, SESSION_PATH, TENANTS_PATH, chain_since, count_of, flight, flight_from, landed, operator_request,
    refusal, refused, status_of, tenant_body, until, until_queued, until_waiting,
};
use super::client::{hold, same_answer, send};
use super::world::{Account, World, actions, cookie_of};
use super::*;
use crate::entropy::{new_id, random_bytes};
use crate::ratelimit::Rule;
use crate::session::Token;

const OPERATORS: &str = "/api/v1/operators";
const SETUP_PASSWORD: &str = "/api/v1/setup/password";
const SETUP_PASSWORD_CONFIRM: &str = "/api/v1/setup/password/confirm";
const SETUP_PASSKEY_OPTIONS: &str = "/api/v1/setup/passkey/options";
const SETUP_PASSKEY: &str = "/api/v1/setup/passkey";
const SETUP_PASSKEY_CONFIRM: &str = "/api/v1/setup/passkey/confirm";
/// Every open route a setup token authenticates (OA-70).
const SETUP_ROUTES: [&str; 5] =
    [SETUP_PASSKEY_OPTIONS, SETUP_PASSKEY, SETUP_PASSKEY_CONFIRM, SETUP_PASSWORD, SETUP_PASSWORD_CONFIRM];

const HOUR: u64 = 3_600_000;

/// [`roomy_bounds`], with room for a test that sends many setup requests from one address: the limit on
/// them has a test of its own.
fn bounds() -> Bounds {
    Bounds { setup_requests: Rule { limit: 100_000, window_ms: 60_000 }, ..roomy_bounds() }
}

fn operator_path(id: &Id) -> String {
    format!("{OPERATORS}/{id}")
}

fn token_path(id: &Id) -> String {
    format!("{OPERATORS}/{id}/setup-token")
}

fn address_of(name: &str) -> String {
    format!("{name}@example.test")
}

fn creation(name: &str, is_super_admin: bool) -> String {
    json!({ "email": address_of(name), "display_name": name, "is_super_admin": is_super_admin, "setup_lifetime_s": null })
        .to_string()
}

/// Creates an operator through the route, as a `super_admin` with a fresh proof.
async fn create(world: &World, cookie: &str, name: &str, is_super_admin: bool) -> CreatedOperator {
    let reply = world.call("POST", OPERATORS, Some(cookie), Some(&creation(name, is_super_admin))).await;
    assert_eq!(reply.status, 201, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("a created operator")
}

fn change_body(email: &str, name: &str, is_super_admin: bool, disabled: bool) -> String {
    json!({ "email": email, "display_name": name, "is_super_admin": is_super_admin, "disabled": disabled }).to_string()
}

/// The body that sets an operator's authority and leaves their address and name as an account's are.
fn standing(account: &Account, is_super_admin: bool, disabled: bool) -> String {
    let name = account.email.split('@').next().expect("a name");
    change_body(&account.email, name, is_super_admin, disabled)
}

async fn put(world: &World, cookie: &str, id: &Id, body: &str) -> Reply {
    world.call("PUT", &operator_path(id), Some(cookie), Some(body)).await
}

fn issue_body(recover: bool) -> String {
    json!({ "recover": recover, "setup_lifetime_s": null }).to_string()
}

async fn issue(world: &World, cookie: &str, id: &Id, recover: bool) -> Reply {
    world.call("POST", &token_path(id), Some(cookie), Some(&issue_body(recover))).await
}

fn issued(reply: &Reply) -> IssuedSetupToken {
    assert_eq!(reply.status, 201, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("an issued token")
}

async fn shown(world: &World, cookie: &str, id: &Id) -> OperatorInfo {
    let reply = world.call("GET", &operator_path(id), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("an operator")
}

/// The hash the database holds for a token as it was given.
fn hash_of(token: &str) -> [u8; 32] {
    sha256(&b64_decode(token, 32).expect("base64url"))
}

/// A seed from the text an answer gave it in: base32, as an authenticator app takes it.
fn seed_of(base32: &str) -> TotpSeed {
    let (mut bits, mut held, mut bytes) = (0_u32, 0_u32, Vec::new());
    for character in base32.bytes() {
        let value = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".iter().position(|letter| *letter == character).expect("base32");
        held = (held << 5) | u32::try_from(value).expect("five bits");
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((held >> bits) & 0xff).expect("a byte"));
        }
    }
    TotpSeed::new(bytes.try_into().expect("twenty bytes"))
}

/// A browser at the setup page: it keeps the ceremony cookie from one answer to the next request, as a
/// browser does, and sends nothing else.
#[derive(Debug, Default, Clone)]
struct Page0 {
    cookie: Option<String>,
}

impl Page0 {
    fn request(&self, path: &str, body: &serde_json::Value) -> Request {
        World::build("POST", path, self.cookie.as_deref(), Some(&body.to_string()))
    }

    async fn post(&mut self, world: &World, path: &str, body: &serde_json::Value) -> Reply {
        let reply = world.server.via_proxy(Listener::Operator, self.request(path, body)).await;
        if let Some(set) = reply.header("set-cookie") {
            self.cookie = Some(set.split(';').next().expect("a name and a value").to_owned());
        }
        reply
    }
}

/// The first request of a setup with a password: the seed comes back once.
async fn begin_password(world: &World, page: &mut Page0, token: &str, password: &str) -> PendingTotp {
    let reply = page.post(world, SETUP_PASSWORD, &json!({ "setup_token": token, "new_password": password })).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("a pending seed")
}

fn confirm_password_body(token: &str, pending: &PendingTotp, code: &str) -> serde_json::Value {
    json!({ "setup_token": token, "ceremony_id": pending.ceremony_id, "totp": code })
}

/// Sets a password and a TOTP seed with a setup token, as its holder would, and returns the account with
/// the secrets only that operator holds.
async fn set_up_with_password(world: &World, id: &Id, name: &str, token: &str) -> Account {
    let password = format!("{name}: a password of their own");
    let mut page = Page0::default();
    let pending = begin_password(world, &mut page, token, &password).await;
    let seed = seed_of(&pending.totp_secret);
    let code = seed.code_text_at(TotpSeed::step_at(world.now_ms()));
    let reply = page.post(world, SETUP_PASSWORD_CONFIRM, &confirm_password_body(token, &pending, &code)).await;
    assert_eq!((reply.status, reply.body.len()), (204, 0), "{}", reply.text());
    Account { id: id.clone(), email: address_of(name), password, seed }
}

/// The three requests of a setup with a passkey, as its holder's browser would send them. Returns the last
/// answer.
async fn set_up_with_passkey(world: &World, token: &str, passkey: &mut Authenticator) -> Reply {
    let mut page = Page0::default();
    let options = page.post(world, SETUP_PASSKEY_OPTIONS, &json!({ "setup_token": token })).await;
    assert_eq!(options.status, 200, "{}", options.text());
    let options: serde_json::Value = serde_json::from_slice(&options.body).expect("options");
    let credential = passkey.register(ORIGIN, &options["public_key"], &Fault::default());
    let registration = json!({
        "setup_token": token, "ceremony_id": options["ceremony_id"], "label": "A test key", "credential": credential
    });
    let registered = page.post(world, SETUP_PASSKEY, &registration).await;
    assert_eq!(registered.status, 200, "{}", registered.text());
    let registered: serde_json::Value = serde_json::from_slice(&registered.body).expect("options");
    let credential = passkey.assert(ORIGIN, &registered["public_key"], &Fault::default());
    let confirmation =
        json!({ "setup_token": token, "ceremony_id": registered["ceremony_id"], "credential": credential });
    page.post(world, SETUP_PASSKEY_CONFIRM, &confirmation).await
}

/// A session for an operator, written as a sign-in would have left it, with a proof made now: for an
/// operator the test made with no way to sign in.
async fn session_for(world: &World, operator: &Id) -> String {
    let token = Token::new(random_bytes().expect("random bytes"));
    let now_ms = world.now_ms();
    let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
    tx.create_session(&NewSession {
        id: new_id().expect("an identifier"),
        operator: operator.clone(),
        token_sha256: token.sha256(),
        created_ms: now_ms,
        expires_ms: now_ms + HOUR,
        step_up_ms: Some(now_ms),
    })
    .await
    .expect("a session");
    tx.commit().await.expect("a commit");
    token.set_cookie(3600).to_str().expect("ASCII").split(';').next().expect("a name and a value").to_owned()
}

/// An operator's row, as the database holds it.
async fn stored_operator(world: &World, id: &Id) -> platform::Operator {
    let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
    tx.operator(id).await.expect("the lookup").expect("an operator")
}

/// Sets an operator's authority as an earlier request would have, without going through the API.
async fn restore(world: &World, account: &Account, is_super_admin: bool) {
    let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
    let row = tx.lock_operator(&account.id).await.expect("the lock").expect("an operator");
    let to =
        platform::OperatorChange { email: row.email, display_name: row.display_name, is_super_admin, disabled: false };
    tx.change_operator(&account.id, &to, world.now_ms()).await.expect("the change");
    tx.commit().await.expect("a commit");
}

/// The entries the platform's chain gained after its first `skip`, sign-ins aside.
async fn entries_since(world: &World, skip: usize) -> Vec<StoredEntry> {
    let audit = world.platform_audit().await;
    audit[skip..].iter().filter(|stored| !stored.entry.action.starts_with("operator.sign_in")).cloned().collect()
}

fn flag(stored: &StoredEntry, name: &str) -> Option<bool> {
    if let Some(Value::Bool(flag)) = stored.entry.detail.get(name) { Some(*flag) } else { None }
}

fn number(stored: &StoredEntry, name: &str) -> Option<i64> {
    if let Some(Value::Int(number)) = stored.entry.detail.get(name) { Some(*number) } else { None }
}

fn word<'a>(stored: &'a StoredEntry, name: &str) -> Option<&'a str> {
    if let Some(Value::Str(text)) = stored.entry.detail.get(name) { Some(text) } else { None }
}

fn changed(stored: &StoredEntry) -> Vec<&str> {
    let Some(Value::Array(names)) = stored.entry.detail.get("changed") else { panic!("no list of what changed") };
    names.iter().map(|name| if let Value::Str(name) = name { name.as_str() } else { panic!("a name") }).collect()
}

/// The reasons of the refused setup tokens the chain recorded after its first `skip` entries, each with the
/// operator it names.
async fn setup_failures(world: &World, skip: usize) -> Vec<(String, Option<Id>)> {
    world.platform_audit().await[skip..]
        .iter()
        .filter(|stored| stored.entry.action == "operator.setup_failed")
        .map(|stored| {
            assert_eq!(stored.entry.actor, AuditActor::System);
            assert_eq!(word(stored, "client").map(str::len), Some(8));
            let target = stored.entry.target.clone().and_then(|(_, id)| id);
            (word(stored, "reason").expect("a reason").to_owned(), target)
        })
        .collect()
}

/// Fails if any of `secrets` is in a log line, in an audit entry, or in anything a `super_admin` is shown
/// about operators and the platform's chain (OA-5, OA-88).
async fn nowhere(world: &World, admin_cookie: &str, secrets: &[&str]) {
    let mut places = world.server.log.lines();
    places.push(format!("{:?}", world.platform_audit().await));
    for path in [OPERATORS.to_owned(), "/api/v1/audit".to_owned(), SESSION_PATH.to_owned()] {
        let reply = world.call("GET", &path, Some(admin_cookie), None).await;
        assert_eq!(reply.status, 200, "{path}: {}", reply.text());
        places.push(reply.text());
    }
    for place in &places {
        for secret in secrets {
            assert!(!place.contains(secret), "a secret is in: {place}");
        }
    }
}

#[test]
fn oa_20_a_super_admin_creates_an_operator_with_a_setup_token_that_is_returned_once_and_stored_as_a_hash() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let plain = world.operator("plain", false).await;
        let cookie = world.session(&admin).await;
        let before = world.platform_audit().await.len();

        let reply = world.call("POST", OPERATORS, Some(&cookie), Some(&creation("bea", false))).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        assert_baseline_headers(&reply);
        let created: CreatedOperator = serde_json::from_slice(&reply.body).expect("a created operator");
        let now_ms = world.now_ms();
        // The operator has no sign-in method, and one setup token that lives an hour (OA-20, OA-25).
        assert_eq!(
            created.operator,
            OperatorInfo {
                id: created.operator.id.clone(),
                email: "bea@example.test".to_owned(),
                display_name: "bea".to_owned(),
                is_super_admin: false,
                disabled: false,
                password_totp: false,
                passkeys: 0,
                setup_expires_ms: Some(created.setup_expires_ms),
            }
        );
        assert_eq!(created.setup_token.len(), 43);
        assert!((now_ms + HOUR - 5_000..=now_ms + HOUR).contains(&created.setup_expires_ms));
        // The database holds the token's SHA-256 and nothing else of it.
        let stored = platform::setup_token_by_hash(&world.db, &hash_of(&created.setup_token)).await.expect("lookup");
        let stored = stored.expect("the token's row");
        assert_eq!((&stored.operator, stored.expires_ms), (&created.operator.id, created.setup_expires_ms));
        assert_eq!(judge_setup_token(Some(&stored), now_ms), Ok(()));
        // One entry, by the `super_admin`, that names the token's identifier and never the token (OA-75).
        let entries = entries_since(world, before).await;
        assert_eq!(actions(&entries), ["operator.create"]);
        assert_eq!(entries[0].entry.actor, AuditActor::Operator(admin.id.clone()));
        assert_eq!(entries[0].entry.target, Some(("operator".to_owned(), Some(created.operator.id.clone()))));
        assert_eq!(flag(&entries[0], "is_super_admin"), Some(false));
        assert_eq!(word(&entries[0], "setup_token"), Some(stored.id.as_str()));
        assert_eq!(entries[0].entry.detail.len(), 2);
        // Creating an operator signs nobody in, and they sign in by nothing until they have set a method.
        assert!(reply.header("set-cookie").is_none());
        let guess = json!({ "email": "bea@example.test", "password": "a password nobody set", "totp": "000000" });
        let attempt = world.call("POST", SESSION_PATH, None, Some(&guess.to_string())).await;
        assert_eq!(refusal(&attempt), refused(401, "sign_in_failed"));
        // The token is in that one answer and in no later one, no log line and no entry (OA-5, OA-25).
        assert_eq!(shown(world, &cookie, &created.operator.id).await, created.operator);
        nowhere(world, &cookie, &[&created.setup_token]).await;

        // A life the request asks for, at each limit and one second past it (OA-25).
        let asking = |name: &str, seconds: u64| {
            let body = json!({
                "email": address_of(name), "display_name": name, "is_super_admin": true, "setup_lifetime_s": seconds
            });
            let cookie = cookie.clone();
            async move { world.call("POST", OPERATORS, Some(&cookie), Some(&body.to_string())).await }
        };
        for (name, seconds) in [("short", 600_u64), ("long", 86_400)] {
            let reply = asking(name, seconds).await;
            assert_eq!(reply.status, 201, "{}", reply.text());
            let made: CreatedOperator = serde_json::from_slice(&reply.body).expect("a created operator");
            let life = made.setup_expires_ms - world.now_ms();
            assert!((seconds * 1_000 - 5_000..=seconds * 1_000).contains(&life), "{life}");
            assert!(made.operator.is_super_admin);
        }
        let made = entries_since(world, before).await.len();
        assert_eq!(made, 3);

        // Refused, each leaving nothing: a life outside the limits, a member left out, an address or a name
        // that is not one, and an address an operator already has, in any letter case (OA-20, OA-21, OA-72).
        assert_eq!(refusal(&asking("brief", 599).await), refused(400, "bad_request"));
        assert_eq!(refusal(&asking("lasting", 86_401).await), refused(400, "bad_request"));
        for (body, status) in [
            (json!({ "email": "cy@example.test", "display_name": "cy", "is_super_admin": false }), 400),
            (json!({ "email": "cy@example.test", "display_name": "cy", "setup_lifetime_s": null }), 400),
            (
                json!({ "email": "not an address", "display_name": "cy", "is_super_admin": false, "setup_lifetime_s": null }),
                400,
            ),
            (
                json!({ "email": "cy@example.test", "display_name": "", "is_super_admin": false, "setup_lifetime_s": null }),
                400,
            ),
            (
                json!({ "email": "cy@example.test", "display_name": "c\ny", "is_super_admin": false, "setup_lifetime_s": null }),
                400,
            ),
            (
                json!({ "email": "cy@example.test", "display_name": "cy", "is_super_admin": false, "setup_lifetime_s": null, "password": "one of mine" }),
                400,
            ),
            (
                json!({ "email": "BEA@example.test", "display_name": "another", "is_super_admin": false, "setup_lifetime_s": null }),
                409,
            ),
            (
                json!({ "email": plain.email, "display_name": "another", "is_super_admin": false, "setup_lifetime_s": null }),
                409,
            ),
        ] {
            let reply = world.call("POST", OPERATORS, Some(&cookie), Some(&body.to_string())).await;
            assert_eq!(reply.status, status, "{body}: {}", reply.text());
        }
        // Not a `super_admin`, no session, and a `super_admin` whose proof is five minutes old (MT-71).
        let plain_cookie = world.session(&plain).await;
        let reply = world.call("POST", OPERATORS, Some(&plain_cookie), Some(&creation("cy", false))).await;
        assert_eq!(refusal(&reply), refused(403, "permission_denied"));
        let reply = world.call("POST", OPERATORS, None, Some(&creation("cy", false))).await;
        assert_eq!(refusal(&reply), refused(401, "unauthenticated"));
        world.wall().advance_ms(300_000);
        let reply = world.call("POST", OPERATORS, Some(&cookie), Some(&creation("cy", false))).await;
        assert_eq!(refusal(&reply), refused(403, "step_up_required"));
        assert_eq!(entries_since(world, before).await.len(), made, "a refusal writes no entry");
        assert_eq!(platform::operator_for_sign_in(&world.db, "cy@example.test").await.expect("the lookup"), None);
        owned.stop().await;
    });
}

#[test]
fn oa_24_operators_are_listed_a_page_at_a_time_by_address_and_show_no_secret() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(Bounds { operators_page: 3, ..bounds() }).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        // Seven operators beside the `super_admin`, made in an order that is not the order of their addresses.
        let mut made = Vec::new();
        for name in ["gil", "bea", "eve", "ann", "dan", "cy", "flo"] {
            made.push(create(world, &cookie, name, false).await);
        }
        let token_of_bea = made[1].setup_token.clone();
        let bea = set_up_with_password(world, &made[1].operator.id, "bea", &token_of_bea).await;

        let page = |after: Option<String>| {
            let cookie = cookie.clone();
            async move {
                let path = after.map_or(OPERATORS.to_owned(), |after| format!("{OPERATORS}?after={after}"));
                let reply = world.call("GET", &path, Some(&cookie), None).await;
                assert_eq!(reply.status, 200, "{}", reply.text());
                serde_json::from_slice::<Page<OperatorInfo>>(&reply.body).expect("a page")
            }
        };
        let mut addresses = Vec::new();
        let mut cursor = None;
        let mut pages = 0;
        loop {
            let got = page(cursor.clone()).await;
            pages += 1;
            assert!(got.items.len() <= 3);
            // The cursor is the last operator's identifier: no address is put in a URL.
            assert_eq!(got.next_cursor.as_deref(), (got.items.len() == 3).then(|| got.items[2].id.as_str()));
            addresses.extend(got.items.iter().map(|operator| operator.email.clone()));
            for operator in &got.items {
                let expected = operator.id == admin.id || operator.id == bea.id;
                assert_eq!((operator.password_totp, operator.passkeys), (expected, 0), "{}", operator.email);
                // A token is outstanding for whoever has not used theirs.
                assert_eq!(operator.setup_expires_ms.is_some(), !expected, "{}", operator.email);
            }
            cursor = got.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let expected: Vec<String> =
            ["admin", "ann", "bea", "cy", "dan", "eve", "flo", "gil"].iter().map(|name| address_of(name)).collect();
        assert_eq!((addresses, pages), (expected, 3));
        // What an operator is shown as: these members and no other. No hash, seed, credential or token.
        let reply = world.call("GET", OPERATORS, Some(&cookie), None).await;
        let raw: serde_json::Value = serde_json::from_slice(&reply.body).expect("JSON");
        let members: Vec<&str> = raw["items"][0].as_object().expect("an operator").keys().map(String::as_str).collect();
        assert_eq!(
            members,
            [
                "disabled",
                "display_name",
                "email",
                "id",
                "is_super_admin",
                "passkeys",
                "password_totp",
                "setup_expires_ms"
            ]
        );
        nowhere(world, &cookie, &[&token_of_bea, &bea.password, &bea.seed.base32()]).await;

        // A cursor that names nobody starts an empty page; one that is not an identifier is refused.
        let nobody = page(Some("00000000-0000-4000-8000-000000000000".to_owned())).await;
        assert_eq!((nobody.items.len(), nobody.next_cursor), (0, None));
        for bad in ["?after=bea@example.test", "?after=", "?before=x", "?after=1"] {
            let reply = world.call("GET", &format!("{OPERATORS}{bad}"), Some(&cookie), None).await;
            assert_eq!(refusal(&reply), refused(400, "bad_request"), "{bad}");
        }
        // One operator, and nobody: an identifier that names no operator, and text that is not one.
        assert_eq!(shown(world, &cookie, &bea.id).await.email, "bea@example.test");
        for nobody in ["00000000-0000-4000-8000-000000000000", "not-a-uuid", "bea@example.test"] {
            let reply = world.call("GET", &format!("{OPERATORS}/{nobody}"), Some(&cookie), None).await;
            assert_eq!(refusal(&reply), refused(404, "not_found"), "{nobody}");
        }
        // An operator who is no `super_admin` sees no list and no operator, their own row included: the
        // platform's list is not theirs to read (MT-87).
        let beas = world.session(&bea).await;
        for path in [OPERATORS.to_owned(), operator_path(&bea.id), operator_path(&admin.id)] {
            let reply = world.call("GET", &path, Some(&beas), None).await;
            assert_eq!(refusal(&reply), refused(403, "permission_denied"), "{path}");
        }
        // OA-76: seeing operators asks for no step-up. A `super_admin` whose proof is five minutes old still
        // reads the list and one operator, and creates nobody.
        world.wall().advance_ms(300_000);
        assert_eq!(world.call("GET", OPERATORS, Some(&cookie), None).await.status, 200);
        assert_eq!(shown(world, &cookie, &bea.id).await.email, "bea@example.test");
        let reply = world.call("POST", OPERATORS, Some(&cookie), Some(&creation("hal", false))).await;
        assert_eq!(refusal(&reply), refused(403, "step_up_required"));
        // A token that has expired is not outstanding any more, though its row is as it was.
        world.wall().advance_ms(HOUR);
        let cookie = world.session(&admin).await;
        assert_eq!(shown(world, &cookie, &made[0].operator.id).await.setup_expires_ms, None);
        owned.stop().await;
    });
}

#[test]
fn oa_88_a_new_operator_sets_a_password_and_a_seed_with_their_token_and_nobody_else_ever_sees_either() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let hashes = world.state().0.password_turns.clone();
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let created = create(world, &cookie, "bea", false).await;
        let (id, token) = (created.operator.id.clone(), created.setup_token.clone());
        let before = world.platform_audit().await.len();

        // A password outside 12 to 128 bytes is refused, and a body that is not the route's (OA-31, OA-72).
        let mut page = Page0::default();
        for password in ["eleven char", &"p".repeat(129)] {
            let reply =
                page.post(world, SETUP_PASSWORD, &json!({ "setup_token": token, "new_password": password })).await;
            assert_eq!(refusal(&reply), refused(400, "bad_request"));
        }
        let reply = page.post(world, SETUP_PASSWORD, &json!({ "setup_token": token })).await;
        assert_eq!(refusal(&reply), refused(400, "bad_request"));
        assert_eq!(page.cookie, None, "a refused request begins nothing");

        // The first request: the password is hashed and kept with a new seed, and the seed comes back once.
        let password = "bea's own password, typed by bea";
        let pending = begin_password(world, &mut page, &token, password).await;
        assert_eq!(pending.totp_secret.len(), 32);
        assert!(pending.expires_ms > world.now_ms() + 599_000 && pending.expires_ms <= world.now_ms() + 600_000);
        let browser = page.cookie.clone().expect("the ceremony cookie");
        assert!(browser.starts_with("__Host-ownrmm_ceremony="), "{browser}");
        // Nothing of it is a credential yet: the operator signs in by nothing, and has no method (OA-35).
        assert!(!shown(world, &cookie, &id).await.password_totp);
        let seed = seed_of(&pending.totp_secret);
        let code_now = |seed: &TotpSeed| seed.code_text_at(TotpSeed::step_at(world.now_ms()));

        // A wrong code consumes the ceremony and is no entry; the right code for it comes too late (OA-31).
        let right = code_now(&seed);
        let wrong = if right == "000000" { "000001" } else { "000000" };
        let reply = page.post(world, SETUP_PASSWORD_CONFIRM, &confirm_password_body(&token, &pending, wrong)).await;
        assert_eq!(refusal(&reply), refused(403, "step_up_failed"));
        let reply = page.post(world, SETUP_PASSWORD_CONFIRM, &confirm_password_body(&token, &pending, &right)).await;
        assert_eq!(refusal(&reply), refused(403, "step_up_failed"));
        assert_eq!(entries_since(world, before).await.len(), 0);
        assert!(!shown(world, &cookie, &id).await.password_totp);

        // The operator begins again and gets another seed. From another browser the ceremony is nobody's,
        // and from a browser that has no cookie at all (OA-12, OA-17).
        let pending = begin_password(world, &mut page, &token, password).await;
        let second = seed_of(&pending.totp_secret);
        assert_ne!(second, seed);
        assert_eq!(page.cookie.as_ref(), Some(&browser), "one browser keeps one value");
        let confirm = confirm_password_body(&token, &pending, &code_now(&second));
        let mut other = Page0::default();
        other.post(world, SETUP_PASSWORD, &json!({ "setup_token": token, "new_password": password })).await;
        assert_ne!(other.cookie, page.cookie);
        assert_eq!(refusal(&other.post(world, SETUP_PASSWORD_CONFIRM, &confirm).await), refused(403, "step_up_failed"));
        let reply = Page0::default().post(world, SETUP_PASSWORD_CONFIRM, &confirm).await;
        assert_eq!(refusal(&reply), refused(403, "step_up_failed"));
        // From its own browser, with its own code, the setup completes. It signs nobody in (OA-29).
        let reply = page.post(world, SETUP_PASSWORD_CONFIRM, &confirm).await;
        assert_eq!((reply.status, reply.body.len()), (204, 0), "{}", reply.text());
        assert!(reply.header("set-cookie").is_none());
        assert_baseline_headers(&reply);
        let entries = entries_since(world, before).await;
        assert_eq!(actions(&entries), ["operator.setup_complete"]);
        assert_eq!(entries[0].entry.actor, AuditActor::Operator(id.clone()));
        assert_eq!(entries[0].entry.target, Some(("operator".to_owned(), Some(id.clone()))));
        assert_eq!((word(&entries[0], "method"), entries[0].entry.detail.len()), (Some("password_totp"), 1));
        let after = shown(world, &cookie, &id).await;
        assert_eq!((after.password_totp, after.passkeys, after.setup_expires_ms), (true, 0, None));

        // The code that completed the setup signs nobody in afterwards; the next one does (OA-31).
        let bea = Account { id: id.clone(), email: address_of("bea"), password: password.to_owned(), seed: second };
        let spent = World::sign_in_body(&bea, password, &code_now(&bea.seed));
        let reply = world.call("POST", SESSION_PATH, None, Some(&spent)).await;
        assert_eq!(refusal(&reply), refused(401, "sign_in_failed"));
        let beas = world.session(&bea).await;
        assert_eq!(status_of(world, "GET", SESSION_PATH, &beas).await, 200);
        // The first seed, which was never confirmed, is nobody's.
        let old = World::sign_in_body(&bea, password, &seed.code_text_at(TotpSeed::step_at(world.now_ms()) + 1));
        world.wall().advance_ms(30_000);
        assert_eq!(world.call("POST", SESSION_PATH, None, Some(&old)).await.status, 401);

        // The token is spent, and every ceremony begun with it is dead: no hash is computed for it again.
        let begun = hashes.begun();
        let failures = setup_failures(world, before).await.len();
        let reply = page.post(world, SETUP_PASSWORD, &json!({ "setup_token": token, "new_password": password })).await;
        assert_eq!(refusal(&reply), refused(401, "setup_refused"));
        assert_eq!(hashes.begun(), begun, "no password is hashed for a refused token");
        let reply = other.post(world, SETUP_PASSWORD_CONFIRM, &confirm).await;
        assert_eq!(refusal(&reply), refused(401, "setup_refused"));
        let failed = setup_failures(world, before).await;
        assert_eq!(
            failed[failures..],
            [("spent".to_owned(), Some(id.clone())), ("spent".to_owned(), Some(id.clone()))]
        );

        // Q-46: the `super_admin` who created the operator was never given the password or the seed, and
        // the token and the seeds that were each returned once are in no later answer, log line or entry.
        let cookie = world.session(&admin).await;
        nowhere(world, &cookie, &[&token, password, &pending.totp_secret, &seed.base32()]).await;
        // What is stored: a hash that is not the password, and a seed that is sealed.
        let (_, hash) = platform::operator_for_sign_in(&world.db, &bea.email).await.expect("lookup").expect("bea");
        let hash = hash.expect("a password hash");
        assert!(hash.verify(password.as_bytes()) && !format!("{hash:?}").contains(password));
        owned.stop().await;
    });
}

#[test]
fn oa_88_a_new_operator_sets_a_passkey_with_their_token_and_a_response_that_does_not_verify_stores_nothing() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let created = create(world, &cookie, "cy", true).await;
        let (id, token) = (created.operator.id.clone(), created.setup_token.clone());
        let before = world.platform_audit().await.len();
        let passkeys = || async {
            let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
            tx.passkeys(&id).await.expect("the passkeys")
        };

        // The first request: creation options for this operator and no other, and the ceremony cookie.
        let mut page = Page0::default();
        let begin = |page: &mut Page0| {
            let (mut page, token) = (page.clone(), token.clone());
            async move {
                let reply = page.post(world, SETUP_PASSKEY_OPTIONS, &json!({ "setup_token": token })).await;
                assert_eq!(reply.status, 200, "{}", reply.text());
                (page, serde_json::from_slice::<serde_json::Value>(&reply.body).expect("options"))
            }
        };
        let (kept, options) = begin(&mut page).await;
        page = kept;
        let asked = &options["public_key"];
        assert_eq!(asked["rp"], json!({ "id": "rmm.example.test", "name": "OwnRMM" }));
        assert_eq!(asked["user"]["name"], "cy@example.test");
        // OA-4: the user handle is the 16 bytes of the operator's identifier.
        let handle = b64_decode(asked["user"]["id"].as_str().expect("text"), 64).expect("base64url");
        assert_eq!(Id::from_bytes(handle.clone().try_into().expect("16 bytes")), id);
        assert_eq!(b64_decode(asked["challenge"].as_str().expect("text"), 64).expect("base64url").len(), 32);
        assert_eq!(asked["excludeCredentials"], json!([]));
        assert_eq!(asked["attestation"], "none");
        assert_eq!(asked["timeout"], 300_000);

        // Refused, each `400 passkey_refused` with nothing stored and no entry (OA-69). A ceremony that was
        // named by its own browser and token is consumed by the attempt, so each begins another.
        let registration = |options: &serde_json::Value, credential: serde_json::Value| json!({ "setup_token": token, "ceremony_id": options["ceremony_id"], "label": "Cy's key", "credential": credential });
        let mut key = Authenticator::new("cy's key");
        let faults = [
            (
                "another origin",
                Fault { origin: Some("https://rmm.example.test.evil.example".to_owned()), ..Fault::default() },
            ),
            ("another challenge", Fault { challenge: Some(b64_encode(&[7; 32])), ..Fault::default() }),
            ("no user verification", Fault { unverified: true, ..Fault::default() }),
        ];
        for (what, fault) in faults {
            let (kept, options) = begin(&mut page).await;
            page = kept;
            let credential = key.register(ORIGIN, &options["public_key"], &fault);
            let reply = page.post(world, SETUP_PASSKEY, &registration(&options, credential)).await;
            assert_eq!(refusal(&reply), refused(400, "passkey_refused"), "{what}");
            // The ceremony is consumed whether or not the response verified (OA-14): a good response for it
            // is refused afterwards.
            let credential = key.register(ORIGIN, &options["public_key"], &Fault::default());
            let reply = page.post(world, SETUP_PASSKEY, &registration(&options, credential)).await;
            assert_eq!(refusal(&reply), refused(400, "passkey_refused"), "{what}, again");
        }
        // A response that is not one, a ceremony nobody began, another browser's ceremony, and a label that
        // is not one.
        let (kept, options) = begin(&mut page).await;
        page = kept;
        let good = key.register(ORIGIN, &options["public_key"], &Fault::default());
        let reply = page.post(world, SETUP_PASSKEY, &registration(&options, json!({ "id": "AA" }))).await;
        assert_eq!(refusal(&reply), refused(400, "passkey_refused"));
        let (kept, options) = begin(&mut page).await;
        page = kept;
        let good_for = |options: &serde_json::Value, key: &mut Authenticator| {
            key.register(ORIGIN, &options["public_key"], &Fault::default())
        };
        let stranger = json!({ "ceremony_id": new_id().expect("an identifier"), "public_key": options["public_key"] });
        let reply = page.post(world, SETUP_PASSKEY, &registration(&stranger, good.clone())).await;
        assert_eq!(refusal(&reply), refused(400, "passkey_refused"));
        let credential = good_for(&options, &mut key);
        let reply = Page0::default().post(world, SETUP_PASSKEY, &registration(&options, credential.clone())).await;
        assert_eq!(refusal(&reply), refused(400, "passkey_refused"), "a browser with no ceremony cookie");
        let mut unlabelled = registration(&options, credential.clone());
        unlabelled["label"] = json!("a\nlabel");
        assert_eq!(refusal(&page.post(world, SETUP_PASSKEY, &unlabelled).await), refused(400, "bad_request"));
        assert_eq!((passkeys().await.len(), entries_since(world, before).await.len()), (0, 0));

        // Accepted: the ceremony that another browser could not spend is still this browser's. The
        // registration stores nothing. It makes the candidate of a second ceremony, whose options name the
        // candidate alone (OA-68).
        let reply = page.post(world, SETUP_PASSKEY, &registration(&options, credential)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let registered: serde_json::Value = serde_json::from_slice(&reply.body).expect("options");
        assert_ne!(registered["ceremony_id"], options["ceremony_id"]);
        assert_ne!(registered["public_key"]["challenge"], options["public_key"]["challenge"]);
        assert_eq!(
            registered["public_key"]["allowCredentials"],
            json!([{ "type": "public-key", "id": b64_encode(key.credential_id()) }])
        );
        assert_eq!(registered["public_key"]["rpId"], "rmm.example.test");
        assert_eq!(registered["public_key"]["userVerification"], "required");
        assert_eq!(passkeys().await.len(), 0, "an unconfirmed candidate is nobody's passkey");
        assert_eq!(shown(world, &cookie, &id).await.passkeys, 0);

        // The confirmation, refused: an assertion that another key signed. It consumes the ceremony, so the
        // candidate dies with it and the registration is made again.
        let confirmation = |registered: &serde_json::Value, credential: serde_json::Value| json!({ "setup_token": token, "ceremony_id": registered["ceremony_id"], "credential": credential });
        let forger = Authenticator::new("somebody else's key");
        let fault = Fault { signed_by: Some(forger.key().clone()), ..Fault::default() };
        let forged = key.assert(ORIGIN, &registered["public_key"], &fault);
        let reply = page.post(world, SETUP_PASSKEY_CONFIRM, &confirmation(&registered, forged)).await;
        assert_eq!(refusal(&reply), refused(400, "passkey_refused"));
        let honest = key.assert(ORIGIN, &registered["public_key"], &Fault::default());
        let reply = page.post(world, SETUP_PASSKEY_CONFIRM, &confirmation(&registered, honest)).await;
        assert_eq!(refusal(&reply), refused(400, "passkey_refused"), "the ceremony was consumed");
        assert_eq!((passkeys().await.len(), entries_since(world, before).await.len()), (0, 0));

        // The whole of it, as a browser sends it: registered, confirmed, stored, and the setup complete.
        let mut key = Authenticator::new("cy's key");
        let reply = set_up_with_passkey(world, &token, &mut key).await;
        assert_eq!((reply.status, reply.body.len()), (204, 0), "{}", reply.text());
        assert!(reply.header("set-cookie").is_none(), "setting up signs nobody in");
        let stored = passkeys().await;
        assert_eq!(stored.len(), 1);
        assert_eq!((stored[0].credential_id.as_slice(), stored[0].label.as_str()), (key.credential_id(), "A test key"));
        // The counter and the first use are the confirming assertion's (OA-59, OA-68).
        assert_eq!((stored[0].sign_count, stored[0].last_used_ms), (1, Some(stored[0].created_ms)));
        let entries = entries_since(world, before).await;
        assert_eq!(actions(&entries), ["operator.setup_complete"]);
        assert_eq!(entries[0].entry.actor, AuditActor::Operator(id.clone()));
        assert_eq!(word(&entries[0], "method"), Some("passkey"));
        assert_eq!(word(&entries[0], "passkey"), Some(stored[0].id.as_str()));
        let after = shown(world, &cookie, &id).await;
        assert_eq!((after.passkeys, after.password_totp, after.setup_expires_ms), (1, false, None));
        // Neither the credential id nor the key is in an entry or in anything a `super_admin` is shown.
        let credential_id = b64_encode(key.credential_id());
        nowhere(world, &cookie, &[&token, &credential_id]).await;

        // The token is spent: a second passkey cannot be set with it, and its ceremonies are dead.
        let reply = Page0::default().post(world, SETUP_PASSKEY_OPTIONS, &json!({ "setup_token": token })).await;
        assert_eq!(refusal(&reply), refused(401, "setup_refused"));
        // A credential id that is some operator's already is refused for anyone, without saying whose
        // (OA-67): a second operator's setup with the same authenticator stores nothing.
        let second = create(world, &cookie, "dee", false).await;
        let mut same = Authenticator::new("cy's key");
        let mut page = Page0::default();
        let options = page.post(world, SETUP_PASSKEY_OPTIONS, &json!({ "setup_token": second.setup_token })).await;
        let options: serde_json::Value = serde_json::from_slice(&options.body).expect("options");
        let credential = same.register(ORIGIN, &options["public_key"], &Fault::default());
        let body = json!({
            "setup_token": second.setup_token, "ceremony_id": options["ceremony_id"], "label": "Mine", "credential": credential
        });
        assert_eq!(refusal(&page.post(world, SETUP_PASSKEY, &body).await), refused(400, "passkey_refused"));
        owned.stop().await;
    });
}

#[test]
fn oa_3_an_operator_origin_with_no_rp_id_has_no_passkey_routes_and_says_so_once() {
    ownrmm_db::testing::run(async {
        let origin = "https://192.0.2.10";
        let Some(owned) = World::start_at_origin(bounds(), origin).await else { return };
        let world = &owned;
        for path in [SETUP_PASSKEY_OPTIONS, SETUP_PASSKEY, SETUP_PASSKEY_CONFIRM] {
            let request = request("POST", path)
                .origin(origin)
                .header("content-type", "application/json")
                .payload(client::Payload::Sized(br#"{"setup_token":"x"}"#.to_vec()));
            let reply = world.server.via_proxy(Listener::Operator, request).await;
            assert_eq!(refusal(&reply), refused(404, "not_found"), "{path}");
        }
        // The password's path needs no relying party: it answers for the token.
        let request = request("POST", SETUP_PASSWORD)
            .origin(origin)
            .header("content-type", "application/json")
            .payload(client::Payload::Sized(br#"{"setup_token":"x","new_password":"twelve chars or more"}"#.to_vec()));
        let reply = world.server.via_proxy(Listener::Operator, request).await;
        assert_eq!(refusal(&reply), refused(401, "setup_refused"));
        let said = world.server.logged("passkeys_unavailable");
        assert_eq!(said.len(), 1);
        assert!(!said[0].to_string().contains("192.0.2.10"), "the origin is a setting and is not logged");
        owned.stop().await;
    });
}

/// A body for a setup route that its type reads, with the token given.
fn setup_body(path: &str, token: &str) -> serde_json::Value {
    let ceremony = "00000000-0000-4000-8000-000000000000";
    match path {
        SETUP_PASSKEY_OPTIONS => json!({ "setup_token": token }),
        SETUP_PASSKEY => json!({ "setup_token": token, "ceremony_id": ceremony, "label": "A key", "credential": {} }),
        SETUP_PASSKEY_CONFIRM => json!({ "setup_token": token, "ceremony_id": ceremony, "credential": {} }),
        SETUP_PASSWORD => json!({ "setup_token": token, "new_password": "a password of twelve bytes or more" }),
        _ => json!({ "setup_token": token, "ceremony_id": ceremony, "totp": "000000" }),
    }
}

#[test]
fn oa_28_every_refused_setup_token_is_one_answer_on_every_setup_route_and_one_entry_that_says_which() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let hashes = world.state().0.password_turns.clone();
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;

        // One token for each way a token can be dead (OA-27), each with the operator it names.
        // Spent: a setup was completed with it.
        let spent = create(world, &cookie, "spent", false).await;
        set_up_with_password(world, &spent.operator.id, "spent", &spent.setup_token).await;
        // Replaced: a later token was issued for its operator.
        let replaced = create(world, &cookie, "replaced", false).await;
        issued(&issue(world, &cookie, &replaced.operator.id, false).await);
        // Disabled: its operator is disabled by something other than the route, which would have ended it.
        // Its token lives a day, so that being disabled is its one fault when the clock is moved below.
        let body = json!({
            "email": address_of("disabled"), "display_name": "disabled", "is_super_admin": false, "setup_lifetime_s": 86_400
        });
        let reply = world.call("POST", OPERATORS, Some(&cookie), Some(&body.to_string())).await;
        let disabled: CreatedOperator = serde_json::from_slice(&reply.body).expect("a created operator");
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        assert!(tx.disable_operator(&disabled.operator.id, world.now_ms()).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        // Dated after the server's clock: a row the server did not write.
        let ahead = create(world, &cookie, "ahead", false).await;
        let ahead_token = b64_encode(&[0x61; 32]);
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        tx.lock_operator(&ahead.operator.id).await.expect("the lock");
        tx.issue_setup_token(&NewSetupToken {
            id: new_id().expect("an identifier"),
            operator: ahead.operator.id.clone(),
            token_sha256: hash_of(&ahead_token),
            issued_by: None,
            issued_ms: world.now_ms() + 2 * HOUR,
            expires_ms: world.now_ms() + 3 * HOUR,
        })
        .await
        .expect("a token");
        tx.commit().await.expect("a commit");
        // Expired: at its expiry, to the millisecond (OA-9). The clock is stopped there.
        let expired = create(world, &cookie, "expired", false).await;
        let good = create(world, &cookie, "good", false).await;
        let stopped = world.wall().stop();
        world.wall().advance_ms(expired.setup_expires_ms - stopped);
        assert_eq!(world.now_ms(), expired.setup_expires_ms);
        // Issued a moment after `expired`'s, the good one has that moment left, or it too is at its end.
        let good_is_good = good.setup_expires_ms > world.now_ms();

        let unknown = b64_encode(&[0x62; 32]);
        let dead: [(&str, String, Option<Id>); 9] = [
            ("unknown_token", unknown, None),
            // Text that is not a token names no row either: empty, short, and not base64url.
            ("unknown_token", String::new(), None),
            ("unknown_token", "x".repeat(42), None),
            ("unknown_token", "+".repeat(43), None),
            ("spent", spent.setup_token.clone(), Some(spent.operator.id.clone())),
            ("replaced", replaced.setup_token.clone(), Some(replaced.operator.id.clone())),
            ("expired", expired.setup_token.clone(), Some(expired.operator.id.clone())),
            ("clock", ahead_token.clone(), Some(ahead.operator.id.clone())),
            ("disabled", disabled.setup_token.clone(), Some(disabled.operator.id.clone())),
        ];
        let before = world.platform_audit().await.len();
        let begun = hashes.begun();
        let mut answers = Vec::new();
        let mut expected = Vec::new();
        for path in SETUP_ROUTES {
            for (reason, token, operator) in &dead {
                let reply = Page0::default().post(world, path, &setup_body(path, token)).await;
                assert_eq!(refusal(&reply), refused(401, "setup_refused"), "{reason} at {path}");
                assert_baseline_headers(&reply);
                assert!(reply.header("set-cookie").is_none(), "{reason} at {path}");
                answers.push(reply);
                expected.push(((*reason).to_owned(), operator.clone()));
            }
        }
        // One answer: the same status, headers and body, byte for byte, whatever was wrong and wherever it
        // was sent (OA-28), as TM-25's test compares sign-ins.
        for answer in &answers[1..] {
            assert_eq!(same_answer(&answers[0], answer), Ok(()));
        }
        // Which check failed is for whoever reads the platform's chain: one entry for each refusal, by
        // `system`, naming the operator when the token names one, and never the token.
        assert_eq!(setup_failures(world, before).await, expected);
        let other: Vec<_> = entries_since(world, before).await;
        assert!(other.iter().all(|stored| stored.entry.action == "operator.setup_failed"), "{:?}", actions(&other));
        assert_eq!(hashes.begun(), begun, "no password is hashed for a refused token");
        let chain = format!("{:?}", world.platform_audit().await);
        for (_, token, _) in dead.iter().filter(|(_, token, _)| token.len() == 43) {
            assert!(!chain.contains(token.as_str()) && !world.server.log.lines().join("\n").contains(token.as_str()));
        }
        // A token with two faults always gets the same word, the first in OA-27's order: the spent token's
        // operator is disabled too, and it is still `spent`.
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        assert!(tx.disable_operator(&spent.operator.id, world.now_ms()).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        let before = world.platform_audit().await.len();
        Page0::default()
            .post(world, SETUP_PASSKEY_OPTIONS, &setup_body(SETUP_PASSKEY_OPTIONS, &spent.setup_token))
            .await;
        assert_eq!(setup_failures(world, before).await, [("spent".to_owned(), Some(spent.operator.id.clone()))]);

        // A body the route's type cannot read is `400`, before any token is looked at, and no entry.
        let before = world.platform_audit().await.len();
        for path in SETUP_ROUTES {
            for body in [json!({}), json!({ "setup_token": 7 }), json!({ "setup_token": good.setup_token, "more": 1 })]
            {
                let reply = Page0::default().post(world, path, &body).await;
                assert_eq!(refusal(&reply), refused(400, "bad_request"), "{path}: {body}");
            }
        }
        assert_eq!(world.platform_audit().await.len(), before);
        // The token beside the expired one, a millisecond before its own end, is good: the same request is
        // answered otherwise for it.
        if good_is_good {
            let reply =
                Page0::default().post(world, SETUP_PASSKEY_OPTIONS, &json!({ "setup_token": good.setup_token })).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
        }
        owned.stop().await;
    });
}

#[test]
fn oa_74_requests_that_carry_a_setup_token_are_limited_by_client_address_before_the_body_is_read() {
    ownrmm_db::testing::run(async {
        // The production limit: ten in five minutes, across the five routes.
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        assert_eq!(world.state().0.bounds.setup_requests, Rule { limit: 10, window_ms: 300_000 });
        let before = world.platform_audit().await.len();
        let unknown = b64_encode(&[0x63; 32]);
        for sent in 0..10 {
            let path = SETUP_ROUTES[sent % SETUP_ROUTES.len()];
            // A body that cannot be read counts too: the limit is spent before the body is.
            let body = if sent % 2 == 0 { setup_body(path, &unknown) } else { json!({ "not": "a setup request" }) };
            let reply = Page0::default().post(world, path, &body).await;
            assert_eq!(reply.status, if sent % 2 == 0 { 401 } else { 400 }, "request {sent}");
        }
        for path in SETUP_ROUTES {
            let reply = Page0::default().post(world, path, &setup_body(path, &unknown)).await;
            assert_eq!(refusal(&reply), refused(429, "rate_limited"), "{path}");
            let retry: u64 = reply.header("retry-after").expect("retry-after").parse().expect("seconds");
            assert!((1..=300).contains(&retry), "{retry}");
        }
        // A limited request verifies nothing and writes no entry: five were refused for their token.
        assert_eq!(setup_failures(world, before).await.len(), 5);
        // Another address has its own window.
        let request =
            World::build("POST", SETUP_PASSWORD, None, Some(&setup_body(SETUP_PASSWORD, &unknown).to_string()));
        let reply =
            send(world.server.address(Listener::Operator), &request.mark(OPERATOR_MARK).from(ELSEWHERE[0])).await;
        assert_eq!(refusal(&reply), refused(401, "setup_refused"));
        owned.stop().await;
    });
}

#[test]
fn oa_22_a_change_ends_what_it_must_writes_one_entry_that_says_what_changed_and_a_request_that_changes_nothing_writes_none()
 {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let second = world.operator("second", true).await;
        let plain = world.operator("plain", false).await;
        let cookie = world.session(&admin).await;
        let (seconds, plains) = (world.session(&second).await, world.session(&plain).await);
        let before = world.platform_audit().await.len();

        // The address and the name alone: one entry that names both, and no session ends.
        let reply =
            put(world, &cookie, &plain.id, &change_body("Plain.Renamed@Example.Test", "Plain Renamed", false, false))
                .await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let after: OperatorInfo = serde_json::from_slice(&reply.body).expect("an operator");
        assert_eq!(
            (after.email.as_str(), after.display_name.as_str()),
            ("plain.renamed@example.test", "Plain Renamed")
        );
        assert_eq!((after.password_totp, after.is_super_admin, after.disabled), (true, false, false));
        assert_eq!(status_of(world, "GET", SESSION_PATH, &plains).await, 200);
        let entries = entries_since(world, before).await;
        assert_eq!(actions(&entries), ["operator.change"]);
        assert_eq!(entries[0].entry.actor, AuditActor::Operator(admin.id.clone()));
        assert_eq!(entries[0].entry.target, Some(("operator".to_owned(), Some(plain.id.clone()))));
        assert_eq!(
            (changed(&entries[0]), number(&entries[0], "sessions_ended")),
            (vec!["email", "display_name"], Some(0))
        );
        assert_eq!(entries[0].entry.detail.len(), 2, "an address is in no entry");
        let plain = Account { email: "plain.renamed@example.test".to_owned(), ..plain };
        // The same again changes nothing, writes nothing, and answers as a change does (MT-72).
        let again = put(world, &cookie, &plain.id, &change_body(&plain.email, "Plain Renamed", false, false)).await;
        assert_eq!((again.status, again.body.as_slice()), (200, reply.body.as_slice()));
        assert_eq!(entries_since(world, before).await.len(), 1);

        // A promotion: the operator's sessions end, so that they sign in with the authority they now have.
        let reply = put(world, &cookie, &plain.id, &change_body(&plain.email, "Plain Renamed", true, false)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        assert_eq!(status_of(world, "GET", SESSION_PATH, &plains).await, 401);
        let entries = entries_since(world, before).await;
        assert_eq!((changed(&entries[1]), flag(&entries[1], "is_super_admin")), (vec!["is_super_admin"], Some(true)));
        assert_eq!((number(&entries[1], "sessions_ended"), flag(&entries[1], "disabled")), (Some(1), None));
        let plains = world.session(&plain).await;
        assert_eq!(world.call("GET", OPERATORS, Some(&plains), None).await.status, 200, "a `super_admin` now");

        // A disabling: every session of theirs ends, they sign in by nothing, and a token of theirs that
        // was still unspent is ended for good (OA-22).
        let fresh = create(world, &cookie, "fresh", false).await;
        let made = entries_since(world, before).await.len();
        let reply =
            put(world, &cookie, &fresh.operator.id, &change_body("fresh@example.test", "fresh", false, true)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let after: OperatorInfo = serde_json::from_slice(&reply.body).expect("an operator");
        assert_eq!((after.disabled, after.setup_expires_ms), (true, None));
        let entry = &entries_since(world, before).await[made];
        assert_eq!(
            (changed(entry), flag(entry, "disabled"), flag(entry, "setup_token_ended")),
            (vec!["disabled"], Some(true), Some(true))
        );
        let reply = put(world, &cookie, &second.id, &standing(&second, true, true)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let entry = &entries_since(world, before).await[made + 1];
        assert_eq!((number(entry, "sessions_ended"), flag(entry, "setup_token_ended")), (Some(1), Some(false)));
        assert_eq!(status_of(world, "GET", SESSION_PATH, &seconds).await, 401);
        assert_eq!(refusal(&world.sign_in(&second).await), refused(401, "sign_in_failed"));
        // Enabled again, they have the methods they had, and the token that was ended stays ended.
        let cookie = world.session(&admin).await;
        for (id, body) in [
            (&second.id, standing(&second, true, false)),
            (&fresh.operator.id, change_body("fresh@example.test", "fresh", false, false)),
        ] {
            assert_eq!(put(world, &cookie, id, &body).await.status, 200);
        }
        assert_eq!(world.sign_in(&second).await.status, 200);
        let failures = world.platform_audit().await.len();
        let reply =
            Page0::default().post(world, SETUP_PASSKEY_OPTIONS, &json!({ "setup_token": fresh.setup_token })).await;
        assert_eq!(refusal(&reply), refused(401, "setup_refused"));
        assert_eq!(setup_failures(world, failures).await, [("replaced".to_owned(), Some(fresh.operator.id.clone()))]);
        assert_eq!(shown(world, &cookie, &fresh.operator.id).await.setup_expires_ms, None);

        // Refused, each changing nothing and writing nothing. Nobody disables or demotes themself (OA-22).
        let made = entries_since(world, before).await.len();
        for body in [standing(&admin, true, true), standing(&admin, false, false)] {
            assert_eq!(refusal(&put(world, &cookie, &admin.id, &body).await), refused(409, "conflict"));
        }
        // An address another operator has, disabled or not: `409`, and the sessions the request would have
        // ended are not ended, since nothing of it is kept.
        let seconds = world.session(&second).await;
        let taken = change_body(&plain.email, "second", false, false);
        assert_eq!(refusal(&put(world, &cookie, &second.id, &taken).await), refused(409, "conflict"));
        assert_eq!(status_of(world, "GET", SESSION_PATH, &seconds).await, 200);
        assert!(stored_operator(world, &second.id).await.is_super_admin);
        // A member left out, an address or a name that is not one, an unknown member; and nobody.
        for body in [
            json!({ "email": second.email, "display_name": "second", "is_super_admin": true }),
            json!({ "email": second.email, "display_name": "second", "disabled": false }),
            json!({ "email": "second", "display_name": "second", "is_super_admin": true, "disabled": false }),
            json!({ "email": second.email, "display_name": "", "is_super_admin": true, "disabled": false }),
            json!({ "email": second.email, "display_name": "s", "is_super_admin": true, "disabled": false, "password": "x" }),
        ] {
            assert_eq!(put(world, &cookie, &second.id, &body.to_string()).await.status, 400, "{body}");
        }
        for nobody in ["00000000-0000-4000-8000-000000000000", "not-a-uuid"] {
            let path = format!("{OPERATORS}/{nobody}");
            let reply = world.call("PUT", &path, Some(&cookie), Some(&standing(&second, true, false))).await;
            assert_eq!(refusal(&reply), refused(404, "not_found"), "{nobody}");
        }
        // No session; an operator who is no `super_admin`; a proof that is five minutes old (MT-71).
        let fresh_path = operator_path(&fresh.operator.id);
        let disabling = change_body("fresh@example.test", "fresh", false, true);
        assert_eq!(world.call("PUT", &fresh_path, None, Some(&disabling)).await.status, 401);
        restore(world, &plain, false).await;
        let plains = world.session(&plain).await;
        let reply = world.call("PUT", &fresh_path, Some(&plains), Some(&disabling)).await;
        assert_eq!(refusal(&reply), refused(403, "permission_denied"));
        world.wall().advance_ms(300_000);
        let reply = world.call("PUT", &fresh_path, Some(&cookie), Some(&disabling)).await;
        assert_eq!(refusal(&reply), refused(403, "step_up_required"));
        assert_eq!(entries_since(world, before).await.len(), made);
        assert!(!stored_operator(world, &fresh.operator.id).await.disabled);
        owned.stop().await;
    });
}

#[test]
fn oa_33_recovery_removes_every_factor_and_ends_every_session_only_when_the_request_says_so() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let lost = world.operator("lost", false).await;
        let cookie = world.session(&admin).await;
        let losts = world.session(&lost).await;
        let before = world.platform_audit().await.len();

        // An operator who has factors: a new token is recovery, and only when the request says so (OA-26).
        assert_eq!(refusal(&issue(world, &cookie, &lost.id, false).await), refused(409, "conflict"));
        assert_eq!(status_of(world, "GET", SESSION_PATH, &losts).await, 200);
        assert_eq!(entries_since(world, before).await.len(), 0);
        // Said: every factor is removed and every session ended, in the transaction that issues the token.
        let reply = issue(world, &cookie, &lost.id, true).await;
        let token = issued(&reply);
        assert!(reply.header("set-cookie").is_none());
        assert_eq!(status_of(world, "GET", SESSION_PATH, &losts).await, 401);
        assert_eq!(refusal(&world.sign_in(&lost).await), refused(401, "sign_in_failed"));
        let after = shown(world, &cookie, &lost.id).await;
        assert_eq!(
            (after.password_totp, after.passkeys, after.setup_expires_ms),
            (false, 0, Some(token.setup_expires_ms))
        );
        let entries = entries_since(world, before).await;
        assert_eq!(actions(&entries), ["operator.setup_issue"]);
        assert_eq!(entries[0].entry.actor, AuditActor::Operator(admin.id.clone()));
        assert_eq!(entries[0].entry.target, Some(("operator".to_owned(), Some(lost.id.clone()))));
        assert_eq!((flag(&entries[0], "replaced"), number(&entries[0], "sessions_ended")), (Some(false), Some(1)));
        let Some(Value::Object(removed)) = entries[0].entry.detail.get("removed") else { panic!("no count") };
        assert_eq!(
            (removed.get("passkeys"), removed.get("password"), removed.get("totp")),
            (Some(&Value::Int(0)), Some(&Value::Bool(true)), Some(&Value::Bool(true)))
        );
        let stored = platform::setup_token_by_hash(&world.db, &hash_of(&token.setup_token)).await.expect("lookup");
        assert_eq!(word(&entries[0], "setup_token"), Some(stored.expect("the token").id.as_str()));

        // The operator has no factor now: a lost token is issued again, whatever `recover` says, and the
        // one before it is dead from then on (OA-26).
        let again = issued(&issue(world, &cookie, &lost.id, false).await);
        let entry = &entries_since(world, before).await[1];
        assert_eq!((flag(entry, "replaced"), number(entry, "sessions_ended")), (Some(true), Some(0)));
        let failures = world.platform_audit().await.len();
        let reply = Page0::default().post(world, SETUP_PASSWORD, &setup_body(SETUP_PASSWORD, &token.setup_token)).await;
        assert_eq!(refusal(&reply), refused(401, "setup_refused"));
        assert_eq!(setup_failures(world, failures).await, [("replaced".to_owned(), Some(lost.id.clone()))]);
        // An abandoned setup: the token is never used and expires. Its operator signs in by nothing, and a
        // `super_admin` issues another (OA-35).
        world.wall().advance_ms(HOUR);
        let failures = world.platform_audit().await.len();
        let reply = Page0::default().post(world, SETUP_PASSWORD, &setup_body(SETUP_PASSWORD, &again.setup_token)).await;
        assert_eq!(refusal(&reply), refused(401, "setup_refused"));
        assert_eq!(setup_failures(world, failures).await, [("expired".to_owned(), Some(lost.id.clone()))]);
        assert_eq!(refusal(&world.sign_in(&lost).await), refused(401, "sign_in_failed"));
        let cookie = world.session(&admin).await;
        assert_eq!(shown(world, &cookie, &lost.id).await.setup_expires_ms, None);
        let third = issued(&issue(world, &cookie, &lost.id, true).await);
        // With it the operator sets credentials of their own, and signs in with those and not the old.
        let found = set_up_with_password(world, &lost.id, "lost", &third.setup_token).await;
        assert_eq!(world.sign_in(&found).await.status, 200);
        assert_eq!(refusal(&world.sign_in(&lost).await), refused(401, "sign_in_failed"));

        // A disabled operator gets no token (OA-26); nor does nobody; nor a life outside the limits.
        let cookie = world.session(&admin).await;
        assert_eq!(put(world, &cookie, &lost.id, &standing(&lost, false, true)).await.status, 200);
        let made = entries_since(world, before).await.len();
        for recover in [false, true] {
            assert_eq!(refusal(&issue(world, &cookie, &lost.id, recover).await), refused(409, "conflict"));
        }
        let nobody = Id::parse("00000000-0000-4000-8000-000000000000").expect("an identifier");
        assert_eq!(refusal(&issue(world, &cookie, &nobody, true).await), refused(404, "not_found"));
        for body in [
            json!({ "recover": true, "setup_lifetime_s": 599 }),
            json!({ "recover": true, "setup_lifetime_s": 86_401 }),
            json!({ "recover": true }),
            json!({ "setup_lifetime_s": null }),
        ] {
            let reply = world.call("POST", &token_path(&admin.id), Some(&cookie), Some(&body.to_string())).await;
            assert_eq!(refusal(&reply), refused(400, "bad_request"), "{body}");
        }

        // OA-33: through the console a recovery never leaves the instance without a usable `super_admin`.
        // The only one cannot recover themself.
        assert_eq!(refusal(&issue(world, &cookie, &admin.id, true).await), refused(409, "conflict"));
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 200);
        assert_eq!(entries_since(world, before).await.len(), made);
        // With another usable `super_admin` they may: the answer carries the token, and the session that
        // asked is among those ended.
        let second = world.operator("second", true).await;
        let cookie = world.session(&admin).await;
        let own = issued(&issue(world, &cookie, &admin.id, true).await);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 401);
        assert_eq!(refusal(&world.sign_in(&admin).await), refused(401, "sign_in_failed"));
        let recovered = set_up_with_password(world, &admin.id, "admin", &own.setup_token).await;
        let cookie = world.session(&recovered).await;
        assert_eq!(world.call("GET", OPERATORS, Some(&cookie), None).await.status, 200, "still a `super_admin`");
        // Another `super_admin` may recover them too, since one usable `super_admin` remains: themself.
        let seconds = world.session(&second).await;
        let reply = issue(world, &seconds, &recovered.id, true).await;
        assert_eq!(reply.status, 201, "a usable `super_admin` remains: {}", reply.text());
        // No session and no proof: refused before anything is read.
        assert_eq!(world.call("POST", &token_path(&second.id), None, Some(&issue_body(true))).await.status, 401);
        world.wall().advance_ms(300_000);
        assert_eq!(refusal(&issue(world, &seconds, &second.id, true).await), refused(403, "step_up_required"));
        owned.stop().await;
    });
}

#[test]
fn oa_34_the_last_super_admin_is_recovered_from_the_host_and_sets_new_credentials_with_the_token() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let before = world.platform_audit().await.len();
        // What `ownrmm-cli operator recover` does, from outside the server: the same function, with a token
        // the tool made. The console refuses this for the last usable `super_admin`; the host does not.
        assert_eq!(refusal(&issue(world, &cookie, &admin.id, true).await), refused(409, "conflict"));
        let token = b64_encode(&random_bytes::<32>().expect("random bytes"));
        let row = HostToken { id: new_id().expect("an identifier"), token_sha256: hash_of(&token), lifetime_ms: HOUR };
        let wall = world.wall().clone();
        let done =
            platform::recover_from_host(&world.db, &admin.email, &row, move || wall.now_ms()).await.expect("recovery");
        let HostRecovery::Recovered { operator, issued } = done else { panic!("not recovered: {done:?}") };
        assert_eq!((operator, issued.sessions_ended, issued.removed.password), (admin.id.clone(), 1, true));
        // The session is ended at its next request, and the old factors sign nobody in.
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 401);
        assert_eq!(refusal(&world.sign_in(&admin).await), refused(401, "sign_in_failed"));
        let entries = entries_since(world, before).await;
        assert_eq!(actions(&entries), ["operator.setup_issue"]);
        assert_eq!(entries[0].entry.actor, AuditActor::System);
        // The token works at the server's setup routes as one of its own does.
        let recovered = set_up_with_password(world, &admin.id, "admin", &token).await;
        let cookie = world.session(&recovered).await;
        assert_eq!(world.call("GET", OPERATORS, Some(&cookie), None).await.status, 200);
        nowhere(world, &cookie, &[&token, &recovered.password, &recovered.seed.base32()]).await;
        owned.stop().await;
    });
}

/// Two requests, each held at its body's last byte and then released together, and their answers in the
/// order the requests were given.
async fn at_once(world: &World, first: Request, second: Request) -> (Reply, Reply) {
    let room = world.state().room(crate::room::Stage::Body, Listener::Operator);
    let before = room.occupied();
    let requests = [first.mark(OPERATOR_MARK).from(CLIENT), second.mark(OPERATOR_MARK).from(ELSEWHERE[0])];
    let held = hold(world.server.address(Listener::Operator), &requests).await;
    until("both bodies are being read", || room.occupied() == before + 2).await;
    let mut replies = held.release().await;
    let second = replies.remove(1);
    (replies.remove(0), second)
}

#[test]
fn oa_89_two_super_admins_who_demote_or_disable_each_other_at_once_leave_exactly_one() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(bounds(), 6).await else { return };
        let world = &owned;
        // The instance's only two `super_admin`s.
        let ada = world.operator("ada", true).await;
        let bea = world.operator("bea", true).await;
        let rounds = 8;
        for round in 0..rounds {
            let (adas, beas) = (world.session(&ada).await, world.session(&bea).await);
            let before = world.platform_audit().await.len();
            // Each demotes the other, and in every other round one of them disables instead: a demotion
            // against a disabling. Both are judged at the gate before either commits.
            let by_ada = standing(&bea, false, false);
            let by_bea = if round % 2 == 0 { standing(&ada, false, false) } else { standing(&ada, true, true) };
            let (first, second) = at_once(
                world,
                World::build("PUT", &operator_path(&bea.id), Some(&adas), Some(&by_ada)),
                World::build("PUT", &operator_path(&ada.id), Some(&beas), Some(&by_bea)),
            )
            .await;
            // Exactly one commits. The other waited for the platform's one row, and is judged for its own
            // authority first: the change that won ended its session, so it is told what the gate would
            // tell it now, and changes nothing (OA-23).
            let mut statuses = [first.status, second.status];
            statuses.sort_unstable();
            assert_eq!(statuses, [200, 401], "round {round}: {} / {}", first.text(), second.text());
            let ada_won = first.status == 200;
            let (winner, loser) = if ada_won { (&ada, &bea) } else { (&bea, &ada) };
            let (winners, losers) = if ada_won { (&adas, &beas) } else { (&beas, &adas) };
            assert_eq!(refusal(if ada_won { &second } else { &first }), refused(401, "unauthenticated"));
            // One usable `super_admin` remains, and it is the one whose change committed.
            let (won, lost) = (stored_operator(world, &winner.id).await, stored_operator(world, &loser.id).await);
            assert!(won.is_super_admin && !won.disabled, "round {round}");
            assert!(!lost.is_super_admin || lost.disabled, "round {round}");
            // The affected operator's sessions are ended, and the other's is as it was.
            assert_eq!(status_of(world, "GET", SESSION_PATH, losers).await, 401);
            assert_eq!(world.call("GET", OPERATORS, Some(winners), None).await.status, 200);
            let entries = entries_since(world, before).await;
            assert_eq!(actions(&entries), ["operator.change"], "round {round}");
            assert_eq!(entries[0].entry.actor, AuditActor::Operator(winner.id.clone()));
            // The session of this round, and those of the rounds they won.
            assert!(number(&entries[0], "sessions_ended") >= Some(1));
            restore(world, loser, true).await;
        }
        owned.stop().await;
    });
}

#[test]
fn oa_23_no_change_leaves_the_instance_without_a_usable_super_admin() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let only = world.operator("only", true).await;
        // A `super_admin` who has no way to sign in is not a usable one (OA-7). They hold a session here
        // only because the test wrote one: no route leaves an operator so.
        let hollow = new_id().expect("an identifier");
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        tx.create_operator(&NewOperator {
            id: hollow.clone(),
            email: address_of("hollow"),
            display_name: "hollow".to_owned(),
            is_super_admin: true,
            created_ms: world.now_ms(),
        })
        .await
        .expect("an operator");
        tx.commit().await.expect("a commit");
        let hollows = session_for(world, &hollow).await;
        let before = world.platform_audit().await.len();
        // Disabling, demoting or recovering the only usable `super_admin` is `409`, and changes nothing.
        for body in [standing(&only, true, true), standing(&only, false, false), standing(&only, false, true)] {
            assert_eq!(refusal(&put(world, &hollows, &only.id, &body).await), refused(409, "conflict"), "{body}");
        }
        assert_eq!(refusal(&issue(world, &hollows, &only.id, true).await), refused(409, "conflict"));
        let row = stored_operator(world, &only.id).await;
        assert!(row.is_super_admin && !row.disabled);
        assert_eq!(world.sign_in(&only).await.status, 200);
        assert_eq!(entries_since(world, before).await.len(), 0);
        // A change that lowers nothing is not counted against: the same operator is renamed.
        let renamed = change_body(&only.email, "The Only One", true, false);
        assert_eq!(put(world, &hollows, &only.id, &renamed).await.status, 200);
        // With a second usable `super_admin`, the first may be demoted.
        let second = world.operator("second", true).await;
        let hollows = session_for(world, &hollow).await;
        let demoted = change_body(&only.email, "The Only One", false, false);
        assert_eq!(put(world, &hollows, &only.id, &demoted).await.status, 200);
        // And then the second is the last, and may not be.
        assert_eq!(
            refusal(&put(world, &hollows, &second.id, &standing(&second, false, false)).await),
            refused(409, "conflict")
        );
        owned.stop().await;
    });
}

#[test]
fn oa_89_two_completions_with_one_setup_token_store_one_set_of_credentials() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(bounds(), 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        for round in 0..6 {
            let name = format!("racer{round}");
            let created = create(world, &cookie, &name, false).await;
            let token = created.setup_token.clone();
            let before = world.platform_audit().await.len();
            // Two tabs of one browser, each with a password and a seed of its own, and both confirm at once
            // with a right code. In every other round both confirm the same ceremony instead.
            let mut page = Page0::default();
            let first = begin_password(world, &mut page, &token, "the first tab's password").await;
            let second = if round % 2 == 0 {
                begin_password(world, &mut page, &token, "the second tab's password").await
            } else {
                first.clone()
            };
            let step = TotpSeed::step_at(world.now_ms());
            let code = |pending: &PendingTotp| seed_of(&pending.totp_secret).code_text_at(step);
            let (one, other) = at_once(
                world,
                page.request(SETUP_PASSWORD_CONFIRM, &confirm_password_body(&token, &first, &code(&first))),
                page.request(SETUP_PASSWORD_CONFIRM, &confirm_password_body(&token, &second, &code(&second))),
            )
            .await;
            // One completes. The other finds the token spent, under the operator's row (OA-32).
            let mut statuses = [one.status, other.status];
            statuses.sort_unstable();
            assert_eq!(statuses, [204, 401], "round {round}: {} / {}", one.text(), other.text());
            assert_eq!(refusal(if one.status == 204 { &other } else { &one }), refused(401, "setup_refused"));
            let entries = entries_since(world, before).await;
            assert_eq!(actions(&entries), ["operator.setup_complete", "operator.setup_failed"], "round {round}");
            assert_eq!(word(&entries[1], "reason"), Some("spent"));
            // The credentials are the winner's, whole: its password with its seed, and not a mixture.
            let won = if one.status == 204 { &first } else { &second };
            let password =
                if std::ptr::eq(won, &first) { "the first tab's password" } else { "the second tab's password" };
            let password = if round % 2 == 0 { password } else { "the first tab's password" };
            let account = Account {
                id: created.operator.id.clone(),
                email: address_of(&name),
                password: password.to_owned(),
                seed: seed_of(&won.totp_secret),
            };
            assert_eq!(world.sign_in(&account).await.status, 200, "round {round}");
        }
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_disabling_meets_one_change_at_the_row_while_its_operators_queue_is_full_and_holds_one_connection() {
    ownrmm_db::testing::run(async {
        // Three may wait for one operator's turn. The pool has room for the held change, two disablings
        // and the gate's lookups.
        let bounds = Bounds { turn_waiting_per_operator: 3, ..bounds() };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;
        let locks = world.database.connect(3).await;
        let ann = world.operator("ann", true).await;
        let tom = world.operator("tom", true).await;
        let cat = world.operator("cat", true).await;
        let dan = world.operator("dan", false).await;
        let (anns, toms, cats) = (world.session(&ann).await, world.session(&tom).await, world.session(&cat).await);
        let dans = world.session(&dan).await;
        let before = world.platform_audit().await.len();

        // A change of the operator who is to be disabled is held in its transaction, at the platform's
        // head, which the test holds. More of theirs arrive from other addresses, each seen waiting for the
        // turn before the next is sent, until the queue is full: one more is refused a place.
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let held = flight(world, "POST", TENANTS_PATH, &toms, Some(&tenant_body("Held")));
        until_waiting(&locks, 1).await;
        let mut queued = Vec::new();
        for (sent, client) in (0_usize..).zip(ELSEWHERE) {
            queued.push(flight_from(
                world,
                client,
                "POST",
                TENANTS_PATH,
                &toms,
                Some(&tenant_body(&format!("Queued {sent}"))),
            ));
            until_queued(world, &tom, sent + 1).await;
        }
        let full = world.call("POST", TENANTS_PATH, Some(&toms), Some(&tenant_body("No place"))).await;
        assert_eq!(refusal(&full), refused(429, "rate_limited"));

        // Another `super_admin` disables them, through the route. The disabling takes its own operator's
        // turn and never the other's: it does not queue behind the four requests of the operator it is made
        // to. It waits at that operator's row, where it meets the one change that is in flight.
        let disabling = flight(world, "PUT", &operator_path(&tom.id), &anns, Some(&standing(&tom, true, true)));
        until_waiting(&locks, 2).await;
        assert_eq!((turns.held(), turns.waiting_for(&tom.id), turns.waiting_for(&ann.id)), (2, 3, 0));
        // The test's hold on the head, the held change and the disabling: the queue of four holds one
        // connection, as before the disabling arrived.
        assert_eq!(in_a_transaction(&locks).await, 3);
        // The platform's one row is held through the disabling's wait (MT-95, place 1). The disabling of
        // another operator, by a third `super_admin`, waits for it there: three wait for a lock now.
        let second = flight(world, "PUT", &operator_path(&dan.id), &cats, Some(&standing(&dan, false, true)));
        until_waiting(&locks, 3).await;
        assert_eq!((turns.held(), turns.waiting()), (3, 3));
        assert_eq!(in_a_transaction(&locks).await, 4);
        assert_eq!(waiting_for_a_lock(&locks).await, 3);
        // Reads are answered throughout, the disabled-to-be operator's own included.
        assert_eq!(status_of(world, "GET", SESSION_PATH, &toms).await, 200);

        // The held change ends. It commits: it asked before the disabling, which is next at the row. The
        // changes that waited for the operator's turn come to the row one at a time. One that arrives in the
        // instant the row changes hands may still pass the disabling (MT-95, "The order of the wait"), and then
        // it was made while its operator stood. From the disabling on, each is answered as the gate would
        // answer it now, and none of them is made.
        drop(head);
        assert_eq!(landed(held).await.status, 201);
        assert_eq!(landed(disabling).await.status, 200);
        let mut answers = Vec::new();
        for flight in queued {
            answers.push(landed(flight).await);
        }
        let passed = answers.iter().take_while(|answer| answer.status == 201).count();
        for answer in answers.iter().skip(passed) {
            assert_eq!(refusal(answer), refused(401, "unauthenticated"));
        }
        assert_eq!(landed(second).await.status, 200);
        let mut expected = vec!["tenant.create Held".to_owned()];
        expected.extend((0..passed).map(|sent| format!("tenant.create Queued {sent}")));
        expected.extend(["operator.change".to_owned(), "operator.change".to_owned()]);
        assert_eq!(
            chain_since(world, before).await,
            expected,
            "the held change, what passed, and the two disablings in the order they took the platform's row"
        );
        assert_eq!(status_of(world, "GET", SESSION_PATH, &toms).await, 401);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &dans).await, 401);
        assert!(stored_operator(world, &tom.id).await.disabled && stored_operator(world, &dan.id).await.disabled);
        assert_eq!(refusal(&world.sign_in(&tom).await), refused(401, "sign_in_failed"));
        until("nothing is kept for an operator with no request", || turns.remembered() == 0).await;
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_23_a_disabling_that_meets_the_statement_limit_changes_nothing_is_answered_503_and_is_made_again() {
    ownrmm_db::testing::run(async {
        // A tenth of the host's limit and less: a statement may wait a second and a half.
        let Some(owned) = World::start_limited(bounds(), 4, Some(1_500)).await else { return };
        let world = &owned;
        let locks = world.database.connect(2).await;
        let ann = world.operator("ann", true).await;
        let tom = world.operator("tom", false).await;
        let (anns, toms) = (world.session(&ann).await, world.session(&tom).await);
        let before = world.platform_audit().await.len();
        // The operator's row is held from outside the server, as a slow change of theirs holds it, for
        // longer than a statement may wait.
        let mut holder = PlatformTx::begin(&locks).await.expect("a transaction");
        assert!(holder.lock_operator(&tom.id).await.expect("the lock").is_some());
        let asked = std::time::Instant::now();
        let reply = put(world, &anns, &tom.id, &standing(&tom, false, true)).await;
        assert_eq!(refusal(&reply), refused(503, "unavailable"));
        assert!(asked.elapsed() >= Duration::from_millis(1_400), "{:?}", asked.elapsed());
        // Nothing of it is kept: the operator is as they were, their session too, and no entry is written.
        drop(holder);
        assert!(!stored_operator(world, &tom.id).await.disabled);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &toms).await, 200);
        assert_eq!(entries_since(world, before).await.len(), 0);
        until("the abandoned disabling has let its turn go", || world.state().0.turns.remembered() == 0).await;
        // Made again, with the row free, it goes through.
        assert_eq!(put(world, &anns, &tom.id, &standing(&tom, false, true)).await.status, 200);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &toms).await, 401);
        assert_eq!(actions(&entries_since(world, before).await), ["operator.change"]);
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_request_whose_authority_a_change_to_its_operator_took_away_is_answered_as_the_gate_would_now() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(bounds(), 6).await else { return };
        let world = &owned;
        let locks = world.database.connect(2).await;
        let ann = world.operator("ann", true).await;
        let tom = world.operator("tom", true).await;
        let cookie = world.session(&ann).await;
        let room = world.state().room(crate::room::Stage::Body, Listener::Operator);

        // A change by a `super_admin` is held at its body. Meanwhile another demotes them, through the
        // route, which ends their sessions. Released, the held change is refused and creates nothing.
        for (round, body) in [standing(&tom, false, false), standing(&tom, true, true)].into_iter().enumerate() {
            let toms = world.session(&tom).await;
            let before = count_of(world, "tenant.create").await;
            let request = operator_request("POST", TENANTS_PATH, Some(&toms), Some(&tenant_body("Too late")));
            let held = hold(world.server.address(Listener::Operator), &[request]).await;
            until("the held body is being read", || room.occupied() == 1).await;
            let cookie = world.session(&ann).await;
            assert_eq!(put(world, &cookie, &tom.id, &body).await.status, 200, "round {round}");
            assert_eq!(refusal(&held.release().await.remove(0)), refused(401, "unauthenticated"));
            assert_eq!(count_of(world, "tenant.create").await, before);
            restore(world, &tom, true).await;
        }

        // A setup request is judged again under its operator's row. Its token read good on the pool; the
        // row is held from outside, and under that hold the operator is disabled. When the row comes, the
        // token is one of a disabled operator's, and nothing is begun (OA-27, OA-77).
        let created = create(world, &cookie, "new", false).await;
        let before = world.platform_audit().await.len();
        let mut holder = PlatformTx::begin(&locks).await.expect("a transaction");
        assert!(holder.lock_operator(&created.operator.id).await.expect("the lock").is_some());
        let body = json!({ "setup_token": created.setup_token }).to_string();
        let address = world.server.address(Listener::Operator);
        let request = World::build("POST", SETUP_PASSKEY_OPTIONS, None, Some(&body)).mark(OPERATOR_MARK).from(CLIENT);
        let arriving = tokio::spawn(async move { send(address, &request).await });
        until_waiting(&locks, 1).await;
        // It holds the turn of the token's operator while it waits, and no other.
        assert!(world.state().0.turns.is_held(&created.operator.id));
        assert!(holder.disable_operator(&created.operator.id, world.now_ms()).await.expect("disabled"));
        holder.commit().await.expect("a commit");
        let reply = landed(arriving).await;
        assert_eq!(refusal(&reply), refused(401, "setup_refused"));
        assert!(reply.header("set-cookie").is_none());
        assert_eq!(setup_failures(world, before).await, [("disabled".to_owned(), Some(created.operator.id.clone()))]);
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn oa_13_a_setup_that_waits_past_its_tokens_or_its_ceremonys_life_completes_nothing() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(bounds(), 6).await else { return };
        let world = &owned;
        let locks = world.database.connect(2).await;
        let admin = world.operator("admin", true).await;
        // (a) A token that lives a day, and a ceremony that lives ten minutes: the completion waits at the
        // platform's head past the ceremony's life. (b) A token that lives ten minutes: it waits past the
        // token's. Each is judged against the clock read after its last lock, and nothing of it is kept.
        for (name, life_s, refusal_expected, reason) in [
            ("slow", 86_400_u64, refused(403, "step_up_failed"), None),
            ("slower", 600, refused(401, "setup_refused"), Some("expired")),
        ] {
            let body = json!({ "email": address_of(name), "display_name": name, "is_super_admin": false, "setup_lifetime_s": life_s });
            // The round before moved the clock past the proof's five minutes.
            let cookie = world.session(&admin).await;
            let reply = world.call("POST", OPERATORS, Some(&cookie), Some(&body.to_string())).await;
            assert_eq!(reply.status, 201, "{}", reply.text());
            let created: CreatedOperator = serde_json::from_slice(&reply.body).expect("a created operator");
            let token = created.setup_token.clone();
            let mut page = Page0::default();
            let pending = begin_password(world, &mut page, &token, "a password that is never stored").await;
            let before = world.platform_audit().await.len();
            let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
            head.lock_audit_chain().await.expect("the head");
            let code = seed_of(&pending.totp_secret).code_text_at(TotpSeed::step_at(world.now_ms()));
            let request = page.request(SETUP_PASSWORD_CONFIRM, &confirm_password_body(&token, &pending, &code));
            let address = world.server.address(Listener::Operator);
            let request = request.mark(OPERATOR_MARK).from(CLIENT);
            let arriving = tokio::spawn(async move { send(address, &request).await });
            // It has done everything but commit, and waits for its last lock.
            until_waiting(&locks, 1).await;
            world.wall().advance_ms(600_000);
            drop(head);
            assert_eq!(refusal(&landed(arriving).await), refusal_expected, "{name}");
            let failed = setup_failures(world, before).await;
            let expected: Vec<_> =
                reason.map(|reason| (reason.to_owned(), Some(created.operator.id.clone()))).into_iter().collect();
            assert_eq!(failed, expected, "{name}");
            assert_eq!(count_of(world, "operator.setup_complete").await, 0);
            let (_, hash) = platform::operator_for_sign_in(&world.db, &address_of(name))
                .await
                .expect("lookup")
                .expect("an operator");
            assert_eq!(hash, None, "{name}: no password was stored");
            until("the turn is given back", || world.state().0.turns.remembered() == 0).await;
        }
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn tm_51_a_sign_in_held_while_its_operator_is_recovered_or_disabled_through_the_routes_creates_no_session() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let hashes = world.state().0.password_turns.clone();
        let admin = world.operator("admin", true).await;
        let signing_in = |account: &Account| {
            let body = World::sign_in_body(account, &account.password, &world.next_code(account));
            let address = world.server.address(Listener::Operator);
            let request = operator_request("POST", SESSION_PATH, None, Some(&body));
            tokio::spawn(async move { send(address, &request).await })
        };
        // A sign-in has read the stored hash and waits its turn to check the password against it. While it
        // waits, a `super_admin` recovers the operator, or disables them. The password was right when it
        // arrived, and it signs nobody in.
        for (name, recover, reason) in [("lost", true, "password"), ("gone", false, "disabled")] {
            let account = world.operator(name, false).await;
            let cookie = world.session(&admin).await;
            let before = count_of(world, "operator.sign_in").await;
            let held = hashes.hold_all();
            let arriving = signing_in(&account);
            until("the sign-in waits for its turn", || hashes.waiting() == 1).await;
            if recover {
                issued(&issue(world, &cookie, &account.id, true).await);
            } else {
                assert_eq!(put(world, &cookie, &account.id, &standing(&account, false, true)).await.status, 200);
            }
            drop(held);
            let reply = landed(arriving).await;
            assert_eq!(refusal(&reply), refused(401, "sign_in_failed"), "{name}");
            assert!(reply.header("set-cookie").is_none());
            let audit = world.platform_audit().await;
            let last =
                audit.iter().rev().find(|stored| stored.entry.action == "operator.sign_in_failed").expect("a failure");
            assert_eq!(word(last, "reason"), Some(reason), "{name}");
            assert_eq!(count_of(world, "operator.sign_in").await, before);
        }
        owned.stop().await;
    });
}

#[test]
fn mt_80_a_role_in_a_tenant_gives_nothing_over_operators_whatever_the_role() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Tenant A").await;
        let target = world.operator("target", false).await;
        let before = world.platform_audit().await.len();
        // The strongest role a tenant gives, in one tenant, and an operator of another tenant: neither
        // reads, creates, changes, disables or recovers an operator, their own row included (MT-87).
        for (name, role) in
            [("tenant-admin", Role::TenantAdmin), ("technician", Role::Technician), ("auditor", Role::Auditor)]
        {
            let account = world.operator(name, false).await;
            world.give(&tenant, &admin, &account, role).await;
            let theirs = world.session(&account).await;
            for (method, path, body) in [
                ("GET", OPERATORS.to_owned(), None),
                ("GET", operator_path(&account.id), None),
                ("POST", OPERATORS.to_owned(), Some(creation("made-by-a-tenant", true))),
                ("PUT", operator_path(&target.id), Some(standing(&target, true, false))),
                ("PUT", operator_path(&account.id), Some(standing(&account, true, false))),
                ("POST", token_path(&target.id), Some(issue_body(true))),
            ] {
                let reply = world.call(method, &path, Some(&theirs), body.as_deref()).await;
                assert_eq!(refusal(&reply), refused(403, "permission_denied"), "{method} {path} as {name}");
            }
        }
        assert_eq!(entries_since(world, before).await.len(), 0);
        let row = stored_operator(world, &target.id).await;
        assert!(!row.is_super_admin && !row.disabled);
        assert_eq!(world.sign_in(&target).await.status, 200, "the target's factors are as they were");
        assert!(!cookie_of(&world.sign_in(&admin).await).is_empty());
        owned.stop().await;
    });
}
