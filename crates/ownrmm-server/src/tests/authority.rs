//! Authority at use (MT-95, TM-51), on real sockets: a request is judged again where it commits, after
//! every wait, and not only where it arrived.
//!
//! Each test holds a request at one of the places a request can wait (its body, a row's lock, the audit
//! chain's head, a turn at hashing a password) and takes its authority away while it is held: by letting a
//! limit of time pass, or by another request that signs out, changes the password, disables or demotes the
//! operator, or archives the tenant. The held request must then change nothing and be answered as the gate
//! would answer it at that moment.
//!
//! Nothing is shown by sleeping. A held body is seen in the body's room, a request that waits for a lock is
//! seen waiting in `pg_stat_activity`, a sign-in that waits to hash is counted by the turns at hashing, and a
//! request that waits for its operator's turn is counted by the server's own turns (`crate::turns`). Time is
//! the server's wall clock, which a test moves, and stops where a limit must be met to the millisecond.
//!
//! Since `P1.2q` one operator's requests wait for each other in the server's memory and not at the
//! operator's row: of one operator's changes one is in its transaction, and the rest are seen waiting for
//! their turn. What still waits at a row is what is outside that operator's turn: another operator's change,
//! and a transaction of the test's own, which stands for `ownrmm-cli` or a second process.

use std::collections::BTreeMap;
use std::time::Instant;

use ownrmm_db::credentials::{PasswordHash, PasswordParams, SealedPlace, SealingKeys, TotpSeed};
use ownrmm_db::platform::{self, NewSession, PlatformTx};
use ownrmm_db::testing::{Holder, in_a_transaction, waiting_at, waiting_behind, waiting_for_a_lock};
use ownrmm_db::{AuditRecord, Db, Role, TenantScope};
use ownrmm_proto::api::SessionInfo;
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use tokio::task::JoinHandle;

use super::client::{Held, PATIENCE, hold, send};
use super::world::{Account, World, actions, detail_of};
use super::*;
use crate::access::{Cleared, authorize};
use crate::authz::{Action, Facts};
use crate::entropy::{new_id, random_bytes};
use crate::respond::Refusal;
use crate::room::Stage;
use crate::session::{COOKIE_NAME, Token, authenticate};

pub(super) const SECOND: u64 = 1_000;
pub(super) const MINUTE: u64 = 60 * SECOND;
/// The three limits (`docs/security.md`, sections 12 and 13).
const PROOF: u64 = 5 * MINUTE;
const IDLE: u64 = 60 * MINUTE;
const LIFE: u64 = 12 * 60 * MINUTE;

const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };

/// Waits, by wall-clock time, until the server shows what the test is waiting for.
pub(super) async fn until(what: &str, mut holds: impl FnMut() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(began.elapsed() < PATIENCE, "the server never showed that {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Waits until exactly `count` of the server's and the test's connections wait for a lock, whoever they are. For a
/// world without a device: in one that has any, the server's worker that compiles policies meets a request at the
/// device's row, and one of the two waits there for a moment. Use [`until_waiting_at`] or [`until_waiting_behind`]
/// there.
pub(super) async fn until_waiting(db: &Db, count: u64) {
    let began = Instant::now();
    while waiting_for_a_lock(db).await != count {
        assert!(began.elapsed() < PATIENCE, "{count} connections never waited for a lock");
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
}

/// What the statement has in it with which a run locks the devices it is for. No worker's has it.
pub(super) const RUN_LOCKS_DEVICES: &str = "SELECT id, os_family,";

/// The same for an acknowledgement and the alert it is for.
pub(super) const ACKNOWLEDGEMENT_LOCKS_ALERT: &str = "t.name AS tenant_name,";

/// Waits until one connection waits for a lock with a statement that has `at` in its text: the request a test sent
/// is where the test wants it, whatever the server's workers wait for meanwhile.
pub(super) async fn until_waiting_at(db: &Db, at: &str) {
    let began = Instant::now();
    while waiting_at(db, at).await != 1 {
        assert!(began.elapsed() < PATIENCE, "no request waited at {at}");
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
}

/// [`until_waiting_at`], for a row that somebody other than the test may hold as well: the request gets no further
/// until the transaction `hold` ends.
pub(super) async fn until_waiting_behind(db: &Db, hold: &mut impl Holder, at: &str) {
    let began = Instant::now();
    while waiting_behind(db, hold, at).await != 1 {
        assert!(began.elapsed() < PATIENCE, "no request waited behind the test at {at}");
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
}

/// Waits until exactly `count` requests wait for an operator's turn, by the server's own count.
pub(super) async fn until_queued(world: &World, operator: &Account, count: usize) {
    let began = Instant::now();
    while world.state().0.turns.waiting_for(&operator.id) != count {
        assert!(began.elapsed() < PATIENCE, "{count} requests never waited for the operator's turn");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

pub(super) fn operator_request(method: &str, path: &str, cookie: Option<&str>, body: Option<&str>) -> Request {
    World::build(method, path, cookie, body).mark(OPERATOR_MARK).from(CLIENT)
}

/// Sends a request and lets the test go on while it is answered.
pub(super) fn flight(world: &World, method: &str, path: &str, cookie: &str, body: Option<&str>) -> JoinHandle<Reply> {
    flight_from(world, CLIENT, method, path, cookie, body)
}

/// [`flight`], from another client address: what the proxy would say of a request that came from elsewhere.
pub(super) fn flight_from(
    world: &World,
    client: &str,
    method: &str,
    path: &str,
    cookie: &str,
    body: Option<&str>,
) -> JoinHandle<Reply> {
    let address = world.server.address(Listener::Operator);
    let request = World::build(method, path, Some(cookie), body).mark(OPERATOR_MARK).from(client);
    tokio::spawn(async move { send(address, &request).await })
}

pub(super) async fn landed(flight: JoinHandle<Reply>) -> Reply {
    tokio::time::timeout(PATIENCE, flight).await.expect("the request is answered in time").expect("its task")
}

fn bodies_arriving(world: &World) -> usize {
    world.state().room(Stage::Body, Listener::Operator).occupied()
}

/// Sends all of a request but its body's last byte, and returns once the server is reading that body: the
/// gate has let the request through, and its handler waits.
async fn held_at_its_body(world: &World, method: &str, path: &str, cookie: &str, body: &str) -> Held {
    let before = bodies_arriving(world);
    let request = operator_request(method, path, Some(cookie), Some(body));
    let held = hold(world.server.address(Listener::Operator), &[request]).await;
    until("the held request's body is being read", || bodies_arriving(world) == before + 1).await;
    held
}

async fn released(held: Held) -> Reply {
    held.release().await.remove(0)
}

pub(super) fn refusal(reply: &Reply) -> (u16, String) {
    (reply.status, error_code(reply))
}

pub(super) fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

pub(super) fn password_body(password: &str) -> String {
    serde_json::json!({ "new_password": password }).to_string()
}

pub(super) fn role_body(account: &Account, role: Option<&str>) -> String {
    serde_json::json!({ "email": account.email, "role": role }).to_string()
}

pub(super) const PASSWORD_PATH: &str = "/api/v1/account/password";
pub(super) const TENANTS_PATH: &str = "/api/v1/tenants";
pub(super) const ACTIVITY_PATH: &str = "/api/v1/session/activity";
pub(super) const SESSION_PATH: &str = "/api/v1/session";

/// The session a cookie names, as the database holds it.
pub(super) async fn stored(world: &World, cookie: &str) -> Option<platform::Session> {
    let value = cookie.strip_prefix(COOKIE_NAME).and_then(|rest| rest.strip_prefix('=')).expect("the session cookie");
    let token = Token::parse(value).expect("a token");
    platform::session_by_token(&world.db, &token.sha256()).await.expect("the lookup")
}

/// A session written as an earlier sign-in would have left it, with the times a test asks for.
async fn session_dated(world: &World, account: &Account, created_ms: u64, step_up_ms: Option<u64>) -> String {
    let token = Token::new(random_bytes().expect("random bytes"));
    let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
    tx.create_session(&NewSession {
        id: new_id().expect("an identifier"),
        operator: account.id.clone(),
        token_sha256: token.sha256(),
        created_ms,
        expires_ms: created_ms + LIFE,
        step_up_ms,
    })
    .await
    .expect("a session");
    tx.commit().await.expect("a commit");
    let set = token.set_cookie(3600);
    set.to_str().expect("ASCII").split(';').next().expect("a name and a value").to_owned()
}

pub(super) async fn status_of(world: &World, method: &str, path: &str, cookie: &str) -> u16 {
    world.call(method, path, Some(cookie), None).await.status
}

/// The operator acts, without changing anything: what a console sends when a key is pressed.
pub(super) async fn act(world: &World, cookie: &str) -> u16 {
    status_of(world, "POST", ACTIVITY_PATH, cookie).await
}

/// How many entries of the platform's chain have an action.
pub(super) async fn count_of(world: &World, action: &str) -> usize {
    world.platform_audit().await.iter().filter(|stored| stored.entry.action == action).count()
}

/// The newest failed sign-in's reason, as the platform's chain records it.
async fn last_failure(world: &World) -> Option<String> {
    let audit = world.platform_audit().await;
    let last = audit.iter().rev().find(|stored| stored.entry.action == "operator.sign_in_failed")?;
    detail_of(last, "reason").map(str::to_owned)
}

pub(super) fn record(by: &Account, action: &str, now_ms: u64) -> AuditRecord {
    AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(by.id.clone()),
        action: action.to_owned(),
        target: None,
        detail: BTreeMap::new(),
    }
}

/// Keeps a session in use, by the operator's own acts, until it is `age_ms` old.
async fn kept_alive_until(world: &World, cookie: &str, signed_in_ms: u64, age_ms: u64) {
    while world.now_ms() + 50 * MINUTE < signed_in_ms + age_ms {
        world.wall().advance_ms(50 * MINUTE);
        assert_eq!(act(world, cookie).await, 204, "{} minutes in", (world.now_ms() - signed_in_ms) / MINUTE);
    }
    world.wall().advance_ms(signed_in_ms + age_ms - world.now_ms());
}

#[test]
fn mt_95_a_request_at_exactly_a_limit_is_denied_and_one_a_millisecond_before_it_is_not() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", true).await;
        // From here the clock shows one time until the test moves it.
        world.wall().stop();

        // The proof: fresh at 299,999 ms, stale at 300,000.
        let cookie = world.session(&ada).await;
        world.wall().advance_ms(PROOF - 1);
        let reply = world.call("PUT", PASSWORD_PATH, Some(&cookie), Some(&password_body("a second password"))).await;
        assert_eq!(reply.status, 204, "{}", reply.text());
        world.wall().advance_ms(1);
        let reply = world.call("PUT", PASSWORD_PATH, Some(&cookie), Some(&password_body("a third password"))).await;
        assert_eq!(refusal(&reply), refused(403, "step_up_required"));
        assert_eq!(count_of(world, "operator.password_change").await, 1);
        let ada = Account { password: "a second password".to_owned(), ..ada };

        // The idle limit: live at 3,599,999 ms from the last use, over at 3,600,000. Reading does not renew.
        let cookie = world.session(&ada).await;
        world.wall().advance_ms(IDLE - 1);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 200);
        world.wall().advance_ms(1);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 401);
        assert_eq!(act(world, &cookie).await, 401, "an ended session is not renewed");
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 401);

        // The absolute limit: live at 43,199,999 ms from sign-in, over at 43,200,000, though it was in use.
        let cookie = world.session(&ada).await;
        let signed_in = world.now_ms();
        kept_alive_until(world, &cookie, signed_in, LIFE - 1).await;
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 200);
        assert_eq!(act(world, &cookie).await, 204);
        world.wall().advance_ms(1);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 401);
        assert_eq!(act(world, &cookie).await, 401);

        // A time ahead of the server's clock extends nothing: a session made a millisecond from now, a last
        // use a millisecond from now, and a proof a millisecond from now are all refused.
        let now = world.now_ms();
        let early = session_dated(world, &ada, now + 1, None).await;
        assert_eq!(status_of(world, "GET", SESSION_PATH, &early).await, 401);
        assert_eq!(act(world, &early).await, 401);
        let used_late = session_dated(world, &ada, now, Some(now)).await;
        assert_eq!(status_of(world, "GET", SESSION_PATH, &used_late).await, 200);
        let id = stored(world, &used_late).await.expect("a session").id;
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        assert!(tx.lock_session(&id).await.expect("the lock").is_some());
        tx.renew_session(&id, now + 1).await.expect("written");
        tx.commit().await.expect("a commit");
        assert_eq!(status_of(world, "GET", SESSION_PATH, &used_late).await, 401);
        let proved_late = session_dated(world, &ada, now, Some(now + 1)).await;
        assert_eq!(status_of(world, "GET", SESSION_PATH, &proved_late).await, 200);
        let reply =
            world.call("PUT", PASSWORD_PATH, Some(&proved_late), Some(&password_body("a fourth password"))).await;
        assert_eq!(refusal(&reply), refused(403, "step_up_required"));
        assert_eq!(count_of(world, "operator.password_change").await, 1);
        owned.stop().await;
    });
}

#[test]
fn mt_95_polling_alone_never_renews_a_session_and_an_act_of_the_operator_does() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", true).await;
        world.wall().stop();
        let setup = world.session(&ada).await;
        let tenant = world.tenant(&setup, "Tenant A").await;
        let tenant_path = format!("/api/v1/tenants/{tenant}");

        // A page left open that polls: every read is answered, and the session ends at the idle limit all
        // the same (Q-45).
        let polled = world.session(&ada).await;
        for _ in 0..5 {
            world.wall().advance_ms(10 * MINUTE);
            assert_eq!(status_of(world, "GET", SESSION_PATH, &polled).await, 200);
            assert_eq!(status_of(world, "GET", &tenant_path, &polled).await, 200);
            assert_eq!(status_of(world, "GET", "/api/v1/audit", &polled).await, 200);
        }
        world.wall().advance_ms(10 * MINUTE - 1);
        assert_eq!(status_of(world, "GET", &tenant_path, &polled).await, 200);
        world.wall().advance_ms(1);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &polled).await, 401);
        assert_eq!(status_of(world, "GET", &tenant_path, &polled).await, 401);

        // An operator who only reads, and whose console says so when they act: alive hour after hour.
        let used = world.session(&ada).await;
        let signed_in = world.now_ms();
        for _ in 0..14 {
            world.wall().advance_ms(50 * MINUTE);
            let reply = world.call("POST", ACTIVITY_PATH, Some(&used), None).await;
            assert_eq!((reply.status, reply.body.len()), (204, 0));
            assert_baseline_headers(&reply);
            assert_eq!(status_of(world, "GET", &tenant_path, &used).await, 200);
        }
        assert_eq!(world.now_ms() - signed_in, 700 * MINUTE);

        // The last use is written at most once in a minute for one session.
        let last_use = stored(world, &used).await.expect("a session").last_seen_ms;
        assert_eq!(last_use, Some(world.now_ms()));
        world.wall().advance_ms(MINUTE - 1);
        assert_eq!(act(world, &used).await, 204);
        assert_eq!(stored(world, &used).await.expect("a session").last_seen_ms, last_use);
        world.wall().advance_ms(1);
        assert_eq!(act(world, &used).await, 204);
        assert_eq!(stored(world, &used).await.expect("a session").last_seen_ms, Some(world.now_ms()));

        // A request the operator made and the server refused was still the operator's act: this one is
        // refused for its stale proof, and renews.
        let refused_but_there = world.session(&ada).await;
        world.wall().advance_ms(50 * MINUTE);
        let reply =
            world.call("PUT", PASSWORD_PATH, Some(&refused_but_there), Some(&password_body("a new password"))).await;
        assert_eq!(refusal(&reply), refused(403, "step_up_required"));
        world.wall().advance_ms(50 * MINUTE);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &refused_but_there).await, 200);

        // The route asks what every other asks: a session, the operator origin, and its own method.
        assert_eq!(world.call("POST", ACTIVITY_PATH, None, None).await.status, 401);
        let foreign = request("POST", ACTIVITY_PATH).header("cookie", &used).origin("https://elsewhere.example");
        let reply = world.server.via_proxy(Listener::Operator, foreign).await;
        assert_eq!(refusal(&reply), refused(403, "origin_refused"));
        assert_eq!(status_of(world, "GET", ACTIVITY_PATH, &used).await, 405);
        owned.stop().await;
    });
}

/// A request's session as the gate judges it now: what a renewal is then given.
async fn judged(world: &World, cookie: &str) -> crate::session::Signed {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", cookie.parse().expect("a header value"));
    authenticate(&world.state().0, &headers).await.expect("a live session")
}

#[test]
fn mt_95_a_renewal_that_arrives_late_cannot_bring_an_ended_session_back() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let ada = world.operator("ada", false).await;

        // Idle for 59 minutes. The operator acts, in time: the gate finds the session live. A renewal no
        // longer waits for the session's row (`P1.2q`), so nothing holds it back there. What can still come
        // between the gate's judgement and the renewal's is time, and the renewal must judge again under
        // the row: here the session passes its idle limit after the gate judged and before the renewal ran.
        let cookie = world.session(&ada).await;
        let signed_in = stored(world, &cookie).await.expect("a session").created_ms;
        world.wall().advance_ms(59 * MINUTE);
        let at_the_gate = judged(world, &cookie).await;
        world.wall().advance_ms(2 * MINUTE);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 401);
        // The renewal is judged now, not when the gate judged: it writes nothing, and says the session
        // has ended.
        assert_eq!(crate::session::renew(&world.state().0, &at_the_gate).await, Err(Refusal::Unauthenticated));
        assert_eq!(stored(world, &cookie).await.expect("a session").last_seen_ms, Some(signed_in));
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 401);
        assert_eq!(act(world, &cookie).await, 401);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 401);

        // The same at the absolute limit: in use to a second before it, and a renewal that comes after it.
        let cookie = world.session(&ada).await;
        let signed_in = world.now_ms();
        kept_alive_until(world, &cookie, signed_in, LIFE - 2 * MINUTE).await;
        assert_eq!(act(world, &cookie).await, 204);
        let last_use = stored(world, &cookie).await.expect("a session").last_seen_ms;
        world.wall().advance_ms(MINUTE);
        let at_the_gate = judged(world, &cookie).await;
        world.wall().advance_ms(MINUTE);
        assert_eq!(crate::session::renew(&world.state().0, &at_the_gate).await, Err(Refusal::Unauthenticated));
        assert_eq!(stored(world, &cookie).await.expect("a session").last_seen_ms, last_use);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 401);
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_renewal_that_finds_its_row_held_writes_nothing_holds_no_connection_and_lets_the_request_go_on() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        let cookie = world.session(&ada).await;
        let made = stored(world, &cookie).await.expect("a session");
        let (id, signed_in) = (made.id, made.created_ms);

        // The session's last use is two minutes old, so every request that is not a read begins a renewal.
        // Its row is held, as a change through it holds it for as long as it runs. The operator acts: the
        // renewal does not wait, writes nothing, and the request is answered as the gate judged it.
        world.wall().advance_ms(2 * MINUTE);
        let mut holder = PlatformTx::begin(&locks).await.expect("a transaction");
        assert!(holder.lock_session(&id).await.expect("the lock").is_some());
        for _ in 0..3 {
            assert_eq!(act(world, &cookie).await, 204);
        }
        assert_eq!(waiting_for_a_lock(&locks).await, 0, "a renewal waited for its session's row");
        assert_eq!(in_a_transaction(&locks).await, 1, "only the holder is in a transaction");
        assert_eq!(stored(world, &cookie).await.expect("a session").last_seen_ms, Some(signed_in));
        // The row is let go, and the next act is recorded.
        drop(holder);
        until_waiting(&locks, 0).await;
        assert_eq!(act(world, &cookie).await, 204);
        let recorded = stored(world, &cookie).await.expect("a session").last_seen_ms.expect("a last use");
        assert!(recorded >= signed_in + 2 * MINUTE, "the act was recorded at {recorded}");

        // Through the server, as it happens by itself: a change through the session is held in its
        // transaction, and the session's last use turns a minute old while it runs. Before `P1.2q` each
        // further request through the session then began a renewal that waited for the session's row on a
        // connection of its own, and a handful of them were the pool. Now each is answered at once, and the
        // server holds one connection for the operator: the held change's.
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let held = flight(world, "POST", TENANTS_PATH, &cookie, Some(&tenant_body("Held")));
        until_waiting(&locks, 1).await;
        world.wall().advance_ms(2 * MINUTE);
        let acts: Vec<_> =
            ELSEWHERE.iter().map(|client| flight_from(world, client, "POST", ACTIVITY_PATH, &cookie, None)).collect();
        for acting in acts {
            assert_eq!(landed(acting).await.status, 204);
        }
        // More than the server's pool of four could have held.
        for _ in 0..4 {
            assert_eq!(act(world, &cookie).await, 204);
        }
        assert_eq!(waiting_for_a_lock(&locks).await, 1, "only the held change waits for a lock");
        assert_eq!(in_a_transaction(&locks).await, 2, "the test's hold on the head, and the held change");
        drop(head);
        assert_eq!(landed(held).await.status, 201);
        locks.close().await;
        owned.stop().await;
    });
}

/// The operators and tenants the tests of a held change work with.
struct Stage1 {
    admin: Account,
    /// A `tenant_admin` of tenants A and B.
    tia: Account,
    /// A technician of tenant A, whose role the held requests try to change.
    vic: Account,
    tenant_a: Id,
    tenant_b: Id,
}

impl Stage1 {
    async fn assemble(world: &World) -> Self {
        let admin = world.operator("admin", true).await;
        let tia = world.operator("tia", false).await;
        let vic = world.operator("vic", false).await;
        let cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&cookie, "Tenant A").await;
        let tenant_b = world.tenant(&cookie, "Tenant B").await;
        for tenant in [&tenant_a, &tenant_b] {
            world.give(tenant, &admin, &tia, Role::TenantAdmin).await;
        }
        world.give(&tenant_a, &admin, &vic, Role::Technician).await;
        Self { admin, tia, vic, tenant_a, tenant_b }
    }

    fn roles_path(tenant: &Id) -> String {
        format!("/api/v1/tenants/{tenant}/roles")
    }

    /// What the held requests ask for: make the technician of tenant A an auditor.
    fn demote_vic(&self) -> String {
        role_body(&self.vic, Some("auditor"))
    }

    /// Whether the held requests changed nothing: the technician is a technician, and nobody but the
    /// `super_admin` has written to tenant A's chain.
    async fn untouched(&self, world: &World, tenant: &Id) {
        let chain = world.tenant_audit(tenant, &self.admin).await;
        let by_tia = chain.iter().filter(|stored| stored.entry.actor == AuditActor::Operator(self.tia.id.clone()));
        assert_eq!(by_tia.count(), 0, "{:?}", actions(&chain));
        if *tenant == self.tenant_a {
            // Read as the `super_admin`, who can still open the tenant once it is archived.
            let scope = TenantScope::for_operator(&world.db, &self.admin.id, tenant).await.expect("the lookup");
            let mut tx = scope.expect("a scope").begin_read(&world.db).await.expect("a transaction");
            assert_eq!(tx.operator_role(&self.vic.id).await.expect("the role"), Some(Role::Technician));
        }
    }
}

#[test]
fn mt_95_a_password_change_whose_body_is_held_is_judged_again_when_it_commits() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let body = password_body("a password that must not be set");
        let mut made = 0_u8;
        let mut operator = || {
            made += 1;
            format!("ada{made}")
        };

        // Held while the five-minute proof runs out.
        let ada = world.operator(&operator(), false).await;
        let cookie = world.session(&ada).await;
        world.wall().advance_ms(PROOF - 10 * SECOND);
        let held = held_at_its_body(world, "PUT", PASSWORD_PATH, &cookie, &body).await;
        world.wall().advance_ms(10 * SECOND);
        assert_eq!(refusal(&released(held).await), refused(403, "step_up_required"));
        assert_eq!(status_of(world, "GET", SESSION_PATH, &cookie).await, 200);

        // Held while the session sits idle for an hour. Its own arrival was its last use.
        let cookie = world.session(&ada).await;
        let held = held_at_its_body(world, "PUT", PASSWORD_PATH, &cookie, &body).await;
        world.wall().advance_ms(IDLE);
        assert_eq!(refusal(&released(held).await), refused(401, "unauthenticated"));

        // Held across the twelfth hour, with a fresh proof and in use until then.
        let cookie = world.session(&ada).await;
        let signed_in = world.now_ms();
        kept_alive_until(world, &cookie, signed_in, LIFE - MINUTE).await;
        let step_up = serde_json::json!({ "totp": world.code(&ada) }).to_string();
        assert_eq!(world.call("POST", "/api/v1/session/step-up", Some(&cookie), Some(&step_up)).await.status, 200);
        let held = held_at_its_body(world, "PUT", PASSWORD_PATH, &cookie, &body).await;
        world.wall().advance_ms(MINUTE);
        assert_eq!(refusal(&released(held).await), refused(401, "unauthenticated"));

        // Held while the same session signs out.
        let cookie = world.session(&ada).await;
        let held = held_at_its_body(world, "PUT", PASSWORD_PATH, &cookie, &body).await;
        assert_eq!(status_of(world, "DELETE", SESSION_PATH, &cookie).await, 204);
        assert_eq!(refusal(&released(held).await), refused(401, "unauthenticated"));
        // Nothing so far changed the password: the first one still signs in.
        assert_eq!(world.sign_in(&ada).await.status, 200);
        assert_eq!(count_of(world, "operator.password_change").await, 0);

        // Held while another session of the same operator changes the password, which ends this one.
        let other = world.session(&ada).await;
        let cookie = world.session(&ada).await;
        let held = held_at_its_body(world, "PUT", PASSWORD_PATH, &cookie, &body).await;
        let rotated =
            world.call("PUT", PASSWORD_PATH, Some(&other), Some(&password_body("the rotated password"))).await;
        assert_eq!(rotated.status, 204, "{}", rotated.text());
        assert_eq!(refusal(&released(held).await), refused(401, "unauthenticated"));
        assert_eq!(count_of(world, "operator.password_change").await, 1);
        assert_eq!(
            world.sign_in(&Account { password: "the rotated password".to_owned(), ..ada.clone() }).await.status,
            200
        );

        // Held while the operator is disabled.
        let bea = world.operator(&operator(), false).await;
        let cookie = world.session(&bea).await;
        let held = held_at_its_body(world, "PUT", PASSWORD_PATH, &cookie, &body).await;
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        assert!(tx.disable_operator(&bea.id, world.now_ms()).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        assert_eq!(refusal(&released(held).await), refused(401, "unauthenticated"));

        // In all of it one password was set, by the request that was not held, and the held one's never was.
        assert_eq!(count_of(world, "operator.password_change").await, 1);
        assert_eq!(
            world.sign_in(&Account { password: "a password that must not be set".to_owned(), ..ada }).await.status,
            401
        );
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_change_in_a_tenant_whose_body_is_held_is_judged_again_when_it_commits() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let stage = Stage1::assemble(world).await;
        let (roles_a, roles_b) = (Stage1::roles_path(&stage.tenant_a), Stage1::roles_path(&stage.tenant_b));
        let demote = stage.demote_vic();
        let (stage_ref, roles_ref) = (&stage, &roles_a);
        let as_admin = |role: Option<&'static str>| async move {
            let cookie = world.session(&stage_ref.admin).await;
            let body = role_body(&stage_ref.tia, role);
            let reply = world.call("PUT", roles_ref, Some(&cookie), Some(&body)).await;
            assert_eq!(reply.status, 204, "{}", reply.text());
        };

        // An operator of another tenant asks for this one: `404`, at once and whatever they send.
        let outsider = world.operator("outsider", false).await;
        world.give(&stage.tenant_b, &stage.admin, &outsider, Role::TenantAdmin).await;
        let cookie = world.session(&outsider).await;
        assert_eq!(
            refusal(&world.call("PUT", &roles_a, Some(&cookie), Some(&demote)).await),
            refused(404, "not_found")
        );
        stage.untouched(world, &stage.tenant_a).await;

        // Held while the role is lowered to one that may not: `403`, as the gate would say now.
        let cookie = world.session(&stage.tia).await;
        let held = held_at_its_body(world, "PUT", &roles_a, &cookie, &demote).await;
        as_admin(Some("auditor")).await;
        assert_eq!(refusal(&released(held).await), refused(403, "permission_denied"));
        stage.untouched(world, &stage.tenant_a).await;

        // Held while the role is taken away: the tenant is now another tenant's to this operator, and the
        // answer is `404`. Their role in tenant B is untouched, and so a request there still goes through.
        as_admin(Some("tenant_admin")).await;
        let cookie = world.session(&stage.tia).await;
        let held = held_at_its_body(world, "PUT", &roles_a, &cookie, &demote).await;
        as_admin(None).await;
        assert_eq!(refusal(&released(held).await), refused(404, "not_found"));
        stage.untouched(world, &stage.tenant_a).await;
        assert_eq!(status_of(world, "GET", &format!("/api/v1/tenants/{}", stage.tenant_a), &cookie).await, 404);
        let in_b = world.call("PUT", &roles_b, Some(&cookie), Some(&role_body(&stage.vic, Some("auditor")))).await;
        assert_eq!(in_b.status, 204, "{}", in_b.text());

        // Held while the five-minute proof runs out, and while the session signs out.
        as_admin(Some("tenant_admin")).await;
        let cookie = world.session(&stage.tia).await;
        world.wall().advance_ms(PROOF - 10 * SECOND);
        let held = held_at_its_body(world, "PUT", &roles_a, &cookie, &demote).await;
        world.wall().advance_ms(10 * SECOND);
        assert_eq!(refusal(&released(held).await), refused(403, "step_up_required"));
        let cookie = world.session(&stage.tia).await;
        let held = held_at_its_body(world, "PUT", &roles_a, &cookie, &demote).await;
        assert_eq!(status_of(world, "DELETE", SESSION_PATH, &cookie).await, 204);
        assert_eq!(refusal(&released(held).await), refused(401, "unauthenticated"));
        stage.untouched(world, &stage.tenant_a).await;

        // Held while the tenant is archived: `404` for the tenant's own administrator, whose role there is
        // now ignored, and `409` for a `super_admin`, who may still read it and may not change it.
        let tia_cookie = world.session(&stage.tia).await;
        let admin_cookie = world.session(&stage.admin).await;
        let held_tia = held_at_its_body(world, "PUT", &roles_a, &tia_cookie, &demote).await;
        let held_admin = held_at_its_body(world, "PUT", &roles_a, &admin_cookie, &demote).await;
        let archived = world
            .call("POST", &format!("/api/v1/tenants/{}/archive", stage.tenant_a), Some(&admin_cookie), Some("{}"))
            .await;
        assert_eq!(archived.status, 200, "{}", archived.text());
        assert_eq!(refusal(&released(held_tia).await), refused(404, "not_found"));
        assert_eq!(refusal(&released(held_admin).await), refused(409, "conflict"));
        stage.untouched(world, &stage.tenant_a).await;
        assert_eq!(status_of(world, "GET", &format!("/api/v1/tenants/{}", stage.tenant_a), &admin_cookie).await, 200);

        // Held while the operator stops being a `super_admin`: creating a tenant is then not theirs to do.
        let before = count_of(world, "tenant.create").await;
        let cookie = world.session(&stage.admin).await;
        let held = held_at_its_body(world, "POST", "/api/v1/tenants", &cookie, r#"{"name":"Tenant C"}"#).await;
        world.database.demote_super_admin(&stage.admin.id).await;
        assert_eq!(refusal(&released(held).await), refused(403, "permission_denied"));
        assert_eq!(count_of(world, "tenant.create").await, before);
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_change_that_waits_at_the_audit_chains_head_is_judged_after_the_wait() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let locks = world.database.connect(3).await;
        let admin = world.operator("admin", true).await;
        let body = password_body("a password that must not be set");
        let tenant = r#"{"name":"A tenant that must not be made"}"#;

        // The proof is a second from stale when the change arrives. The change does everything but commit,
        // and waits for the platform's head, which is the last lock it takes. The proof goes stale there.
        let cookie = world.session(&admin).await;
        world.wall().advance_ms(PROOF - SECOND);
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let changing = flight(world, "PUT", PASSWORD_PATH, &cookie, Some(&body));
        until_waiting(&locks, 1).await;
        world.wall().advance_ms(2 * SECOND);
        drop(head);
        assert_eq!(refusal(&landed(changing).await), refused(403, "step_up_required"));
        assert_eq!(count_of(world, "operator.password_change").await, 0);
        assert_eq!(world.sign_in(&admin).await.status, 200, "the password is the one it was");

        // The same wait, across the idle limit and across the absolute limit, for a change that asks for no
        // proof: creating a tenant.
        let before = count_of(world, "tenant.create").await;
        let cookie = world.session(&admin).await;
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let creating = flight(world, "POST", "/api/v1/tenants", &cookie, Some(tenant));
        until_waiting(&locks, 1).await;
        world.wall().advance_ms(IDLE);
        drop(head);
        assert_eq!(refusal(&landed(creating).await), refused(401, "unauthenticated"));

        let cookie = world.session(&admin).await;
        let signed_in = world.now_ms();
        kept_alive_until(world, &cookie, signed_in, LIFE - SECOND).await;
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let creating = flight(world, "POST", "/api/v1/tenants", &cookie, Some(tenant));
        until_waiting(&locks, 1).await;
        world.wall().advance_ms(2 * SECOND);
        drop(head);
        assert_eq!(refusal(&landed(creating).await), refused(401, "unauthenticated"));
        assert_eq!(count_of(world, "tenant.create").await, before);

        // And a change that waits there with time to spare goes through: the wait alone refuses nothing.
        let cookie = world.session(&admin).await;
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let creating = flight(world, "POST", "/api/v1/tenants", &cookie, Some(r#"{"name":"Tenant D"}"#));
        until_waiting(&locks, 1).await;
        world.wall().advance_ms(2 * SECOND);
        drop(head);
        assert_eq!(landed(creating).await.status, 201);
        assert_eq!(count_of(world, "tenant.create").await, before + 1);
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_withdrawal_in_flight_is_seen_by_the_change_that_waited_for_it() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let locks = world.database.connect(4).await;
        let stage = Stage1::assemble(world).await;
        let roles_a = Stage1::roles_path(&stage.tenant_a);
        let demote = stage.demote_vic();
        let body = password_body("a password that must not be set");

        // A sign-out has revoked the session and not yet committed: it waits for the platform's head. A
        // change by the same session arrives. The gate, which reads what is committed, lets it through; it
        // must wait for the sign-out, and then find it.
        let cookie = world.session(&stage.tia).await;
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let signing_out = flight(world, "DELETE", SESSION_PATH, &cookie, None);
        until_waiting(&locks, 1).await;
        // It waits for the operator's turn, which the sign-out holds until it has committed.
        let changing = flight(world, "PUT", PASSWORD_PATH, &cookie, Some(&body));
        until_queued(world, &stage.tia, 1).await;
        drop(head);
        assert_eq!(landed(signing_out).await.status, 204);
        assert_eq!(refusal(&landed(changing).await), refused(401, "unauthenticated"));
        assert_eq!(count_of(world, "operator.password_change").await, 0);

        // The password is being changed from another session, which ends this one, and has not committed.
        let other = world.session(&stage.tia).await;
        let cookie = world.session(&stage.tia).await;
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let rotating = flight(world, "PUT", PASSWORD_PATH, &other, Some(&password_body("the rotated password")));
        until_waiting(&locks, 1).await;
        let changing = flight(world, "PUT", &roles_a, &cookie, Some(&demote));
        until_queued(world, &stage.tia, 1).await;
        drop(head);
        assert_eq!(landed(rotating).await.status, 204);
        assert_eq!(refusal(&landed(changing).await), refused(401, "unauthenticated"));
        stage.untouched(world, &stage.tenant_a).await;
        let tia = Account { password: "the rotated password".to_owned(), ..stage.tia.clone() };

        // The role is being taken away by a `super_admin`, whose change waits for the tenant's head.
        let admin_cookie = world.session(&stage.admin).await;
        let cookie = world.session(&tia).await;
        let scope = TenantScope::for_operator(&locks, &stage.admin.id, &stage.tenant_a).await.expect("the lookup");
        let mut head = scope.expect("a scope").begin(&locks).await.expect("a transaction");
        head.audit(record(&stage.admin, "test.hold", world.now_ms()));
        head.lock_audit_chains().await.expect("the head");
        let removing = flight(world, "PUT", &roles_a, &admin_cookie, Some(&role_body(&tia, None)));
        until_waiting(&locks, 1).await;
        let changing = flight(world, "PUT", &roles_a, &cookie, Some(&demote));
        until_waiting(&locks, 2).await;
        drop(head);
        assert_eq!(landed(removing).await.status, 204);
        assert_eq!(refusal(&landed(changing).await), refused(404, "not_found"));
        stage.untouched(world, &stage.tenant_a).await;

        // The operator is being disabled, and the transaction that does it has not committed.
        let cookie = world.session(&tia).await;
        let mut disabling = PlatformTx::begin(&locks).await.expect("a transaction");
        assert!(disabling.disable_operator(&tia.id, world.now_ms()).await.expect("disabled"));
        let changing = flight(world, "PUT", &Stage1::roles_path(&stage.tenant_b), &cookie, Some(&demote));
        until_waiting(&locks, 1).await;
        disabling.commit().await.expect("a commit");
        assert_eq!(refusal(&landed(changing).await), refused(401, "unauthenticated"));
        stage.untouched(world, &stage.tenant_b).await;
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn tm_51_credentials_verified_before_a_concurrent_change_create_no_session() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let turns = world.state().0.password_turns.clone();
        let keys = SealingKeys::parse(SEALING_KEYS).expect("sealing keys");
        let signing_in = |account: &Account| {
            let body = World::sign_in_body(account, &account.password, &world.next_code(account));
            let address = world.server.address(Listener::Operator);
            let request = operator_request("POST", SESSION_PATH, None, Some(&body));
            tokio::spawn(async move { send(address, &request).await })
        };

        // A sign-in has read the stored hash and waits its turn to check the password against it. While it
        // waits, the password is changed. Its password was right when it arrived, and it signs nobody in.
        let ada = world.operator("ada", false).await;
        let held = turns.hold_all();
        let arriving = signing_in(&ada);
        until("the sign-in waits for its turn", || turns.waiting() == 1).await;
        let salt = random_bytes().expect("random bytes");
        let rotated = PasswordHash::create(b"the rotated password", salt, QUICK).expect("a hash");
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        tx.set_password(&ada.id, &rotated, world.now_ms()).await.expect("set");
        tx.commit().await.expect("a commit");
        drop(held);
        let reply = landed(arriving).await;
        assert_eq!(refusal(&reply), refused(401, "sign_in_failed"));
        assert!(reply.header("set-cookie").is_none());
        assert_eq!(last_failure(world).await.as_deref(), Some("password"));
        assert_eq!(count_of(world, "operator.sign_in").await, 0);
        let ada = Account { password: "the rotated password".to_owned(), ..ada };
        assert_eq!(world.sign_in(&ada).await.status, 200, "the new password signs in");

        // The same hold, while the second factor is replaced: the code was the old seed's.
        let held = turns.hold_all();
        let arriving = signing_in(&ada);
        until("the sign-in waits for its turn", || turns.waiting() == 1).await;
        let seed = TotpSeed::new(random_bytes().expect("random bytes"));
        let nonce = random_bytes().expect("random bytes");
        let sealed = keys.seal(SealedPlace::OperatorTotpSeed, &ada.id, nonce, seed.bytes()).expect("sealed");
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        tx.set_totp(&ada.id, &sealed, true, world.now_ms()).await.expect("set");
        tx.commit().await.expect("a commit");
        drop(held);
        assert_eq!(refusal(&landed(arriving).await), refused(401, "sign_in_failed"));
        assert_eq!(last_failure(world).await.as_deref(), Some("totp"));
        let ada = Account { seed, ..ada };
        assert_eq!(world.sign_in(&ada).await.status, 200, "the new seed signs in");

        // The same hold, while the operator is disabled.
        let before = count_of(world, "operator.sign_in").await;
        let held = turns.hold_all();
        let arriving = signing_in(&ada);
        until("the sign-in waits for its turn", || turns.waiting() == 1).await;
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        assert!(tx.disable_operator(&ada.id, world.now_ms()).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        drop(held);
        let reply = landed(arriving).await;
        assert_eq!(refusal(&reply), refused(401, "sign_in_failed"));
        assert!(reply.header("set-cookie").is_none());
        assert_eq!(last_failure(world).await.as_deref(), Some("disabled"));
        assert_eq!(count_of(world, "operator.sign_in").await, before);
        owned.stop().await;
    });
}

#[test]
fn tm_51_a_sign_in_and_a_change_of_password_at_once_leave_no_session_of_the_old_password() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", false).await;
        let changer = world.session(&ada).await;

        // A sign-in with the old password has checked it and holds the operator's row; it waits for the TOTP
        // row, which the test holds. A change of password arrives from another session and must wait for
        // the sign-in: for the operator's turn, which the sign-in holds, and under it for the row. The
        // sign-in commits first, and the change that follows ends the session it made.
        let body = World::sign_in_body(&ada, &ada.password, &world.next_code(&ada));
        let mut holder = PlatformTx::begin(&locks).await.expect("a transaction");
        holder.lock_totp(&ada.id).await.expect("the lock");
        let address = world.server.address(Listener::Operator);
        let request = operator_request("POST", SESSION_PATH, None, Some(&body));
        let arriving = tokio::spawn(async move { send(address, &request).await });
        until_waiting(&locks, 1).await;
        let rotating = flight(world, "PUT", PASSWORD_PATH, &changer, Some(&password_body("the rotated password")));
        until_queued(world, &ada, 1).await;
        drop(holder);
        let signed_in = landed(arriving).await;
        assert_eq!(landed(rotating).await.status, 204);
        // Whichever committed first, no session that the old password made is alive after the change.
        if signed_in.status == 200 {
            assert_eq!(status_of(world, "GET", SESSION_PATH, &world::cookie_of(&signed_in)).await, 401);
        } else {
            assert_eq!(refusal(&signed_in), refused(401, "sign_in_failed"));
        }
        assert_eq!(status_of(world, "GET", SESSION_PATH, &changer).await, 200);
        assert_eq!(world.sign_in(&ada).await.status, 401, "the old password signs nobody in");
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_code_is_judged_and_a_proof_dated_when_its_row_is_locked_not_when_it_arrived() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", false).await;
        world.wall().stop();
        let cookie = world.session(&ada).await;
        let sign_in = |code: String| {
            let address = world.server.address(Listener::Operator);
            let body = World::sign_in_body(&ada, &ada.password, &code);
            let request = operator_request("POST", SESSION_PATH, None, Some(&body));
            tokio::spawn(async move { send(address, &request).await })
        };
        let step_up = |code: String| {
            let body = serde_json::json!({ "totp": code }).to_string();
            flight(world, "POST", "/api/v1/session/step-up", &cookie, Some(&body))
        };

        // A sign-in whose code was good when it arrived waits for the TOTP row for three time steps: the
        // code is then two steps too old, and signs nobody in.
        let mut holder = PlatformTx::begin(&locks).await.expect("a transaction");
        holder.lock_totp(&ada.id).await.expect("the lock");
        let arriving = sign_in(world.next_code(&ada));
        until_waiting(&locks, 1).await;
        world.wall().advance_ms(90 * SECOND);
        drop(holder);
        assert_eq!(refusal(&landed(arriving).await), refused(401, "sign_in_failed"));
        assert_eq!(last_failure(world).await.as_deref(), Some("totp"));

        // The same for a step-up.
        let failures = count_of(world, "operator.step_up_failed").await;
        let mut holder = PlatformTx::begin(&locks).await.expect("a transaction");
        holder.lock_totp(&ada.id).await.expect("the lock");
        let proving = step_up(world.next_code(&ada));
        until_waiting(&locks, 1).await;
        world.wall().advance_ms(90 * SECOND);
        drop(holder);
        assert_eq!(refusal(&landed(proving).await), refused(403, "step_up_failed"));
        assert_eq!(count_of(world, "operator.step_up_failed").await, failures + 1);

        // A step-up that waits less than a time step is accepted, and its proof runs from when the code was
        // judged, after the wait: five minutes from then, to the millisecond.
        let mut holder = PlatformTx::begin(&locks).await.expect("a transaction");
        holder.lock_totp(&ada.id).await.expect("the lock");
        let proving = step_up(world.next_code(&ada));
        until_waiting(&locks, 1).await;
        world.wall().advance_ms(20 * SECOND);
        drop(holder);
        let reply = landed(proving).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let info: SessionInfo = serde_json::from_slice(&reply.body).expect("session info");
        assert_eq!(info.step_up_until_ms, Some(world.now_ms() + PROOF));
        world.wall().advance_ms(PROOF - 1);
        let reply = world.call("PUT", PASSWORD_PATH, Some(&cookie), Some(&password_body("a second password"))).await;
        assert_eq!(reply.status, 204, "{}", reply.text());

        // A sign-in that waits less than a time step makes a session dated when its code was judged.
        let ada = Account { password: "a second password".to_owned(), ..ada.clone() };
        let body = World::sign_in_body(&ada, &ada.password, &world.next_code(&ada));
        let mut holder = PlatformTx::begin(&locks).await.expect("a transaction");
        holder.lock_totp(&ada.id).await.expect("the lock");
        let address = world.server.address(Listener::Operator);
        let request = operator_request("POST", SESSION_PATH, None, Some(&body));
        let arriving = tokio::spawn(async move { send(address, &request).await });
        until_waiting(&locks, 1).await;
        world.wall().advance_ms(20 * SECOND);
        drop(holder);
        let reply = landed(arriving).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let info: SessionInfo = serde_json::from_slice(&reply.body).expect("session info");
        assert_eq!((info.expires_ms, info.step_up_until_ms), (world.now_ms() + LIFE, Some(world.now_ms() + PROOF)));
        let made = stored(world, &world::cookie_of(&reply)).await.expect("a session");
        assert_eq!(
            (made.created_ms, made.last_seen_ms, made.step_up_ms),
            (world.now_ms(), Some(world.now_ms()), Some(world.now_ms()))
        );
        locks.close().await;
        owned.stop().await;
    });
}

/// What the gate and a handler make of a request for `action`: the value a handler opens its transaction
/// from.
async fn cleared(world: &World, cookie: &str, action: Action, tenant: Option<&Id>) -> Cleared {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", cookie.parse().expect("a header value"));
    let signed = authenticate(&world.state().0, &headers).await.expect("a live session");
    let tenant = tenant.map(Id::as_str);
    let granted = authorize(world.state(), signed, action, tenant).await.expect("the gate lets it through");
    granted.confirm(Facts::none()).expect("and the handler")
}

#[test]
fn mt_95_a_read_is_judged_on_the_snapshot_it_reads_from_and_not_only_at_the_gate() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let state = &world.state().0;
        let stage = Stage1::assemble(world).await;
        let roles_a = Stage1::roles_path(&stage.tenant_a);
        let tenant = Some(&stage.tenant_a);
        let set_tia = |role: Option<&'static str>| {
            let (roles_a, stage) = (&roles_a, &stage);
            async move {
                let cookie = world.session(&stage.admin).await;
                let reply = world.call("PUT", roles_a, Some(&cookie), Some(&role_body(&stage.tia, role))).await;
                assert_eq!(reply.status, 204, "{}", reply.text());
            }
        };
        // A read has no body to hold, and waits only for a connection. So the gate's part is done here as a
        // route's gate does it, the authority is then withdrawn, and the read's own transaction is begun as
        // every reading handler begins it.
        let in_tenant =
            |asked: Cleared| async move { asked.tenant_read(state).await.map(|reading| reading.role).err() };
        let on_platform = |asked: Cleared| async move { asked.platform_read(state).await.map(|_| ()).err() };

        // With nothing withdrawn, the read goes ahead as the role the operator holds.
        let cookie = world.session(&stage.tia).await;
        let asked = cleared(world, &cookie, Action::ReadTenantAudit, tenant).await;
        assert_eq!(asked.tenant_read(state).await.map(|reading| reading.role).ok(), Some(Role::TenantAdmin));

        // The role is lowered to one that may not read the audit log, and then taken away.
        let asked = cleared(world, &cookie, Action::ReadTenantAudit, tenant).await;
        set_tia(Some("technician")).await;
        assert_eq!(in_tenant(asked).await, Some(Refusal::PermissionDenied));
        let asked = cleared(world, &cookie, Action::SeeDevices, tenant).await;
        set_tia(None).await;
        assert_eq!(in_tenant(asked).await, Some(Refusal::NotFound));
        set_tia(Some("tenant_admin")).await;

        // The session signs out; sits idle for an hour; passes its twelfth hour.
        let asked = cleared(world, &cookie, Action::SeeDevices, tenant).await;
        assert_eq!(status_of(world, "DELETE", SESSION_PATH, &cookie).await, 204);
        assert_eq!(in_tenant(asked).await, Some(Refusal::Unauthenticated));
        let cookie = world.session(&stage.tia).await;
        let asked = cleared(world, &cookie, Action::SeeDevices, tenant).await;
        world.wall().advance_ms(IDLE);
        assert_eq!(in_tenant(asked).await, Some(Refusal::Unauthenticated));
        let cookie = world.session(&stage.tia).await;
        let signed_in = world.now_ms();
        kept_alive_until(world, &cookie, signed_in, LIFE - SECOND).await;
        let asked = cleared(world, &cookie, Action::SeeDevices, tenant).await;
        world.wall().advance_ms(SECOND);
        assert_eq!(in_tenant(asked).await, Some(Refusal::Unauthenticated));

        // The tenant is archived: gone for its own administrator, and still readable by a `super_admin`.
        let tia_cookie = world.session(&stage.tia).await;
        let admin_cookie = world.session(&stage.admin).await;
        let by_tia = cleared(world, &tia_cookie, Action::SeeDevices, tenant).await;
        let by_admin = cleared(world, &admin_cookie, Action::SeeDevices, tenant).await;
        let archived = world
            .call("POST", &format!("/api/v1/tenants/{}/archive", stage.tenant_a), Some(&admin_cookie), Some("{}"))
            .await;
        assert_eq!(archived.status, 200, "{}", archived.text());
        assert_eq!(in_tenant(by_tia).await, Some(Refusal::NotFound));
        assert_eq!(by_admin.tenant_read(state).await.map(|reading| reading.role).ok(), Some(Role::SuperAdmin));
        // A change there is refused for the `super_admin` too, though the scope the gate gave was writable.
        let asked = cleared(world, &admin_cookie, Action::ManageTenantRoles, tenant).await;
        assert_eq!(
            asked.tenant_change(state, ownrmm_db::Hold::Exclusive).await.map(|_| ()).err(),
            Some(Refusal::Conflict)
        );

        // The platform's own log: a `super_admin` who is one no longer, and one who is disabled.
        let asked = cleared(world, &admin_cookie, Action::ReadAcrossTenants, None).await;
        assert_eq!(on_platform(asked).await, None);
        let asked = cleared(world, &admin_cookie, Action::ReadAcrossTenants, None).await;
        world.database.demote_super_admin(&stage.admin.id).await;
        assert_eq!(on_platform(asked).await, Some(Refusal::PermissionDenied));
        let asked = cleared(world, &tia_cookie, Action::SeeDevices, Some(&stage.tenant_b)).await;
        let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
        assert!(tx.disable_operator(&stage.tia.id, world.now_ms()).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        assert_eq!(in_tenant(asked).await, Some(Refusal::Unauthenticated));
        owned.stop().await;
    });
}

/// Client addresses other than [`CLIENT`], from the ranges reserved for documentation: a session that is
/// used from several places at once, as a stolen one may be.
pub(super) const ELSEWHERE: [&str; 3] = ["203.0.113.21", "198.51.100.4", "192.0.2.77"];

pub(super) fn tenant_body(name: &str) -> String {
    serde_json::json!({ "name": name }).to_string()
}

/// What the platform's chain gained after its first `skip` entries: each entry's action, and for a tenant's
/// creation the name it was created with.
pub(super) async fn chain_since(world: &World, skip: usize) -> Vec<String> {
    let audit = world.platform_audit().await;
    audit[skip..]
        .iter()
        .map(|stored| match detail_of(stored, "name") {
            Some(name) => format!("{} {name}", stored.entry.action),
            None => stored.entry.action.clone(),
        })
        .collect()
}

#[test]
fn mt_95_a_withdrawal_waits_only_for_the_changes_that_asked_before_it() {
    ownrmm_db::testing::run(async {
        // The default pool of four: one operator's queue holds one of its connections, however long it is.
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        let (first, second) = (world.session(&ada).await, world.session(&ada).await);
        let before = world.platform_audit().await.len();

        // A change of the operator is held in its transaction: it has done everything but commit, and waits
        // for the platform's head, which the test holds. The operator signs out of that session. More
        // changes then arrive through the same session, each from another address, and one through the
        // operator's other session. Each is seen waiting for the operator's turn, by the server's own
        // count, before the next is sent, so the order in which they asked is known. Five wait, and the
        // server holds one connection for all six: the held change's.
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let held = flight(world, "POST", TENANTS_PATH, &first, Some(&tenant_body("Held")));
        until_waiting(&locks, 1).await;
        let signing_out = flight(world, "DELETE", SESSION_PATH, &first, None);
        until_queued(world, &ada, 1).await;
        let mut later = Vec::new();
        for (sent, client) in (0_usize..).zip(ELSEWHERE) {
            let body = tenant_body(&format!("Later {sent}"));
            later.push(flight_from(world, client, "POST", TENANTS_PATH, &first, Some(&body)));
            until_queued(world, &ada, 2 + sent).await;
        }
        let beside = flight_from(world, ELSEWHERE[0], "POST", TENANTS_PATH, &second, Some(&tenant_body("Beside")));
        until_queued(world, &ada, 5).await;
        assert_eq!((turns.held(), turns.waiting()), (1, 5));
        assert_eq!(waiting_for_a_lock(&locks).await, 1, "one of the operator's requests is at a row");
        assert_eq!(in_a_transaction(&locks).await, 2, "the test's hold on the head, and the held change");

        // The held change ends. The sign-out waited for it alone: the changes that asked after the sign-out
        // waited for the sign-out, and are answered as the gate would answer them now.
        drop(head);
        assert_eq!(landed(held).await.status, 201);
        assert_eq!(landed(signing_out).await.status, 204);
        let mut answers = Vec::new();
        for flight in later {
            answers.push(landed(flight).await.status);
        }
        assert_eq!(answers, [401, 401, 401], "a change that asked after the sign-out committed ahead of it");
        // The other session is not signed out. Its change asked last and commits last.
        assert_eq!(landed(beside).await.status, 201);
        assert_eq!(
            chain_since(world, before).await,
            ["tenant.create Held", "operator.sign_out", "tenant.create Beside"],
            "none of the changes that asked after the sign-out committed ahead of it"
        );
        until("the operator's turn is given back", || turns.remembered() == 0).await;

        // A disabling from outside the server: the test's own transaction disables the operator, with no
        // turn of the server's, as `ownrmm-cli` or a second process would. The disabling a `super_admin`
        // makes through the route is in `tests/operators.rs`, with the operator's queue full. A change
        // through the session that is left is held in its transaction, and more of the operator's wait for
        // their turn. The disabling waits for no turn: at the operator's row it meets the one change that
        // is in flight, and nothing else of that operator's.
        let before = world.platform_audit().await.len();
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let held = flight(world, "POST", TENANTS_PATH, &second, Some(&tenant_body("Held again")));
        until_waiting(&locks, 1).await;
        let mut later = Vec::new();
        for (sent, client) in (0_usize..).zip(ELSEWHERE) {
            let body = tenant_body(&format!("Too late {sent}"));
            later.push(flight_from(world, client, "POST", TENANTS_PATH, &second, Some(&body)));
            until_queued(world, &ada, 1 + sent).await;
        }
        let disabling = tokio::spawn({
            let (locks, operator, now_ms) = (locks.clone(), ada.id.clone(), world.now_ms());
            async move {
                let mut tx = PlatformTx::begin(&locks).await.expect("a transaction");
                let disabled = tx.disable_operator(&operator, now_ms).await.expect("the statement");
                (tx, disabled)
            }
        });
        // Two wait for a lock: the held change at the head, and the disabling at the operator's row. The
        // three that asked before the disabling are still waiting for their turn, and are not at the row.
        until_waiting(&locks, 2).await;
        assert_eq!((turns.held(), turns.waiting_for(&ada.id)), (1, 3));
        drop(head);
        assert_eq!(landed(held).await.status, 201);
        let (disabling, disabled) = disabling.await.expect("the task");
        assert!(disabled, "the operator is disabled");
        // The disabling has the row now and has not committed. A change that arrived in the instant the row changed
        // hands may have passed it (MT-95, "The order of the wait"): then that one has committed already, for it gave
        // the row back. Until the disabling commits, nobody else gets the row.
        let made_before = chain_since(world, before).await;
        disabling.commit().await.expect("a commit");
        // Each of those that waited for a turn is given it after the held change and comes to the row. The ones that
        // passed the disabling are the first of them, and were made while their operator stood. Every later one finds
        // the disabling, also when it asked before that was made.
        let mut answers = Vec::new();
        for flight in later {
            answers.push(landed(flight).await);
        }
        let passed = answers.iter().take_while(|answer| answer.status == 201).count();
        for answer in answers.iter().skip(passed) {
            assert_eq!(refusal(answer), refused(401, "unauthenticated"));
        }
        let mut expected = vec!["tenant.create Held again".to_owned()];
        expected.extend((0..passed).map(|sent| format!("tenant.create Too late {sent}")));
        assert_eq!(made_before, expected, "what passed the disabling had committed before that had the row");
        assert_eq!(chain_since(world, before).await, expected, "a change was made after the disabling had the row");
        assert_eq!(status_of(world, "GET", SESSION_PATH, &second).await, 401);
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_95_one_operators_changes_sign_in_and_sign_out_end_in_the_order_they_asked() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        let (first, second) = (world.session(&ada).await, world.session(&ada).await);
        let before = world.platform_audit().await.len();

        // The operator's row is held from outside the server's turns, by a transaction that only locks it.
        // A change arrives, takes the operator's turn and waits for the row. Then another change, through
        // another session and from another address; then a sign-in of the same operator; then a sign-out
        // of the first session; then one more change through that session. Each of those four is seen
        // waiting for the turn before the next is sent.
        let mut holder = PlatformTx::begin(&locks).await.expect("a transaction");
        assert!(holder.lock_operator(&ada.id).await.expect("the lock").is_some());
        let one = flight(world, "POST", TENANTS_PATH, &first, Some(&tenant_body("One")));
        until_waiting(&locks, 1).await;
        let two = flight_from(world, ELSEWHERE[0], "POST", TENANTS_PATH, &second, Some(&tenant_body("Two")));
        until_queued(world, &ada, 1).await;
        let signing_in = {
            let body = World::sign_in_body(&ada, &ada.password, &world.next_code(&ada));
            let address = world.server.address(Listener::Operator);
            let request = World::build("POST", SESSION_PATH, None, Some(&body)).mark(OPERATOR_MARK).from(ELSEWHERE[1]);
            tokio::spawn(async move { send(address, &request).await })
        };
        until_queued(world, &ada, 2).await;
        let signing_out = flight(world, "DELETE", SESSION_PATH, &first, None);
        until_queued(world, &ada, 3).await;
        let late = flight_from(world, ELSEWHERE[2], "POST", TENANTS_PATH, &first, Some(&tenant_body("Late")));
        until_queued(world, &ada, 4).await;
        assert_eq!(waiting_for_a_lock(&locks).await, 1, "one of the operator's requests is at the row");
        assert_eq!(world.platform_audit().await.len(), before, "nothing commits while the row is held");

        // The row is let go. Both changes commit, one after the other; the sign-in is next and makes a
        // session; the sign-out ends the first session; and the change that asked after it is refused.
        // The order is the order in which they asked for the turn, and it is strict (MT-95).
        drop(holder);
        assert_eq!(landed(one).await.status, 201);
        assert_eq!(landed(two).await.status, 201);
        let signed_in = landed(signing_in).await;
        assert_eq!(signed_in.status, 200, "{}", signed_in.text());
        assert_eq!(landed(signing_out).await.status, 204);
        assert_eq!(refusal(&landed(late).await), refused(401, "unauthenticated"));
        assert_eq!(
            chain_since(world, before).await,
            ["tenant.create One", "tenant.create Two", "operator.sign_in", "operator.sign_out"]
        );
        // The session the sign-in made is alive, the second is untouched, and the first is gone.
        assert_eq!(status_of(world, "GET", SESSION_PATH, &world::cookie_of(&signed_in)).await, 200);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &second).await, 200);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &first).await, 401);
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_95_one_operators_queue_holds_one_connection_and_everyone_else_is_answered() {
    ownrmm_db::testing::run(async {
        // `P1.2w`'s measurement, turned round (Q-83). There, with a pool of four and four changes of one
        // operator holding it, a read by another operator and that operator's own sign-out were each
        // answered `503` after ten seconds. Here the pool is the same four, and three times as many of the
        // operator's changes arrive as it has connections.
        let pool: usize = 4;
        let Some(owned) = World::start_with_pool(roomy_bounds(), 4).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        let bea = world.operator("bea", false).await;
        let (adas, beas) = (world.session(&ada).await, world.session(&bea).await);
        let before = world.platform_audit().await.len();

        // One change of the operator is held at the platform's head. Eleven more of theirs arrive, each
        // seen waiting for the operator's turn before the next is sent.
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let held = flight(world, "POST", TENANTS_PATH, &adas, Some(&tenant_body("Held")));
        until_waiting(&locks, 1).await;
        let mut ahead = Vec::new();
        for sent in 0..(3 * pool - 1) {
            let body = tenant_body(&format!("Ahead {sent}"));
            let client = ELSEWHERE[sent % ELSEWHERE.len()];
            ahead.push(flight_from(world, client, "POST", TENANTS_PATH, &adas, Some(&body)));
            until_queued(world, &ada, sent + 1).await;
        }
        // The server holds one connection for the operator's queue of twelve: the held change's. The other
        // transaction is the test's own hold on the head.
        assert_eq!((turns.held(), turns.waiting()), (1, 3 * pool - 1));
        assert_eq!(waiting_for_a_lock(&locks).await, 1);
        assert_eq!(in_a_transaction(&locks).await, 2);

        // While the queue stands, another operator's read is answered at once, and so is the first
        // operator's own read: neither waits for a connection, a row or a turn.
        let asked = Instant::now();
        assert_eq!(status_of(world, "GET", SESSION_PATH, &beas).await, 200);
        assert_eq!(status_of(world, "GET", SESSION_PATH, &adas).await, 200);
        let read_after = asked.elapsed();
        assert!(read_after < Duration::from_secs(5), "the reads were answered after {read_after:?}");
        // The operator's own sign-out takes its place in the queue, and two more changes ask after it.
        let signing_out = flight(world, "DELETE", SESSION_PATH, &adas, None);
        until_queued(world, &ada, 3 * pool).await;
        let mut after = Vec::new();
        for (sent, client) in ELSEWHERE.into_iter().enumerate().take(2) {
            let body = tenant_body(&format!("After {sent}"));
            after.push(flight_from(world, client, "POST", TENANTS_PATH, &adas, Some(&body)));
            until_queued(world, &ada, 3 * pool + 1 + sent).await;
        }
        assert_eq!((turns.held(), turns.waiting_for(&ada.id)), (1, 3 * pool + 2));
        assert_eq!(in_a_transaction(&locks).await, 2, "the queue grew and the connections it holds did not");
        println!(
            "pool of {pool}, one operator's queue of {}: two reads answered 200 in {read_after:?}",
            turns.waiting() + 1
        );

        // The held change ends. Those that asked before the sign-out commit, in the order they asked; the
        // sign-out commits after them; and those that asked after it are answered `401`.
        drop(head);
        assert_eq!(landed(held).await.status, 201);
        for change in ahead {
            assert_eq!(landed(change).await.status, 201);
        }
        assert_eq!(landed(signing_out).await.status, 204);
        for change in after {
            assert_eq!(refusal(&landed(change).await), refused(401, "unauthenticated"));
        }
        let mut expected = vec!["tenant.create Held".to_owned()];
        expected.extend((0..(3 * pool - 1)).map(|sent| format!("tenant.create Ahead {sent}")));
        expected.push("operator.sign_out".to_owned());
        assert_eq!(chain_since(world, before).await, expected, "the order asked");
        until("nothing is kept for an operator with no request", || turns.remembered() == 0).await;
        assert_eq!(status_of(world, "GET", SESSION_PATH, &beas).await, 200);
        locks.close().await;
        owned.stop().await;
    });
}
