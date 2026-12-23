//! A turn before a connection (MT-95, Q-83), on real sockets: what a request that waits for its operator's
//! turn is answered at each bound, and what becomes of a turn when its request goes away.
//!
//! The queue itself is tested in `crate::turns`, with no database. Here a change is held in its transaction
//! by a lock the test holds, and the requests behind it are seen by the server's own counts: how many wait
//! for a turn, how many abandoned transactions are being rolled back, how many commits are running. Nothing
//! is shown by sleeping. A client that goes away is a client whose connection is closed with its request
//! unanswered.

use std::time::Instant;

use ownrmm_db::platform::PlatformTx;
use ownrmm_db::testing::{in_a_transaction, waiting_for_a_lock};

use super::authority::{
    ELSEWHERE, SESSION_PATH, TENANTS_PATH, chain_since, count_of, flight, flight_from, landed, refusal, refused,
    status_of, tenant_body, until, until_queued, until_waiting,
};
use super::client::send;
use super::world::World;
use super::*;

/// A change of `cookie`'s operator that is held in its transaction, at the platform's head, which the test
/// holds: it has its operator's turn and one connection.
async fn held_change(
    world: &World,
    locks: &ownrmm_db::Db,
    cookie: &str,
    name: &str,
    waiting: u64,
) -> tokio::task::JoinHandle<Reply> {
    let held = flight(world, "POST", TENANTS_PATH, cookie, Some(&tenant_body(name)));
    until_waiting(locks, waiting).await;
    held
}

#[test]
fn mt_95_a_request_meets_each_bound_of_the_wait_for_a_turn_and_is_answered_as_the_rule_says() {
    ownrmm_db::testing::run(async {
        // Two may wait for one operator and three in all, for a second and a half at most.
        let wait = Duration::from_millis(1_500);
        let bounds = Bounds { turn_wait: wait, turn_waiting_per_operator: 2, turn_waiting: 3, ..roomy_bounds() };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;
        let locks = world.database.connect(3).await;
        let (ada, bea, cy) =
            (world.operator("ada", true).await, world.operator("bea", true).await, world.operator("cy", true).await);
        let (adas, beas, cys) = (world.session(&ada).await, world.session(&bea).await, world.session(&cy).await);
        let before = world.platform_audit().await.len();
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");

        // One operator's change is held, and two more of theirs wait. The fourth is refused at once: `429`
        // with `retry-after`, and no place.
        let adas_held = held_change(world, &locks, &adas, "Ada", 1).await;
        let asked = Instant::now();
        let mut waiting = Vec::new();
        for (sent, client) in ELSEWHERE.into_iter().enumerate().take(2) {
            waiting.push(flight_from(world, client, "POST", TENANTS_PATH, &adas, Some(&tenant_body("No"))));
            until_queued(world, &ada, sent + 1).await;
        }
        let full = world.call("POST", TENANTS_PATH, Some(&adas), Some(&tenant_body("No"))).await;
        assert_eq!(refusal(&full), refused(429, "rate_limited"));
        assert_eq!(full.header("retry-after"), Some("1"));
        assert_baseline_headers(&full);
        assert_eq!(turns.waiting_for(&ada.id), 2, "a refused request takes no place");
        // A read is not a change: it is answered while its operator's queue is full.
        assert_eq!(status_of(world, "GET", SESSION_PATH, &adas).await, 200);

        // A second operator's change is held too, and one more of theirs waits: three wait in all. The
        // next that would wait is refused at once with `503`, though its own operator's queue has room.
        let beas_held = held_change(world, &locks, &beas, "Bea", 2).await;
        waiting.push(flight(world, "POST", TENANTS_PATH, &beas, Some(&tenant_body("No"))));
        until_queued(world, &bea, 1).await;
        assert_eq!(turns.waiting(), 3);
        let full = world.call("POST", TENANTS_PATH, Some(&beas), Some(&tenant_body("No"))).await;
        assert_eq!(refusal(&full), refused(503, "unavailable"));
        assert_eq!((turns.waiting_for(&bea.id), turns.waiting()), (1, 3));
        // A request whose operator's turn is free waits for no turn and counts against neither bound: with
        // every queue full it is not refused. It goes on to its transaction, and waits there.
        let cys_held = held_change(world, &locks, &cys, "Cy", 3).await;
        assert_eq!((turns.held(), turns.waiting()), (3, 3));

        // Each of the three that wait is answered `503` when its wait has run out, not before, and gives
        // up its place. None of them reached the database.
        for flight in waiting {
            assert_eq!(refusal(&landed(flight).await), refused(503, "unavailable"));
        }
        assert!(asked.elapsed() >= wait, "a wait for a turn ran out after {:?}", asked.elapsed());
        assert_eq!((turns.held(), turns.waiting()), (3, 0));
        assert_eq!(in_a_transaction(&locks).await, 4, "the test's hold on the head, and the three held changes");

        // The held changes end as they would have, and nothing is kept.
        drop(head);
        for held in [adas_held, beas_held, cys_held] {
            assert_eq!(landed(held).await.status, 201);
        }
        let mut made = chain_since(world, before).await;
        made.sort();
        assert_eq!(made, ["tenant.create Ada", "tenant.create Bea", "tenant.create Cy"]);
        until("nothing is kept for an operator with no request", || turns.remembered() == 0).await;

        // The log says which bounds were met, with numbers and a fixed word. It names no operator.
        let lines = world.server.logged("turn_refused");
        let mut met: Vec<&str> = lines.iter().filter_map(|line| line["bound"].as_str()).collect();
        met.sort_unstable();
        assert_eq!(met, ["operator", "server", "wait"]);
        for line in world.server.log.lines() {
            for operator in [&ada, &bea, &cy] {
                assert!(!line.contains(operator.id.as_str()) && !line.contains(&operator.email), "{line}");
            }
        }
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_request_that_goes_away_while_it_waits_for_a_turn_gives_up_its_place() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        let adas = world.session(&ada).await;
        let before = world.platform_audit().await.len();
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let held = held_change(world, &locks, &adas, "Held", 1).await;
        let mut waiting = Vec::new();
        for (sent, name) in ["First", "Gone", "Last"].into_iter().enumerate() {
            waiting.push(flight_from(world, ELSEWHERE[sent], "POST", TENANTS_PATH, &adas, Some(&tenant_body(name))));
            until_queued(world, &ada, sent + 1).await;
        }
        // The second client hangs up. Its place is given up, and the server's count falls.
        waiting.remove(1).abort();
        until_queued(world, &ada, 2).await;
        assert_eq!((turns.held(), turns.waiting()), (1, 2));
        drop(head);
        assert_eq!(landed(held).await.status, 201);
        for flight in waiting {
            assert_eq!(landed(flight).await.status, 201);
        }
        assert_eq!(
            chain_since(world, before).await,
            ["tenant.create Held", "tenant.create First", "tenant.create Last"],
            "those behind the one that went away moved up, in their order"
        );
        until("nothing is kept", || turns.remembered() == 0).await;
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_turn_is_held_until_the_transaction_of_a_request_that_went_away_has_ended() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        let adas = world.session(&ada).await;
        let before = world.platform_audit().await.len();

        // A change waits for a row: the platform's head, which the test holds. Its client hangs up. The
        // request is gone, and its statement is not: the backend goes on waiting, with the operator's row
        // held. The server takes the transaction and the turn into a task of its own.
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let gone = held_change(world, &locks, &adas, "Gone", 1).await;
        gone.abort();
        until("the server has the abandoned transaction", || turns.ending() == 1).await;
        // The operator's next changes arrive. They wait for the turn, which is still held, and are not at
        // the row: the server holds one connection for this operator, as it did before the client left.
        let mut next = Vec::new();
        for (sent, name) in ["Next", "After"].into_iter().enumerate() {
            next.push(flight_from(world, ELSEWHERE[sent], "POST", TENANTS_PATH, &adas, Some(&tenant_body(name))));
            until_queued(world, &ada, sent + 1).await;
        }
        assert!(turns.is_held(&ada.id));
        assert_eq!(waiting_for_a_lock(&locks).await, 1, "only the abandoned statement waits for a row");
        assert_eq!(in_a_transaction(&locks).await, 2, "the test's hold on the head, and the abandoned transaction");

        // The head is let go. The abandoned statement is answered, its transaction is rolled back, and only
        // then is the turn given to the next. What the request that went away asked for is not done.
        drop(head);
        for flight in next {
            assert_eq!(landed(flight).await.status, 201);
        }
        assert_eq!(chain_since(world, before).await, ["tenant.create Next", "tenant.create After"]);
        until("nothing is kept", || turns.remembered() == 0 && turns.ending() == 0).await;

        // A handler that returns without committing is the same case with its client still there: its
        // answer is written, and its turn is held until its rollback has returned.
        let tenant = world.tenant(&adas, "Clinic").await;
        let nobody = serde_json::json!({ "email": "nobody@example.test", "role": "auditor" }).to_string();
        let path = format!("/api/v1/tenants/{}/roles", tenant.as_str());
        assert_eq!(world.call("PUT", &path, Some(&adas), Some(&nobody)).await.status, 204);
        until("the turn is given back", || turns.remembered() == 0 && turns.ending() == 0).await;
        assert_eq!(in_a_transaction(&locks).await, 0);
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_turn_is_let_go_when_an_abandoned_statement_meets_the_statement_limit_and_not_before() {
    ownrmm_db::testing::run(async {
        // The web role's statement limit is 1.5 seconds here, set as the host sets its 30 (MT-23).
        let limit = Duration::from_millis(1_500);
        let Some(owned) = World::start_limited(roomy_bounds(), 4, Some(1_500)).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        let adas = world.session(&ada).await;
        let before = world.platform_audit().await.len();

        // A change waits for the platform's head and its client hangs up, as above. This time the head is
        // not let go: the abandoned statement waits until the database ends it at the limit. sqlx then
        // returns that statement's error from the rollback, with no `ROLLBACK` sent. That is the end as far
        // as the server can know: PostgreSQL let the transaction's rows go when the statement failed.
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let gone = held_change(world, &locks, &adas, "Gone", 1).await;
        let waited_from = Instant::now();
        gone.abort();
        until("the server has the abandoned transaction", || turns.ending() == 1).await;
        let next = flight(world, "POST", TENANTS_PATH, &adas, Some(&tenant_body("Next")));
        until_queued(world, &ada, 1).await;

        // Until the limit the next change waits for its turn. It is never at a row beside the first.
        let mut beside = 0;
        while turns.waiting_for(&ada.id) == 1 {
            beside = beside.max(waiting_for_a_lock(&locks).await);
            assert!(waited_from.elapsed() < PATIENCE_FOR_THE_LIMIT, "the turn was never let go");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let let_go_after = waited_from.elapsed();
        assert!(beside <= 1, "{beside} of the operator's statements waited for a row at once");
        assert!(let_go_after + Duration::from_millis(300) >= limit, "the turn was let go after {let_go_after:?}");
        // The next change has its turn now, and comes to the head, which the test still holds.
        until_waiting(&locks, 1).await;
        assert_eq!((turns.ending(), turns.held()), (0, 1));
        assert_eq!(in_a_transaction(&locks).await, 2, "the test's hold on the head, and the next change");
        drop(head);
        assert_eq!(landed(next).await.status, 201);
        assert_eq!(chain_since(world, before).await, ["tenant.create Next"]);
        locks.close().await;
        owned.stop().await;
    });
}

/// How long the test of the statement limit waits for a turn that should be let go at 1.5 seconds.
const PATIENCE_FOR_THE_LIMIT: Duration = Duration::from_secs(15);

#[test]
fn mt_95_a_commit_that_has_begun_is_finished_and_keeps_its_turn_though_its_client_has_gone() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        let adas = world.session(&ada).await;
        let sign_ins = count_of(world, "operator.sign_in").await;

        // A sign-in has judged its password and its code and is committing: its commit appends the audit
        // entry first, which waits for the platform's head, held by the test. The commit runs in a task of
        // the server's, with the transaction and the operator's turn, and the request waits for the task.
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let signing_in = {
            let body = World::sign_in_body(&ada, &ada.password, &world.next_code(&ada));
            let address = world.server.address(Listener::Operator);
            let request = World::build("POST", SESSION_PATH, None, Some(&body)).mark(OPERATOR_MARK).from(CLIENT);
            tokio::spawn(async move { send(address, &request).await })
        };
        until_waiting(&locks, 1).await;
        until("the commit is running and its request waits for it", || turns.committing() == (1, 1)).await;
        // The client hangs up. The request is dropped, and the commit is not: sqlx's `commit` took the
        // transaction, so a commit that ran in the request's own future could not be finished by anyone.
        signing_in.abort();
        until("the request has gone and its commit has not", || turns.committing() == (1, 0)).await;
        // The turn is held meanwhile: the operator's next change waits for it, and is not at the row.
        let next = flight(world, "POST", TENANTS_PATH, &adas, Some(&tenant_body("Next")));
        until_queued(world, &ada, 1).await;
        assert_eq!(waiting_for_a_lock(&locks).await, 1, "only the commit waits for a row");
        assert_eq!(count_of(world, "operator.sign_in").await, sign_ins, "nothing is committed yet");

        // The head is let go. The commit is answered: the sign-in is in the chain, though nobody was told.
        // Only then is the turn given to the next change.
        drop(head);
        assert_eq!(landed(next).await.status, 201);
        assert_eq!(count_of(world, "operator.sign_in").await, sign_ins + 1);
        until("nothing is kept", || turns.remembered() == 0 && turns.committing() == (0, 0)).await;
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_95_a_shutdown_answers_whoever_waits_for_a_turn_at_once_and_lets_the_held_change_finish() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        let adas = world.session(&ada).await;
        let before = world.platform_audit().await.len();
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let held = held_change(world, &locks, &adas, "Held", 1).await;
        let mut waiting = Vec::new();
        for (sent, client) in ELSEWHERE.into_iter().enumerate() {
            waiting.push(flight_from(world, client, "POST", TENANTS_PATH, &adas, Some(&tenant_body("No"))));
            until_queued(world, &ada, sent + 1).await;
        }

        // The server is told to stop. Those that wait for a turn are answered at once: a drain is for what
        // is in flight. The held change is in flight, and the drain waits for it.
        let World { database, server, db } = owned;
        let stopping = tokio::spawn(server.stop());
        for flight in waiting {
            assert_eq!(refusal(&landed(flight).await), refused(503, "unavailable"));
        }
        assert!(!stopping.is_finished(), "the server stopped with a change in flight");
        drop(head);
        assert_eq!(landed(held).await.status, 201);
        assert!(stopping.await.expect("the task"), "the server drained");
        let mut reading = PlatformTx::begin(&db).await.expect("a transaction");
        let made: Vec<String> = reading
            .audit_entries(0, 500)
            .await
            .expect("the entries")
            .into_iter()
            .skip(before)
            .map(|stored| stored.entry.action)
            .collect();
        assert_eq!(made, ["tenant.create"], "the held change, and none of those that were refused");
        drop(reading);
        locks.close().await;
        db.close().await;
        database.destroy().await;
    });
}

/// When a request was answered, counted from `from`, with its status.
fn timed(flight: tokio::task::JoinHandle<Reply>, from: Instant) -> tokio::task::JoinHandle<(u16, Duration)> {
    tokio::spawn(async move {
        let reply = flight.await.expect("the request's task");
        (reply.status, from.elapsed())
    })
}

/// The measurement behind Q-82 (`docs/decisions.md`): how long a withdrawal waits behind slow changes, with the
/// turn. It takes about half a minute and asserts nothing, so it is opt-in:
/// `OWNRMM_MEASURE_Q82=1 cargo test -p ownrmm-server --locked --lib q_82 -- --ignored --nocapture`.
///
/// The host's statement limit is 30 seconds and the wait for a turn 35. Here they are 3 and 3.5, a tenth, so
/// the numbers it prints are a tenth of what the same order of events costs on the host. A slow change is
/// one that waits for the platform's head, which the test holds past the limit: slow in one statement.
/// Every time is counted from when that statement was seen waiting.
#[test]
#[ignore = "a measurement, about 30 s: set OWNRMM_MEASURE_Q82=1 and pass --ignored --nocapture"]
fn q_82_how_long_a_withdrawal_waits_behind_slow_changes() {
    if std::env::var_os("OWNRMM_MEASURE_Q82").is_none() {
        return;
    }
    ownrmm_db::testing::run(async {
        let limit = Duration::from_secs(3);
        let wait = Bounds::default().turn_wait / 10;
        let bounds = Bounds { turn_wait: wait, ..roomy_bounds() };
        let Some(owned) = World::start_limited(bounds, 4, Some(3_000)).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;
        let locks = world.database.connect(3).await;
        let ada = world.operator("ada", true).await;
        println!("statement limit {limit:?}, wait for a turn {wait:?}: a tenth of the host's");

        for later in [Duration::ZERO, Duration::from_secs(1)] {
            // (a) A disabling from outside the server's turns, behind one slow change. It takes the
            // operator's row as a disabling does and is rolled back, so that the operator can be used again.
            let adas = world.session(&ada).await;
            let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
            head.lock_audit_chain().await.expect("the head");
            let slow = held_change(world, &locks, &adas, "Slow", 1).await;
            let seen = Instant::now();
            let slow = timed(slow, seen);
            tokio::time::sleep(later).await;
            let asked = Instant::now();
            let disabling = tokio::spawn({
                let (locks, operator) = (locks.clone(), ada.id.clone());
                async move {
                    let mut tx = PlatformTx::begin(&locks).await.expect("a transaction");
                    let had = tx.lock_operator(&operator).await.is_ok();
                    (had, asked.elapsed())
                }
            });
            let (had, waited) = disabling.await.expect("the task");
            let (status, after) = slow.await.expect("the task");
            println!(
                "(a) a disabling asked {later:?} after one slow change began to wait: the change was answered \
                 {status} after {after:?}; the disabling {} after {waited:?}",
                if had { "had the row" } else { "met its own statement limit" }
            );
            drop(head);
            until("the turn is given back", || turns.remembered() == 0).await;

            // (b) The operator's own sign-out behind one slow change of theirs. The head is let go when
            // the slow change has been answered, so that what is measured is the wait for the turn.
            let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
            head.lock_audit_chain().await.expect("the head");
            let slow = held_change(world, &locks, &adas, "Slow", 1).await;
            let seen = Instant::now();
            let slow = timed(slow, seen);
            tokio::time::sleep(later).await;
            let asked = Instant::now();
            let signing_out = timed(flight(world, "DELETE", SESSION_PATH, &adas, None), asked);
            let (status, after) = slow.await.expect("the task");
            drop(head);
            let (answer, waited) = signing_out.await.expect("the task");
            println!(
                "(b) a sign-out asked {later:?} after one slow change of its own operator began to wait: the \
                 change was answered {status} after {after:?}; the sign-out was answered {answer} after {waited:?}"
            );
            until("the turn is given back", || turns.remembered() == 0).await;
        }

        // (c) The operator's own sign-out behind two slow changes of theirs.
        let adas = world.session(&ada).await;
        let mut head = PlatformTx::begin(&locks).await.expect("a transaction");
        head.lock_audit_chain().await.expect("the head");
        let first = held_change(world, &locks, &adas, "Slow", 1).await;
        let second = flight(world, "POST", TENANTS_PATH, &adas, Some(&tenant_body("Slow too")));
        until_queued(world, &ada, 1).await;
        let asked = Instant::now();
        let signing_out = timed(flight(world, "DELETE", SESSION_PATH, &adas, None), asked);
        let (answer, waited) = signing_out.await.expect("the task");
        println!("(c) a sign-out behind two slow changes of its own operator: answered {answer} after {waited:?}");
        drop(head);
        let _ = (landed(first).await, landed(second).await);
        locks.close().await;
        owned.stop().await;
    });
}
