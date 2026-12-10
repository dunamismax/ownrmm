//! `GET /healthz`, with a database that answers and with one that does not.

use ownrmm_db::testing::TestDatabase;
use ownrmm_proto::api::{Health, HealthStatus};

use super::*;

fn health_of(reply: &Reply) -> Health {
    assert_eq!(reply.header("content-type"), Some("application/json"));
    serde_json::from_slice(&reply.body).expect("a Health body")
}

#[test]
fn healthz_is_503_when_the_database_is_unreachable() {
    ownrmm_db::testing::run(async {
        // Nothing listens where this server's connection string points. It starts all the same.
        let server = TestServer::start(quick_bounds()).await;
        let reply = server.via_proxy(Listener::Operator, get("/healthz")).await;
        assert_eq!(reply.status, 503);
        let health = health_of(&reply);
        assert_eq!((health.status, health.database), (HealthStatus::Unavailable, HealthStatus::Unavailable));
        assert_eq!(health.revision, crate::state::build_revision());
        assert_eq!(reply.all("cache-control"), ["no-store"]);
        assert_baseline_headers(&reply);

        // `HEAD` is answered as `GET` is, without the body.
        let reply = server.via_proxy(Listener::Operator, request("HEAD", "/healthz")).await;
        assert_eq!((reply.status, reply.body.len()), (503, 0));
        assert_eq!(reply.all("cache-control"), ["no-store"]);

        // The log says so at the start and at each check, with the kind of failure and nothing of the
        // connection string.
        assert_eq!(server.logged("database_unavailable_at_start").len(), 1);
        assert_eq!(server.logged("database_ready").len(), 0);
        let checks = server.logged("health_database_unavailable");
        assert_eq!(checks.len(), 2);
        assert!(checks.iter().all(|line| line["level"] == "warn" && line["kind"].is_string()), "{checks:?}");
        let log = server.log.lines().join("\n");
        assert!(
            !log.contains("not-a-real-password") && !log.contains("nobody") && !log.contains("postgres://"),
            "{log}"
        );
        assert!(server.stop().await);
    });
}

#[test]
fn healthz_reports_a_real_query_and_turns_to_503_when_the_database_goes_away() {
    ownrmm_db::testing::run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let server = TestServer::start_with(quick_bounds(), &database.web_url(), Vec::new()).await;
        assert_eq!(server.logged("database_ready").len(), 1);
        assert_eq!(server.logged("database_ready")[0]["pool"], 4);

        let reply = server.via_proxy(Listener::Operator, get("/healthz")).await;
        assert_eq!(reply.status, 200);
        let health = health_of(&reply);
        assert_eq!((health.status, health.database), (HealthStatus::Ok, HealthStatus::Ok));
        assert_eq!(health.revision, crate::state::build_revision());
        assert_eq!(reply.all("cache-control"), ["no-store"]);
        assert_baseline_headers(&reply);
        // The body is exactly the three members the console's generated type declares.
        assert_eq!(
            reply.text(),
            format!(r#"{{"status":"ok","revision":"{}","database":"ok"}}"#, crate::state::build_revision())
        );
        assert_eq!(server.via_proxy(Listener::Operator, request("HEAD", "/healthz")).await.status, 200);

        // The route is the operator listener's alone, and still needs the proxy's mark.
        assert_eq!(server.via_proxy(Listener::Agent, get("/healthz")).await.status, 404);
        assert_eq!(server.send(Listener::Operator, &get("/healthz").from(CLIENT)).await.status, 403);

        // The answer comes from a query each time, not from what the server saw when it started: drop the
        // database under it and the next answer is 503.
        database.destroy().await;
        let reply = server.via_proxy(Listener::Operator, get("/healthz")).await;
        assert_eq!(reply.status, 503);
        let health = health_of(&reply);
        assert_eq!((health.status, health.database), (HealthStatus::Unavailable, HealthStatus::Unavailable));
        assert_eq!(reply.all("cache-control"), ["no-store"]);
        assert_baseline_headers(&reply);
        assert_eq!(server.logged("health_database_unavailable").len(), 1);

        let log = server.log.lines().join("\n");
        assert!(!log.contains("postgres://") && !log.contains("_web:"), "{log}");
        assert!(server.stop().await);
    });
}
