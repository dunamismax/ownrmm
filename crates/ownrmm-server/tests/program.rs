//! `ownrmm-server`, run as a program: its two commands, where it reads its settings, what it logs, and how it
//! starts and stops.
//!
//! What the server does with a request is proven inside the crate, on real sockets (`src/tests/`). This
//! proves the program around it: `serve` listens and answers, and stops on `SIGTERM` with exit code 0, and
//! `migrate` applies the migrations.

#![expect(clippy::expect_used, reason = "a test's helpers fail by panicking, like the tests they serve")]

use std::process::Command;

use ownrmm_db::testing::{TestDatabase, run};

#[path = "../src/tests/client.rs"]
#[allow(dead_code, reason = "the crate's own tests use the rest of this client, and Windows runs no test that uses it")]
mod client;

const AGENT_MARK: &str = "program-agent-mark-0123456789abcdef0123456";
const OPERATOR_MARK: &str = "program-operator-mark-0123456789abcdef012";
const NO_DATABASE: &str = "postgres://nobody:not-a-real-password@127.0.0.1:1/ownrmm";
const SEALING_KEYS: &str = "1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const VARIABLES: [&str; 13] = [
    "OWNRMM_DATABASE_URL",
    "OWNRMM_MIGRATION_DATABASE_URL",
    "OWNRMM_MIGRATE_LOCK_TIMEOUT_MS",
    "OWNRMM_DATABASE_POOL",
    "OWNRMM_AGENT_LISTEN",
    "OWNRMM_OPERATOR_LISTEN",
    "OWNRMM_AGENT_PROXY_SECRET",
    "OWNRMM_OPERATOR_PROXY_SECRET",
    "OWNRMM_OPERATOR_ORIGIN",
    "OWNRMM_AGENT_ORIGIN",
    "OWNRMM_SEALING_KEYS",
    "OWNRMM_STATE_DIR",
    "OWNRMM_RELEASE_DIR",
];

/// The program, with none of its settings inherited from whoever runs the tests.
fn program() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ownrmm-server"));
    for variable in VARIABLES {
        command.env_remove(variable);
    }
    command
}

fn serve_command(database_url: &str) -> Command {
    let mut command = program();
    command
        .arg("serve")
        .env("OWNRMM_DATABASE_URL", database_url)
        .env("OWNRMM_AGENT_LISTEN", "127.0.0.1:0")
        .env("OWNRMM_OPERATOR_LISTEN", "127.0.0.1:0")
        .env("OWNRMM_AGENT_PROXY_SECRET", AGENT_MARK)
        .env("OWNRMM_OPERATOR_PROXY_SECRET", OPERATOR_MARK)
        .env("OWNRMM_OPERATOR_ORIGIN", "https://rmm.example.test")
        .env("OWNRMM_AGENT_ORIGIN", "rmm-agent.example.test")
        .env("OWNRMM_SEALING_KEYS", SEALING_KEYS);
    command
}

fn log_lines(stderr: &[u8]) -> Vec<serde_json::Value> {
    String::from_utf8(stderr.to_vec())
        .expect("text")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not a JSON log line: {line}")))
        .collect()
}

fn events(lines: &[serde_json::Value]) -> Vec<&str> {
    lines.iter().map(|line| line["event"].as_str().expect("an event")).collect()
}

#[test]
fn it_prints_its_usage_and_exits_2_when_it_is_not_told_what_to_do() {
    for arguments in [&[][..], &["help"], &["serve", "--port", "80"], &["migrate", "now"], &["serve", "migrate"]] {
        let output = program().args(arguments).output().expect("the program runs");
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("usage: ownrmm-server <serve|migrate>"));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn serve_names_the_setting_it_lacks_and_never_prints_a_secret() {
    // With nothing set, the first variable it needs is named.
    let output = program().arg("serve").output().expect("the program runs");
    assert_eq!(output.status.code(), Some(2));
    let lines = log_lines(&output.stderr);
    assert_eq!(events(&lines), ["config_invalid"]);
    assert_eq!((&lines[0]["level"], &lines[0]["variable"]), (&"error".into(), &"OWNRMM_DATABASE_URL".into()));

    // With one setting wrong, that one is named, and no value of any setting is printed.
    for (variable, value, problem) in [
        ("OWNRMM_AGENT_LISTEN", "0.0.0.0:4331", "loopback"),
        ("OWNRMM_OPERATOR_PROXY_SECRET", "a-mark-that-is-too-short", "32 to 128"),
        ("OWNRMM_OPERATOR_ORIGIN", "https://rmm.example.test/console", "origin"),
        ("OWNRMM_AGENT_ORIGIN", "https://rmm-agent.example.test", "hostname"),
        ("OWNRMM_DATABASE_POOL", "64", "1 to 10"),
        ("OWNRMM_STATE_DIR", "relative/path", "absolute"),
    ] {
        let output = serve_command(NO_DATABASE).env(variable, value).output().expect("the program runs");
        assert_eq!(output.status.code(), Some(2), "{variable}");
        let lines = log_lines(&output.stderr);
        assert_eq!(events(&lines), ["config_invalid"], "{variable}");
        assert_eq!(lines[0]["variable"], variable);
        assert!(lines[0]["problem"].as_str().is_some_and(|text| text.contains(problem)), "{:?}", lines[0]);
        let printed = String::from_utf8_lossy(&output.stderr);
        for secret in [AGENT_MARK, OPERATOR_MARK, "not-a-real-password", "a-mark-that-is-too-short"] {
            assert!(!printed.contains(secret), "{secret} was printed: {printed}");
        }
    }

    // A port that is taken stops the start, with exit code 1 and the listener's name.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = taken.local_addr().expect("an address").to_string();
    let output = serve_command(NO_DATABASE).env("OWNRMM_AGENT_LISTEN", &address).output().expect("the program runs");
    assert_eq!(output.status.code(), Some(1));
    let lines = log_lines(&output.stderr);
    assert_eq!(events(&lines), ["start_failed"]);
    assert!(lines[0]["reason"].as_str().is_some_and(|reason| reason.contains("agent listener")), "{:?}", lines[0]);
}

#[test]
fn migrate_needs_the_migration_roles_connection_string() {
    let output = program().arg("migrate").output().expect("the program runs");
    assert_eq!(output.status.code(), Some(2));
    let lines = log_lines(&output.stderr);
    assert_eq!(events(&lines), ["config_invalid"]);
    assert_eq!(lines[0]["variable"], "OWNRMM_MIGRATION_DATABASE_URL");

    // Invalid OWNRMM_MIGRATE_LOCK_TIMEOUT_MS exits 2 and names the variable.
    let output = program()
        .arg("migrate")
        .env("OWNRMM_MIGRATION_DATABASE_URL", NO_DATABASE)
        .env("OWNRMM_MIGRATE_LOCK_TIMEOUT_MS", "50")
        .output()
        .expect("runs");
    assert_eq!(output.status.code(), Some(2));
    let lines = log_lines(&output.stderr);
    assert_eq!(events(&lines), ["config_invalid"]);
    assert_eq!(lines[0]["variable"], "OWNRMM_MIGRATE_LOCK_TIMEOUT_MS");

    // A database nothing answers is a failure, not a hang, and the connection string is not printed.
    let output = program().arg("migrate").env("OWNRMM_MIGRATION_DATABASE_URL", NO_DATABASE).output().expect("runs");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(events(&log_lines(&output.stderr)), ["migrate_failed"]);
    let printed = String::from_utf8_lossy(&output.stderr);
    assert!(!printed.contains("not-a-real-password") && !printed.contains("postgres://"), "{printed}");
}

#[test]
fn migrate_applies_the_migrations_and_can_be_run_again() {
    run(async {
        // A database as the host provisions one, with no migration applied yet.
        let Some(database) = TestDatabase::create_unmigrated().await else { return };
        let db = database.connect(1).await;
        assert!(
            ownrmm_db::cross_tenant::take_presence_epoch(&db).await.is_err(),
            "the schema is empty before the first migration"
        );

        // The web role may not migrate: it cannot become the owner (MT-22).
        let output =
            program().arg("migrate").env("OWNRMM_MIGRATION_DATABASE_URL", database.web_url()).output().expect("runs");
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(events(&log_lines(&output.stderr)), ["migrate_failed"]);
        let printed = String::from_utf8_lossy(&output.stderr).into_owned();
        let url = database.web_url();
        let password = url.split(':').nth(2).and_then(|rest| rest.split('@').next()).expect("a password");
        assert!(!printed.contains(password), "{printed}");

        for round in 0..2 {
            let output = program()
                .arg("migrate")
                .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
                .output()
                .expect("the program runs");
            assert!(output.status.success(), "round {round}: {}", String::from_utf8_lossy(&output.stderr));
            let lines = log_lines(&output.stderr);
            assert_eq!(events(&lines), ["migrated"], "round {round}");
            assert_eq!(lines[0]["level"], "info");
            // The schema is there now: a function that the migrations create answers the web role.
            assert!(ownrmm_db::cross_tenant::take_presence_epoch(&db).await.is_ok(), "round {round}");
        }
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn tm_53_latched_quarantine_exits_3_without_binding_listeners() {
    let dir = std::env::temp_dir().join(format!("ownrmm-prog-q-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_dir = ownrmm_db::recovery::StateDir::new(dir.clone()).expect("abs");
    state_dir
        .write_quarantine(&ownrmm_db::recovery::QuarantineState {
            reason: ownrmm_db::recovery::QuarantineReason::Restore,
            entered_at_ms: 1_800_000_000_000,
            watermark_seq: None,
            observed_seq: None,
        })
        .expect("write quarantine");

    let output = serve_command(NO_DATABASE).env("OWNRMM_STATE_DIR", &dir).output().expect("runs");
    assert_eq!(output.status.code(), Some(3), "{}", String::from_utf8_lossy(&output.stderr));
    let lines = log_lines(&output.stderr);
    let names = events(&lines);
    assert!(names.contains(&"quarantine_active"), "{names:?}");
    assert!(!names.contains(&"listening"), "neither listener may bind in quarantine: {names:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `serve` as a running program, stopped by a signal. Signals are how systemd stops the server on the owner's
/// host and in the Docker kit, so these run where signals exist; on Windows the server stops on Ctrl-C, which
/// a test cannot send to one child process.
#[cfg(unix)]
mod serving {
    use std::io::{BufRead, BufReader};
    use std::net::SocketAddr;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::mpsc::{Receiver, channel};
    use std::time::{Duration, Instant};

    use ownrmm_db::testing::{TestDatabase, run};

    use super::{AGENT_MARK, NO_DATABASE, OPERATOR_MARK, client, events, serve_command};

    /// A running `ownrmm-server serve`, with its log arriving line by line.
    struct Served {
        child: Child,
        lines: Receiver<String>,
        seen: Vec<serde_json::Value>,
    }

    impl Served {
        fn spawn(mut command: Command) -> Self {
            let mut child = command.stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("the program starts");
            let stderr = child.stderr.take().expect("a pipe");
            let (send, lines) = channel();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if send.send(line).is_err() {
                        break;
                    }
                }
            });
            Self { child, lines, seen: Vec::new() }
        }

        /// Waits for a log line with this event and returns it.
        fn wait_for(&mut self, event: &str) -> serde_json::Value {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                let line = self
                    .lines
                    .recv_timeout(left)
                    .unwrap_or_else(|_| panic!("no '{event}' in the log: {:?}", self.seen));
                let line: serde_json::Value = serde_json::from_str(&line).expect("a JSON log line");
                self.seen.push(line.clone());
                if line["event"] == event {
                    return line;
                }
            }
        }

        fn address(&self, listener: &str) -> SocketAddr {
            self.seen
                .iter()
                .find(|line| line["event"] == "listening" && line["listener"] == listener)
                .and_then(|line| line["address"].as_str())
                .expect("the listener's address was logged")
                .parse()
                .expect("an address")
        }

        /// Waits for the program to exit and reads the rest of its log.
        fn finish(mut self) -> (ExitStatus, Vec<serde_json::Value>) {
            let deadline = Instant::now() + Duration::from_secs(30);
            let status = loop {
                if let Some(status) = self.child.try_wait().expect("the program can be waited for") {
                    break status;
                }
                assert!(Instant::now() < deadline, "the program did not exit: {:?}", self.seen);
                std::thread::sleep(Duration::from_millis(20));
            };
            while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(5)) {
                self.seen.push(serde_json::from_str(&line).expect("a JSON log line"));
            }
            (status, self.seen)
        }
    }

    fn send_signal(child: &Child, signal: &str) {
        let status = Command::new("kill").args([signal, &child.id().to_string()]).status().expect("kill runs");
        assert!(status.success());
    }

    async fn serve_answers_and_stops(database_url: &str, signal: &str, name: &str, healthy: bool) {
        let mut served = Served::spawn(serve_command(database_url));
        served.wait_for("started");
        let (agent, operator) = (served.address("agent"), served.address("operator"));
        assert!(agent.ip().is_loopback() && operator.ip().is_loopback() && agent != operator);

        let healthz = client::request("GET", "/healthz").mark(OPERATOR_MARK).from("203.0.113.7");
        let reply = client::send(operator, &healthz).await;
        assert_eq!(reply.status, if healthy { 200 } else { 503 });
        assert_eq!(reply.all("cache-control"), ["no-store"]);
        let body: serde_json::Value = serde_json::from_slice(&reply.body).expect("a JSON body");
        assert_eq!(body["database"], if healthy { "ok" } else { "unavailable" });
        assert!(body["revision"].is_string());
        // The two listeners are two programs' worth of routes: the agent's has no health route, and neither
        // answers without the proxy's mark.
        assert_eq!(
            client::send(agent, &client::request("GET", "/healthz").mark(AGENT_MARK).from("203.0.113.7")).await.status,
            404
        );
        assert_eq!(client::send(operator, &client::request("GET", "/healthz").from("203.0.113.7")).await.status, 403);
        assert_eq!(client::send(agent, &client::request("GET", "/healthz").from("203.0.113.7")).await.status, 403);

        send_signal(&served.child, signal);
        let (status, lines) = served.finish();
        assert_eq!(status.code(), Some(0), "{lines:?}");
        let all = events(&lines);
        let from_stopping: Vec<_> = all.iter().skip_while(|event| **event != "stopping").collect();
        assert_eq!(from_stopping, [&"stopping", &"stopped"], "{all:?}");
        let stopping = lines.iter().find(|line| line["event"] == "stopping").expect("a line");
        assert_eq!(stopping["signal"], name);
        assert_eq!(lines.last().expect("a last line")["drained"], true);
        assert_eq!(all.iter().filter(|event| **event == "listening").count(), 2);
        assert!(all.contains(&if healthy { "database_ready" } else { "database_unavailable_at_start" }), "{all:?}");
        // Every line was one JSON object (or `finish` would have panicked), and none holds a secret.
        let printed = lines.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n");
        for secret in [AGENT_MARK, OPERATOR_MARK, "not-a-real-password", "postgres://", "203.0.113.7"] {
            assert!(!printed.contains(secret), "{secret} was logged: {printed}");
        }
        // Nothing listens once it has exited.
        assert!(tokio::net::TcpStream::connect(operator).await.is_err());
    }

    #[test]
    fn serve_starts_without_a_database_and_stops_on_sigterm_with_exit_code_0() {
        run(serve_answers_and_stops(NO_DATABASE, "-TERM", "SIGTERM", false));
    }

    #[test]
    fn serve_stops_on_sigint_too() {
        run(serve_answers_and_stops(NO_DATABASE, "-INT", "SIGINT", false));
    }

    #[test]
    fn serve_answers_healthz_from_a_real_database() {
        run(async {
            let Some(database) = TestDatabase::create().await else { return };
            serve_answers_and_stops(&database.web_url(), "-TERM", "SIGTERM", true).await;
            database.destroy().await;
        });
    }

    #[test]
    fn tm_53_watermark_detects_rewind_divergence_corruption_and_db_outage_before_binding() {
        run(async {
            let Some(database) = TestDatabase::create().await else { return };
            let dir = std::env::temp_dir().join(format!("ownrmm-prog-wm-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let state_dir = ownrmm_db::recovery::StateDir::new(dir.clone()).expect("abs");

            // 1. First clean start writes audit-watermark.json at seq 0.
            let mut served = Served::spawn({
                let mut cmd = serve_command(&database.web_url());
                cmd.env("OWNRMM_STATE_DIR", &dir);
                cmd
            });
            served.wait_for("started");
            send_signal(&served.child, "-TERM");
            let (status, _) = served.finish();
            assert_eq!(status.code(), Some(0));
            let wm = state_dir.read_watermark().expect("read").expect("watermark written");
            assert_eq!(wm.platform_seq, 0);

            // 2. Simulate database rewind: watermark at seq 5 while DB is at seq 0.
            state_dir
                .write_watermark(ownrmm_db::recovery::AuditWatermark { platform_seq: 5, platform_head: [0x55; 32] })
                .expect("write higher wm");
            let output = serve_command(&database.web_url()).env("OWNRMM_STATE_DIR", &dir).output().expect("runs");
            assert_eq!(output.status.code(), Some(3), "{}", String::from_utf8_lossy(&output.stderr));
            let lines = super::log_lines(&output.stderr);
            let names = events(&lines);
            assert!(names.contains(&"quarantine_entered") && names.contains(&"quarantine_active"), "{names:?}");
            assert!(!names.contains(&"listening"), "{names:?}");
            // Quarantine is now durably latched on disk (`database_rewind`).
            let q = state_dir.read_quarantine().expect("read q").expect("latched");
            assert_eq!(q.reason, ownrmm_db::recovery::QuarantineReason::DatabaseRewind);
            assert_eq!(q.watermark_seq, Some(5));
            assert_eq!(q.observed_seq, Some(0));

            // 3. Even if DB matches again, restart stays quarantined until explicitly released.
            let output = serve_command(&database.web_url()).env("OWNRMM_STATE_DIR", &dir).output().expect("runs");
            assert_eq!(output.status.code(), Some(3));

            // 4. Corrupt watermark triggers fail-safe state_corrupt quarantine.
            state_dir.remove_quarantine().expect("remove q");
            std::fs::write(state_dir.watermark_path(), b"{corrupt").expect("corrupt");
            let output = serve_command(&database.web_url()).env("OWNRMM_STATE_DIR", &dir).output().expect("runs");
            assert_eq!(output.status.code(), Some(3));
            let q = state_dir.read_quarantine().expect("read q").expect("latched");
            assert_eq!(q.reason, ownrmm_db::recovery::QuarantineReason::StateCorrupt);

            // 5. Valid watermark + unreachable DB refuses to bind listeners (exit 1).
            state_dir.remove_quarantine().expect("remove q");
            state_dir.write_watermark(wm).expect("restore wm");
            let output = serve_command(NO_DATABASE).env("OWNRMM_STATE_DIR", &dir).output().expect("runs");
            assert_eq!(output.status.code(), Some(1), "{}", String::from_utf8_lossy(&output.stderr));
            let lines = super::log_lines(&output.stderr);
            let names = events(&lines);
            assert!(names.contains(&"database_unavailable_for_watermark_check"), "{names:?}");
            assert!(!names.contains(&"listening"), "{names:?}");

            let _ = std::fs::remove_dir_all(&dir);
            database.destroy().await;
        });
    }

    #[test]
    fn tm_56_candidate_subprocess_runs_beside_active_and_refuses_unmigrated_db() {
        run(async {
            // Unmigrated database: candidate exits 1 without binding listeners.
            let Some(unmigrated) = TestDatabase::create_unmigrated().await else { return };
            let mut bad_cand = serve_command(&unmigrated.web_url());
            bad_cand.arg("--candidate");
            let output = bad_cand.output().expect("runs");
            assert_eq!(output.status.code(), Some(1), "{}", String::from_utf8_lossy(&output.stderr));
            let lines = super::log_lines(&output.stderr);
            let names = events(&lines);
            assert!(names.contains(&"candidate_readiness_failed"), "{names:?}");
            assert!(!names.contains(&"listening"), "{names:?}");
            unmigrated.destroy().await;

            // Migrated database: active + candidate run side by side; candidate answers /healthz and 404 elsewhere.
            let Some(database) = TestDatabase::create().await else { return };
            let mut active = Served::spawn(serve_command(&database.web_url()));
            active.wait_for("started");

            let mut cand_cmd = serve_command(&database.web_url());
            cand_cmd.arg("--candidate");
            let mut cand = Served::spawn(cand_cmd);
            let started = cand.wait_for("started");
            assert_eq!(started["mode"], "candidate");
            let (cand_agent, cand_op) = (cand.address("agent"), cand.address("operator"));

            let health =
                client::send(cand_op, &client::request("GET", "/healthz").mark(OPERATOR_MARK).from("203.0.113.7"))
                    .await;
            assert_eq!(health.status, 200);
            assert_eq!(
                client::send(cand_agent, &client::request("GET", "/healthz").mark(AGENT_MARK).from("203.0.113.7"),)
                    .await
                    .status,
                404
            );
            assert_eq!(
                client::send(
                    cand_op,
                    &client::request("GET", "/api/v1/session").mark(OPERATOR_MARK).from("203.0.113.7"),
                )
                .await
                .status,
                404
            );

            send_signal(&cand.child, "-TERM");
            let (cand_status, _) = cand.finish();
            assert_eq!(cand_status.code(), Some(0));

            // Now spawn a second ACTIVE server subprocess: it waits on the active fence until the first stops!
            let mut active2 = Served::spawn(serve_command(&database.web_url()));
            active2.wait_for("active_fence_waiting");

            send_signal(&active.child, "-TERM");
            let (active_status, _) = active.finish();
            assert_eq!(active_status.code(), Some(0));

            active2.wait_for("started");
            let health2 = client::send(
                active2.address("operator"),
                &client::request("GET", "/healthz").mark(OPERATOR_MARK).from("203.0.113.7"),
            )
            .await;
            assert_eq!(health2.status, 200);

            send_signal(&active2.child, "-TERM");
            let (active2_status, _) = active2.finish();
            assert_eq!(active2_status.code(), Some(0));
            database.destroy().await;
        });
    }
}

/// `F262` (`P1.1`, `docs/security.md`): malformed non-empty database URLs must fail fast with exit code 2
/// (`config_invalid`, naming the variable) and must never echo the URL or embedded secrets.
#[test]
fn p1_1_malformed_database_urls_exit_2_config_invalid_without_leaking_secrets() {
    let bad_web_url = "not-a-url://user:super-secret-web-pw-999@bad:notaport/ownrmm";
    for args in [&["serve"][..], &["serve", "--candidate"][..]] {
        let output = program()
            .args(args)
            .env("OWNRMM_DATABASE_URL", bad_web_url)
            .env("OWNRMM_AGENT_LISTEN", "127.0.0.1:0")
            .env("OWNRMM_OPERATOR_LISTEN", "127.0.0.1:0")
            .env("OWNRMM_AGENT_PROXY_SECRET", AGENT_MARK)
            .env("OWNRMM_OPERATOR_PROXY_SECRET", OPERATOR_MARK)
            .env("OWNRMM_OPERATOR_ORIGIN", "https://rmm.example.test")
            .env("OWNRMM_AGENT_ORIGIN", "rmm-agent.example.test")
            .env("OWNRMM_SEALING_KEYS", SEALING_KEYS)
            .output()
            .expect("program runs");
        assert_eq!(
            output.status.code(),
            Some(2),
            "F262: malformed OWNRMM_DATABASE_URL for {args:?} must exit 2: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let lines = log_lines(&output.stderr);
        assert_eq!(events(&lines), ["config_invalid"], "{args:?}");
        assert_eq!(lines[0]["variable"], "OWNRMM_DATABASE_URL");
        let printed = String::from_utf8_lossy(&output.stderr);
        assert!(!printed.contains("super-secret-web-pw-999"), "secret leaked: {printed}");
        assert!(!printed.contains("not-a-url"), "raw url leaked: {printed}");
    }

    let bad_mig_url = "not-a-url://user:super-secret-mig-pw-888@bad:notaport/ownrmm";
    let output =
        program().arg("migrate").env("OWNRMM_MIGRATION_DATABASE_URL", bad_mig_url).output().expect("program runs");
    assert_eq!(
        output.status.code(),
        Some(2),
        "F262: malformed OWNRMM_MIGRATION_DATABASE_URL must exit 2: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines = log_lines(&output.stderr);
    assert_eq!(events(&lines), ["config_invalid"]);
    assert_eq!(lines[0]["variable"], "OWNRMM_MIGRATION_DATABASE_URL");
    let printed = String::from_utf8_lossy(&output.stderr);
    assert!(!printed.contains("super-secret-mig-pw-888"), "secret leaked: {printed}");
    assert!(!printed.contains("not-a-url"), "raw url leaked: {printed}");
}
