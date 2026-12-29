//! The program's two commands: `serve` (active or `--candidate`) and `migrate`.

use std::process::ExitCode;

use crate::config::{Config, MIGRATION_DATABASE_URL, parse_migrate_lock_timeout};
use crate::log::{Log, Value};
use crate::serve;
use crate::state::{Bounds, ServerMode, build_revision};

/// What the program prints when it is not told what to do.
pub const USAGE: &str = "usage: ownrmm-server <serve|migrate>

  serve [--candidate]
            Run the server: the agent API and the operator API, each on its own loopback port.
            Settings are read from the environment (CONTRIBUTING.md lists them):
            OWNRMM_DATABASE_URL, OWNRMM_AGENT_LISTEN, OWNRMM_OPERATOR_LISTEN,
            OWNRMM_AGENT_PROXY_SECRET, OWNRMM_OPERATOR_PROXY_SECRET, OWNRMM_OPERATOR_ORIGIN,
            OWNRMM_AGENT_ORIGIN, OWNRMM_SEALING_KEYS, and optionally OWNRMM_DATABASE_POOL,
            OWNRMM_METRICS_LISTEN_ADDR (loopback-only Prometheus /metrics in active mode),
            OWNRMM_STATE_DIR and OWNRMM_RELEASE_DIR.
            With --candidate, runs in isolated upgrade-verification mode: clamps the DB pool to 1,
            verifies schema and sealing readiness, serves only GET /healthz on the operator port
            and 404 on the agent port, and never takes the presence epoch, dispatches jobs, runs
            sweeps, or accepts clients.
            Stops on SIGTERM or SIGINT, after answering the requests in flight.

  migrate   Apply every pending database migration, then exit.
            Reads the migration role's connection string from OWNRMM_MIGRATION_DATABASE_URL and
            optionally OWNRMM_MIGRATE_LOCK_TIMEOUT_MS (100 to 300000, default 5000).

  Exits 0 when it did what was asked, 1 when it failed, 2 when it could not start,
  and 3 when the instance is in TM-53 quarantine.";

/// Exit code 2: the program was not told what to do, or was not given what it needs.
fn cannot_start() -> ExitCode {
    ExitCode::from(2)
}

fn runtime(log: &Log) -> Option<tokio::runtime::Runtime> {
    match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => Some(runtime),
        Err(_) => {
            log.error("runtime_failed", &[]);
            None
        }
    }
}

fn serve(mode: ServerMode, lookup: impl Fn(&str) -> Option<String>, log: &Log) -> ExitCode {
    let config = match Config::from_lookup_for_mode(lookup, mode) {
        Ok(config) => config,
        Err(error) => {
            // The error names the variable and never its value.
            log.error(
                "config_invalid",
                &[("variable", Value::Text(error.variable)), ("problem", Value::Text(error.problem))],
            );
            return cannot_start();
        }
    };
    let Some(runtime) = runtime(log) else { return cannot_start() };
    match runtime.block_on(serve::run_in_mode(&config, Bounds::default(), log.clone(), mode)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error @ serve::StartError::Quarantined { .. }) => {
            log.error("start_failed", &[("reason", Value::Text(&error.to_string()))]);
            ExitCode::from(3)
        }
        Err(error) => {
            log.error("start_failed", &[("reason", Value::Text(&error.to_string()))]);
            ExitCode::FAILURE
        }
    }
}

fn migrate(lookup: impl Fn(&str) -> Option<String>, log: &Log) -> ExitCode {
    let Some(url) = lookup(MIGRATION_DATABASE_URL).filter(|url| !url.is_empty()) else {
        log.error(
            "config_invalid",
            &[("variable", Value::Text(MIGRATION_DATABASE_URL)), ("problem", Value::Text("is not set"))],
        );
        return cannot_start();
    };
    if ownrmm_db::validate_database_url(&url).is_err() {
        log.error(
            "config_invalid",
            &[
                ("variable", Value::Text(MIGRATION_DATABASE_URL)),
                ("problem", Value::Text("must be a valid PostgreSQL connection string")),
            ],
        );
        return cannot_start();
    }
    let lock_timeout = match parse_migrate_lock_timeout(&lookup) {
        Ok(timeout) => timeout,
        Err(error) => {
            log.error(
                "config_invalid",
                &[("variable", Value::Text(error.variable)), ("problem", Value::Text(error.problem))],
            );
            return cannot_start();
        }
    };
    let Some(runtime) = runtime(log) else { return cannot_start() };
    match runtime.block_on(ownrmm_db::migrate_with_lock_timeout(&url, lock_timeout)) {
        Ok(()) => {
            log.info("migrated", &[("revision", Value::Text(build_revision()))]);
            ExitCode::SUCCESS
        }
        Err(error) => {
            // `ownrmm_db::Error` shows a kind, a SQLSTATE and a constraint's name, and nothing of the
            // connection string or of the database's own message.
            log.error("migrate_failed", &[("reason", Value::Text(&error.to_string()))]);
            ExitCode::FAILURE
        }
    }
}

/// Runs the program. `arguments` are the command line without the program's name, and `lookup` answers for
/// an environment variable as `std::env::var` does.
pub fn main(arguments: &[String], lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    let log = Log::stderr();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["serve"] => serve(ServerMode::Active, lookup, &log),
        ["serve", "--candidate"] => serve(ServerMode::Candidate, lookup, &log),
        ["migrate"] => migrate(lookup, &log),
        _ => {
            eprintln!("{USAGE}");
            cannot_start()
        }
    }
}
