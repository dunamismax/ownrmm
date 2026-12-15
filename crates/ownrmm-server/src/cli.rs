//! The program's two commands: `serve` and `migrate`.

use std::process::ExitCode;

use crate::config::{Config, MIGRATION_DATABASE_URL};
use crate::log::{Log, Value};
use crate::serve;
use crate::state::{Bounds, build_revision};

/// What the program prints when it is not told what to do.
pub const USAGE: &str = "usage: ownrmm-server <serve|migrate>

  serve     Run the server: the agent API and the operator API, each on its own loopback port.
            Settings are read from the environment (CONTRIBUTING.md lists them):
            OWNRMM_DATABASE_URL, OWNRMM_AGENT_LISTEN, OWNRMM_OPERATOR_LISTEN,
            OWNRMM_AGENT_PROXY_SECRET, OWNRMM_OPERATOR_PROXY_SECRET, OWNRMM_OPERATOR_ORIGIN,
            OWNRMM_AGENT_ORIGIN, OWNRMM_SEALING_KEYS, and optionally OWNRMM_DATABASE_POOL
            and OWNRMM_STATE_DIR.
            Stops on SIGTERM or SIGINT, after answering the requests in flight.

  migrate   Apply every pending database migration, then exit.
            Reads the migration role's connection string from OWNRMM_MIGRATION_DATABASE_URL.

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

fn serve(lookup: impl Fn(&str) -> Option<String>, log: &Log) -> ExitCode {
    let config = match Config::from_lookup(lookup) {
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
    match runtime.block_on(serve::run(&config, Bounds::default(), log.clone())) {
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
    let Some(runtime) = runtime(log) else { return cannot_start() };
    match runtime.block_on(ownrmm_db::migrate(&url)) {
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
        ["serve"] => serve(lookup, &log),
        ["migrate"] => migrate(lookup, &log),
        _ => {
            eprintln!("{USAGE}");
            cannot_start()
        }
    }
}
