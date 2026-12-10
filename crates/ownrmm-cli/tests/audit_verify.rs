//! `ownrmm-cli audit verify`, run as a program against a real database.
//!
//! What the verifier finds in a chain that was tampered with is proven where the SQL lives, in `ownrmm-db`
//! (MT-79). This proves the command: where it reads its connection string, what it prints, and how it exits.

use std::process::Command;

use ownrmm_db::testing::{TestDatabase, run};

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ownrmm-cli"));
    command.env_remove("OWNRMM_MIGRATION_DATABASE_URL");
    command.env_remove("OWNRMM_DATABASE_URL");
    command.env_remove("OWNRMM_SEALING_KEYS");
    command
}

#[test]
fn it_verifies_a_fresh_database_and_exits_zero() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let output = cli()
            .args(["audit", "verify"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("the program runs");
        let stdout = String::from_utf8(output.stdout).expect("text");
        assert!(output.status.success(), "{stdout}{}", String::from_utf8_lossy(&output.stderr));
        // A database with no tenant has one chain, the platform's, with nothing in it yet.
        assert_eq!(stdout, format!("ok      platform  entries=0  head={}\n1 chains, 0 broken\n", "00".repeat(32)));

        // The web role is not the role this command is for: it cannot become the owner, so the command stops.
        let output = cli()
            .args(["audit", "verify"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.web_url())
            .output()
            .expect("the program runs");
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).expect("text");
        assert!(stderr.contains("could not be read"), "{stderr}");
        // Nothing it prints holds the connection string or its password.
        let password = database.web_url();
        let password = password.split(':').nth(2).and_then(|rest| rest.split('@').next()).expect("a password");
        assert!(!stderr.contains(password) && !stdout.contains(password));

        database.destroy().await;
    });
}

#[test]
fn it_stops_with_usage_or_a_reason_when_it_cannot_run() {
    let output = cli().output().expect("the program runs");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("usage: ownrmm-cli <command>"));

    let output = cli().args(["audit", "verify", "--now"]).output().expect("the program runs");
    assert_eq!(output.status.code(), Some(2));

    let output = cli().args(["audit", "verify"]).output().expect("the program runs");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("OWNRMM_MIGRATION_DATABASE_URL is not set"));

    let output = cli()
        .args(["audit", "verify"])
        .env("OWNRMM_MIGRATION_DATABASE_URL", "not a connection string")
        .output()
        .expect("the program runs");
    assert_eq!(output.status.code(), Some(2));
}
