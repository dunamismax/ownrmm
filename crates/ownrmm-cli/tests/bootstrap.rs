//! `ownrmm-cli bootstrap`, run as a program against a real database (TM-22).
//!
//! The first operator of an instance is made by this command and by nothing else. This proves the command:
//! what it prints, what it stores, and that it never makes a second operator.

#![expect(clippy::expect_used, reason = "a test stops at the first thing that is not as it should be")]

use std::process::{Command, Output};

use ownrmm_db::credentials::{PASSWORD_PARAMS, SealedPlace, SealingKeys, TotpSeed};
use ownrmm_db::platform::{self, PlatformTx};
use ownrmm_db::testing::{TestDatabase, run};
use ownrmm_proto::audit::AuditActor;

const KEYS: &str = "1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ownrmm-cli"));
    for variable in ["OWNRMM_DATABASE_URL", "OWNRMM_MIGRATION_DATABASE_URL", "OWNRMM_SEALING_KEYS"] {
        command.env_remove(variable);
    }
    command
}

fn bootstrap(url: &str, email: &str, name: &str) -> Output {
    cli()
        .args(["bootstrap", email, name])
        .env("OWNRMM_DATABASE_URL", url)
        .env("OWNRMM_SEALING_KEYS", KEYS)
        .output()
        .expect("the program runs")
}

/// The value printed after a label, on the label's line.
fn printed(stdout: &str, label: &str) -> String {
    let line =
        stdout.lines().find(|line| line.starts_with(label)).unwrap_or_else(|| panic!("no {label} in:\n{stdout}"));
    line[label.len()..].trim().to_owned()
}

#[test]
fn tm_22_bootstrap_creates_the_first_super_admin_once_and_shows_their_secrets_once() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let db = database.connect(2).await;
        let url = database.web_url();

        let output = bootstrap(&url, "Ada@Example.Test", "Ada Lovelace");
        let stdout = String::from_utf8(output.stdout).expect("text");
        let stderr = String::from_utf8(output.stderr).expect("text");
        assert!(output.status.success(), "{stdout}{stderr}");
        assert!(stdout.starts_with("Created the first operator, a super_admin: ada@example.test\n"), "{stdout}");
        assert_eq!(stderr, "", "the secrets go to standard output and nothing goes anywhere else");
        let password = printed(&stdout, "Password (shown once):");
        let secret = printed(&stdout, "TOTP secret (shown once):");
        let uri = printed(&stdout, "For an authenticator app:");
        assert_eq!((password.len(), secret.len()), (29, 32));
        assert_eq!(
            uri,
            format!(
                "otpauth://totp/OwnRMM:ada%40example.test?secret={secret}&issuer=OwnRMM&algorithm=SHA1&digits=6&period=30"
            )
        );

        // What the database holds: a super_admin whose password hash matches the printed password, at the
        // recorded parameters, and a seed that opens to the printed secret for that operator's row alone.
        let (operator, hash) =
            platform::operator_for_sign_in(&db, "ada@example.test").await.expect("the lookup").expect("an operator");
        assert!(operator.is_super_admin && !operator.disabled);
        assert_eq!(operator.display_name, "Ada Lovelace");
        let hash = hash.expect("a password hash");
        assert_eq!(hash.params(), Some(PASSWORD_PARAMS));
        assert!(hash.verify(password.as_bytes()) && !hash.verify(b"another password"));
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let totp = tx.lock_totp(&operator.id).await.expect("the row").expect("a seed");
        let keys = SealingKeys::parse(KEYS).expect("keys");
        let seed =
            TotpSeed::from_opened(&keys.open(SealedPlace::OperatorTotpSeed, &operator.id, &totp.seed).expect("opens"))
                .expect("a seed");
        assert_eq!(seed.base32(), secret);
        // No session exists: creating an operator signs nobody in.
        assert_eq!(platform::session_by_token(&db, &[0; 32]).await.expect("the lookup"), None);
        // The platform's chain records it, as the tool's own act.
        let audit = tx.audit_entries(0, 10).await.expect("the entries");
        assert_eq!(audit.len(), 1);
        assert_eq!(
            (audit[0].entry.action.as_str(), &audit[0].entry.actor),
            ("operator.bootstrap", &AuditActor::System)
        );
        assert_eq!(audit[0].entry.target, Some(("operator".to_owned(), Some(operator.id.clone()))));
        assert!(!format!("{audit:?}").contains(&password) && !format!("{audit:?}").contains(&secret));
        drop(tx);

        // A second run makes nobody, whoever it names, and prints no secret.
        for (email, name) in [("ada@example.test", "Ada Lovelace"), ("mallory@example.test", "Mallory")] {
            let output = bootstrap(&url, email, name);
            assert_eq!(output.status.code(), Some(1), "{email}");
            assert_eq!(output.stdout, b"");
            assert!(String::from_utf8_lossy(&output.stderr).contains("already has an operator"));
        }
        assert_eq!(platform::operator_for_sign_in(&db, "mallory@example.test").await.expect("the lookup"), None);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(tx.audit_entries(0, 10).await.expect("the entries").len(), 1);
        drop(tx);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn bootstrap_stops_with_a_reason_and_no_secret_when_it_cannot_run() {
    run(async {
        // Without its settings, with an address that is not one, and without its two arguments.
        let output = cli().args(["bootstrap", "ada@example.test", "Ada"]).output().expect("the program runs");
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("OWNRMM_DATABASE_URL and OWNRMM_SEALING_KEYS"));
        let output = cli().args(["bootstrap", "ada@example.test"]).output().expect("the program runs");
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("usage: ownrmm-cli <command>"));

        let Some(database) = TestDatabase::create().await else { return };
        let url = database.web_url();
        let output = bootstrap(&url, "not an address", "Ada");
        assert_eq!((output.status.code(), output.stdout.as_slice()), (Some(2), &b""[..]));
        // Wrong keys are refused before anything is written.
        let output = cli()
            .args(["bootstrap", "ada@example.test", "Ada"])
            .env("OWNRMM_DATABASE_URL", &url)
            .env("OWNRMM_SEALING_KEYS", "not keys")
            .output()
            .expect("the program runs");
        assert_eq!(output.status.code(), Some(2));
        // A database that does not answer: a reason, and nothing of the connection string.
        let nowhere = "postgres://nobody:not-a-real-password@127.0.0.1:1/ownrmm";
        let output = bootstrap(nowhere, "ada@example.test", "Ada");
        assert_eq!((output.status.code(), output.stdout.as_slice()), (Some(2), &b""[..]));
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(stderr.contains("could not be created"), "{stderr}");
        assert!(!stderr.contains("not-a-real-password") && !stderr.contains("postgres://"), "{stderr}");

        // After all of that the instance still has no operator, and a proper run creates one.
        let db = database.connect(1).await;
        assert_eq!(platform::operator_for_sign_in(&db, "ada@example.test").await.expect("the lookup"), None);
        assert!(bootstrap(&url, "ada@example.test", "Ada").status.success());
        db.close().await;
        database.destroy().await;
    });
}
