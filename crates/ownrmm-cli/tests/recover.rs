//! `ownrmm-cli operator recover`, run as a program against a real database (OA-34).
//!
//! An operator who has lost every factor is recovered by a `super_admin`, through the console. The last
//! `super_admin` has nobody to ask, and is recovered from the host by this command. This proves the command:
//! what it prints, what it removes and ends, what it stores, and whom it refuses.

#![expect(clippy::expect_used, reason = "a test stops at the first thing that is not as it should be")]

use std::process::{Command, Output};

use ownrmm_db::platform::{self, NewSession, PlatformTx, SetupRefusal, judge_setup_token};
use ownrmm_db::testing::{TestDatabase, run};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, b64_decode, sha256};
use ownrmm_proto::json::Value;

const KEYS: &str = "1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const HOUR_MS: u64 = 3_600_000;

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ownrmm-cli"));
    for variable in ["OWNRMM_DATABASE_URL", "OWNRMM_MIGRATION_DATABASE_URL", "OWNRMM_SEALING_KEYS"] {
        command.env_remove(variable);
    }
    command
}

fn recover(url: &str, email: &str) -> Output {
    cli().args(["operator", "recover", email]).env("OWNRMM_DATABASE_URL", url).output().expect("the program runs")
}

/// The value printed after a label, on the label's line.
fn printed(stdout: &str, label: &str) -> String {
    let line =
        stdout.lines().find(|line| line.starts_with(label)).unwrap_or_else(|| panic!("no {label} in:\n{stdout}"));
    line[label.len()..].trim().to_owned()
}

fn now_ms() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a clock set after 1970");
    u64::try_from(since.as_millis()).expect("a time")
}

/// The hash the database holds for a token as it was printed.
fn hash_of(token: &str) -> [u8; 32] {
    sha256(&b64_decode(token, 32).expect("base64url"))
}

fn number(value: Option<&Value>) -> Option<i64> {
    if let Some(Value::Int(number)) = value { Some(*number) } else { None }
}

#[test]
fn oa_34_recover_ends_sessions_removes_every_factor_and_prints_a_setup_token_once() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let db = database.connect(2).await;
        let url = database.web_url();

        // The instance's one operator, its last `super_admin`, with a password, a seed and a live session.
        let made = cli()
            .args(["bootstrap", "ada@example.test", "Ada Lovelace"])
            .env("OWNRMM_DATABASE_URL", &url)
            .env("OWNRMM_SEALING_KEYS", KEYS)
            .output()
            .expect("the program runs");
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let (ada, hash) =
            platform::operator_for_sign_in(&db, "ada@example.test").await.expect("the lookup").expect("an operator");
        assert!(hash.is_some());
        let session_token = [0x51; 32];
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.create_session(&NewSession {
            id: Id::from_bytes([0x52; 16]),
            operator: ada.id.clone(),
            token_sha256: session_token,
            created_ms: now_ms(),
            expires_ms: now_ms() + HOUR_MS,
            step_up_ms: None,
        })
        .await
        .expect("a session");
        tx.commit().await.expect("a commit");
        assert!(platform::session_by_token(&db, &session_token).await.expect("the lookup").is_some());

        // The command needs the database and nothing else: it seals nothing, so it reads no key.
        let before = now_ms();
        let output = recover(&url, "Ada@Example.Test");
        let stdout = String::from_utf8(output.stdout).expect("text");
        let stderr = String::from_utf8(output.stderr).expect("text");
        assert!(output.status.success(), "{stdout}{stderr}");
        assert!(stdout.starts_with("Recovered the operator: ada@example.test\n"), "{stdout}");
        assert_eq!(stderr, "", "the token goes to standard output and nothing goes anywhere else");
        let token = printed(&stdout, "Setup token (shown once, good for an hour):");
        assert_eq!(token.len(), 43);
        assert!(
            stdout.contains("Removed: 0 passkeys; password: yes; TOTP secret: yes. Sessions ended: 1."),
            "{stdout}"
        );

        // The operator signs in by nothing now: no hash, no seed, no session. They are still a
        // `super_admin` and not disabled.
        let (after, hash) =
            platform::operator_for_sign_in(&db, "ada@example.test").await.expect("the lookup").expect("an operator");
        assert_eq!((after.is_super_admin, after.disabled, hash), (true, false, None));
        assert_eq!(platform::session_by_token(&db, &session_token).await.expect("the lookup"), None);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.lock_totp(&ada.id).await.expect("the row").is_none());
        // The database holds the token's hash and nothing else of it, good for an hour from now.
        let stored = platform::setup_token_by_hash(&db, &hash_of(&token)).await.expect("the lookup").expect("a token");
        assert_eq!(stored.operator, ada.id);
        assert_eq!(stored.expires_ms - stored.issued_ms, HOUR_MS);
        assert!((before..=now_ms()).contains(&stored.issued_ms));
        assert_eq!(judge_setup_token(Some(&stored), now_ms()), Ok(()));
        // One entry, by `system`: the tool's own act. It counts what was removed and names no token.
        let audit = tx.audit_entries(0, 10).await.expect("the entries");
        drop(tx);
        assert_eq!(audit.len(), 2);
        let entry = &audit[1].entry;
        assert_eq!((entry.action.as_str(), &entry.actor), ("operator.setup_issue", &AuditActor::System));
        assert_eq!(entry.target, Some(("operator".to_owned(), Some(ada.id.clone()))));
        assert_eq!(entry.detail.get("setup_token"), Some(&Value::Str(stored.id.as_str().to_owned())));
        assert_eq!(entry.detail.get("replaced"), Some(&Value::Bool(false)));
        assert_eq!(number(entry.detail.get("sessions_ended")), Some(1));
        let Some(Value::Object(removed)) = entry.detail.get("removed") else { panic!("no count of what was removed") };
        assert_eq!(
            (number(removed.get("passkeys")), removed.get("password"), removed.get("totp")),
            (Some(0), Some(&Value::Bool(true)), Some(&Value::Bool(true)))
        );
        assert!(!format!("{audit:?}").contains(&token));

        // A second run issues another token, and the first is dead from then on (OA-26).
        let output = recover(&url, "ada@example.test");
        let stdout = String::from_utf8(output.stdout).expect("text");
        assert!(output.status.success(), "{stdout}");
        let second = printed(&stdout, "Setup token (shown once, good for an hour):");
        assert_ne!(second, token);
        assert!(stdout.contains("Removed: 0 passkeys; password: no; TOTP secret: no. Sessions ended: 0."), "{stdout}");
        let first = platform::setup_token_by_hash(&db, &hash_of(&token)).await.expect("the lookup");
        assert_eq!(judge_setup_token(first.as_ref(), now_ms()), Err(SetupRefusal::Replaced));
        let live = platform::setup_token_by_hash(&db, &hash_of(&second)).await.expect("the lookup");
        assert_eq!(judge_setup_token(live.as_ref(), now_ms()), Ok(()));
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let audit = tx.audit_entries(0, 10).await.expect("the entries");
        drop(tx);
        assert_eq!(audit.len(), 3);
        assert_eq!(audit[2].entry.detail.get("replaced"), Some(&Value::Bool(true)));

        // Refused, each with nothing printed and nothing changed: an address nobody has, and a disabled
        // operator, who gets no token (OA-26).
        let output = recover(&url, "nobody@example.test");
        assert_eq!((output.status.code(), output.stdout.as_slice()), (Some(1), &b""[..]));
        assert!(String::from_utf8_lossy(&output.stderr).contains("no operator has that address"));
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.disable_operator(&ada.id, now_ms()).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        let output = recover(&url, "ada@example.test");
        assert_eq!((output.status.code(), output.stdout.as_slice()), (Some(1), &b""[..]));
        assert!(String::from_utf8_lossy(&output.stderr).contains("disabled"));
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(tx.audit_entries(0, 10).await.expect("the entries").len(), 3);
        drop(tx);
        let live = platform::setup_token_by_hash(&db, &hash_of(&second)).await.expect("the lookup").expect("a token");
        assert!(!live.replaced && !live.spent);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn recover_stops_with_a_reason_and_no_token_when_it_cannot_run() {
    // Without its setting, with an address that is not one, and without its argument.
    let output = cli().args(["operator", "recover", "ada@example.test"]).output().expect("the program runs");
    assert_eq!((output.status.code(), output.stdout.as_slice()), (Some(2), &b""[..]));
    assert!(String::from_utf8_lossy(&output.stderr).contains("OWNRMM_DATABASE_URL must be set"));
    let output = recover("postgres://nobody@127.0.0.1:1/ownrmm", "not an address");
    assert_eq!((output.status.code(), output.stdout.as_slice()), (Some(2), &b""[..]));
    assert!(String::from_utf8_lossy(&output.stderr).contains("e-mail address"));
    let output = cli().args(["operator", "recover"]).output().expect("the program runs");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("usage: ownrmm-cli <command>"));
}
