//! The OwnRMM operator tool: the first operator, account recovery, the audit verifier, backups and restores, and the
//! tool that signs scripts.
//!
//! `USAGE` lists its commands. Signing needs no database, and nothing of it runs on the server. Signing a release needs no
//! network either (`PR-99`).

mod recovery;
mod release_store;
mod signing;

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ownrmm_db::credentials::{PASSWORD_PARAMS, PasswordHash, SealedPlace, SealingKeys, TotpSeed};
use ownrmm_db::maintenance::{ChainProblem, ChainReport};
use ownrmm_db::platform::{
    FirstOperator, HostRecovery, HostToken, IssuedSetup, NewOperator, bootstrap_blocking, normalize_email,
    recover_from_host_blocking,
};
use ownrmm_proto::audit::{AuditChain, ChainError};
use ownrmm_proto::encoding::{Id, b64_encode, hex_encode, sha256};
use zeroize::Zeroizing;

/// The variable that holds the migration role's connection string. It is a secret, so it is read from the
/// environment and never from the command line, where every local account could read it.
pub(crate) const URL_VARIABLE: &str = "OWNRMM_MIGRATION_DATABASE_URL";

/// The variable that holds the web role's connection string: the server's own setting. A secret.
const WEB_URL_VARIABLE: &str = "OWNRMM_DATABASE_URL";
/// The variable that holds the keys of the sealed columns: the server's own setting. A secret.
pub(crate) const SEALING_KEYS_VARIABLE: &str = "OWNRMM_SEALING_KEYS";

/// How long a setup token made here lives: an hour, the server's own default (OA-25).
const SETUP_TOKEN_LIFETIME_MS: u64 = 3_600_000;

const USAGE: &str = "usage: ownrmm-cli <command>

ON AN OPERATOR'S OWN PC (docs/signing.md)

  sign           Sign a script that was prepared in the console. Asks for the code the console shows,
                 shows everything that will run and where, and asks for your passphrase.

  signing take-back [<file>]
                 Take back a signature that is still good: a script that has not run, a rule, or a per-PC
                 protection or removal statement. Writes a file, and sends it with a code from the console.
                 Without a code, upload the file there. <file> is the console's file of what is signed, for
                 a signature that this tool did not make.
  signing exceptions [<file>]
                 Sign a tenant's protection exceptions list. Shows every added, unchanged, and removed item
                 against the verified current list, proposes 365 days expiry (up to 400), writes a copy, and
                 hands it in with a console code (or reads <file> offline).
  signing pc-exception [<file>]
                 Sign a single-use per-PC protection exception statement. Verifies the target PC against
                 verified-pcs.json, writes a copy, and hands it in with a console code (or reads <file> offline).
  signing remove-agent [<file>]
                 Sign a single-use remote agent removal statement for one PC. Verifies the target PC against
                 verified-pcs.json, writes a copy, and hands it in with a console code (or reads <file> offline).

  signing new-key
                 Make your signing key on this PC, and print the line for whoever holds the root key.
  signing show-key
                 Print that line again, and where the key file is.
  signing add-tenant [--ca <pem-file>]
                 Enter a tenant: its trust line, your own name for it, and the console's address.
                 --ca adds the certificate of a maker of your own, for a server that uses one.
  signing tenants
                 Print the tenants that were entered.
  signing trust-pc [list | remove | import <file>] [--root <folder>]
                 Verify and manage pinned PCs in verified-pcs.json (offline, no passphrase).
                 Add --root <folder> to manage verified-pcs.json beside an offline root key.

  signing new-root <folder>
                 Make a tenant's root key and its first list of operators' keys. Keep the folder offline.
  signing keys <folder>
                 Sign the next list of operators' keys: add one, remove one, or only a new end date.
  signing trust <folder>
                 Print the tenant's trust line, which each operator enters in their own tool.
  signing replace-root <folder> <folder of the new root key>
                 Sign for PCs that you choose that they trust the new root key from then on.
  signing leave <folder>
                 Sign for PCs that you choose that they leave signed-script mode. Whoever controls the server
                 can then run anything on them.

ON THE MACHINE THAT IS OFFLINE, FOR WHOEVER RELEASES THE AGENT

  release new-key <folder>
                 Make a release key. Agents that hold its public half install what it signs. Keep the folder
                 offline, and away from every server.
  release show-key <folder>
                 Print its public half and its identifier.
  release check-key <folder>
                 Try a copy of the key with its passphrase. Signs nothing.
  release sign <folder> <agent program>
                 Sign a new version of the agent. Asks for its version and shows everything that is signed.
                 Writes the manifest beside the program. Needs no network and no database.
  release sign-files <folder> <file>...
                 Sign the list of the files that people download, with their SHA-256: the packages and the
                 scripts beside them. Writes SHA256SUMS and SHA256SUMS.sig beside the files. Windows' own
                 ssh-keygen checks them (docs/deploying.md).

ON THE SERVER

  release add <store> <agent program>
                 Put a signed release of the agent into the server's release store: the folder that
                 OWNRMM_RELEASE_DIR names. The manifest that 'release sign' wrote has to lie beside the
                 program. Checks the signature, the size and the SHA-256, and never writes over anything.
                 Exits 0 if the store has the release, 1 if it was not added.

  bootstrap <email> <name>
                 Create the first operator of an instance, a super_admin, and print the password and
                 the TOTP secret they sign in with. Both are random, made here, and shown once.
                 It does nothing if the instance already has an operator: there is no other way to
                 make the first one, and this way makes no second.
                 Reads the web role's connection string from OWNRMM_DATABASE_URL and the sealing keys
                 from OWNRMM_SEALING_KEYS, as the server does. Run it on the server, as the server's
                 account or as root, with the server's environment file.
                 Exits 0 if it created the operator, 1 if one exists already, 2 if it could not run.

  operator recover <email>
                 Let an operator who has lost every way to sign in set new credentials: end every
                 session of theirs, remove every passkey, their password and their TOTP secret, and
                 print a setup token, once, that lives an hour. The operator types the token into the
                 console's setup page and sets a passkey, or a password and a TOTP secret, of their
                 own. It works for any operator who is not disabled, the last super_admin included:
                 access to this host is the authority. The console does the same for everyone else.
                 Reads the web role's connection string from OWNRMM_DATABASE_URL, as the server does.
                 Exits 0 if it issued the token, 1 if nobody has the address or the operator is
                 disabled, 2 if it could not run.

  audit verify [--snapshot <ID>] [--anchor <FILE>] [--anchor-prefix <FILE>]
               [--max-anchor-age-secs <1..=31536000>] [--write-anchor <FILE>]
                 Verify every audit chain end to end: the platform's and each tenant's.
                 Reads the migration role's connection string from OWNRMM_MIGRATION_DATABASE_URL
                 and only reads the database, in one READ ONLY transaction.
                 When --max-anchor-age-secs is set (with --anchor or --anchor-prefix), also fails
                 closed if the anchor is stale (age >= limit) or future-skewed (>= 300 s ahead).
                 Exits 0 if every chain verifies (and matches any anchor), 1 if any does not,
                 2 if it could not run.

  backup snapshot <dump-file> <anchor-file>
                 Open a REPEATABLE READ READ ONLY snapshot, verify every audit chain inside it,
                 run pg_dump --snapshot against that exact snapshot, and write the dump and
                 independent audit anchor file atomically. Reads OWNRMM_MIGRATION_DATABASE_URL.

  sealing verify [--min-rows <N>] [--check-row <column>:<uuid> --expected-sha256-file <FILE>]
                 Verify every non-null sealed column opens with OWNRMM_SEALING_KEYS without
                 printing any secret. Optional --min-rows refuses vacuous 0/low-row passes;
                 --check-row + --expected-sha256-file verifies a specific synthetic sealed row's
                 decrypted SHA-256 in constant time without printing plaintext or digest hex.
                 Reads OWNRMM_MIGRATION_DATABASE_URL and OWNRMM_SEALING_KEYS.

  sealing status Report per-column row counts by sealing key version across all five sealed columns
                 (active and archived tenants). Reads OWNRMM_MIGRATION_DATABASE_URL and optional
                 OWNRMM_SEALING_KEYS.

  sealing reseal [--batch-size <1..=1000>] [--max-rows <N>]
                 Online, interruptible, resumable resealing of all sealed columns to the active
                 (highest) version in OWNRMM_SEALING_KEYS using FOR NO KEY UPDATE SKIP LOCKED.
                 Reads OWNRMM_MIGRATION_DATABASE_URL and OWNRMM_SEALING_KEYS.

  sealing check-retire <version>
                 Refuse (exit 1) if <version> is the active/sole key, still referenced by any row in
                 any sealed column, or if any sealed row fails to open without <version>.
                 Reads OWNRMM_MIGRATION_DATABASE_URL and OWNRMM_SEALING_KEYS.

  restore arm-quarantine --state-dir <abs-dir>
                 Write quarantine.json so ownrmm-server refuses to bind listeners (TM-53).

  restore quarantine-db
                 Void active sessions, ceremonies and setup tokens, mark unfinished jobs lost,
                 erase job secret_env_sealed values, and run expired output retention (TM-53).

  restore revoke-device <tenant-id> <device-id>
                 Apply a post-backup device revocation on the host while offline in quarantine.

  restore disable-operator <email>
                 Apply a post-backup operator disable on the host while offline in quarantine.

  restore checklist
                 Print the threat-model.md section 6 item 12 post-backup withdrawal and loss
                 reconciliation checklist (no database connection required).

  restore release --state-dir <abs-dir> --confirm-withdrawals-reconciled
                  [--anchor <FILE> [--max-anchor-age-secs <1..=31536000>]]
                 Mechanically verify audit chains, anchor (and optional freshness), sealing keys,
                 and all nine TM-53 quarantine blockers, print the section 6 item 12 reconciliation
                 checklist, record restore.quarantine_released, update audit-watermark.json and
                 clear quarantine.json.";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    if let Some(command) = signing::Command::read(&arguments) {
        return signing::run(&command);
    }
    match arguments.as_slice() {
        ["audit", "verify", rest @ ..] => recovery::audit_verify_args(rest),
        ["backup", "snapshot", dump_file, anchor_file] => recovery::backup_snapshot(dump_file, anchor_file),
        ["sealing", "verify", rest @ ..] => recovery::sealing_verify(rest),
        ["sealing", "status"] => recovery::sealing_status(),
        ["sealing", "reseal", rest @ ..] => recovery::sealing_reseal(rest),
        ["sealing", "check-retire", rest @ ..] => recovery::sealing_check_retire(rest),
        ["restore", "arm-quarantine", rest @ ..] => recovery::restore_arm_quarantine(rest),
        ["restore", "quarantine-db"] => recovery::restore_quarantine_db(),
        ["restore", "revoke-device", tenant, device] => recovery::restore_revoke_device(tenant, device),
        ["restore", "disable-operator", email] => recovery::restore_disable_operator(email),
        ["restore", "checklist", rest @ ..] => recovery::restore_checklist(rest),
        ["restore", "release", rest @ ..] => recovery::restore_release(rest),
        ["release", "add", store, program] => release_store::add(store, program),
        ["bootstrap", email, name] => bootstrap(email, name),
        ["operator", "recover", email] => operator_recover(email),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Random bytes from the operating system, or `None`: the tool does not carry on with anything weaker.
fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes)
}

/// A password for the first operator: 120 random bits as 24 letters and digits, in groups of four. It is
/// meant for a password manager, and to be changed from the console.
fn generated_password(bytes: [u8; 15]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut out = String::with_capacity(29);
    for (group, chunk) in bytes.chunks(5).enumerate() {
        let mut word = 0_u64;
        for byte in chunk {
            word = (word << 8) | u64::from(*byte);
        }
        for position in 0..8 {
            if position == 4 || (position == 0 && group > 0) {
                out.push('-');
            }
            let index = usize::try_from((word >> (35 - 5 * position)) & 0x1f).unwrap_or(0);
            out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'a')));
        }
    }
    out
}

/// What `bootstrap` makes before it touches the database: the operator's row and both secrets, with the
/// secrets in the form the operator is shown.
struct Bootstrap {
    first: FirstOperator,
    password: String,
    seed: TotpSeed,
}

/// Why `bootstrap` could not run. Each names what is wrong and shows no value.
fn prepare(email: &str, name: &str, keys: &str, now_ms: u64) -> Result<Bootstrap, &'static str> {
    let email =
        normalize_email(email).ok_or("the e-mail address is not one: 3 to 254 visible ASCII characters with one @")?;
    if !(1..=128).contains(&name.len()) || name.chars().any(char::is_control) {
        return Err("the name must be 1 to 128 bytes with no control character");
    }
    let keys = SealingKeys::parse(keys).map_err(|_| "OWNRMM_SEALING_KEYS is not version:key entries")?;
    let entropy = "the operating system gave no random bytes";
    let mut id_bytes: [u8; 16] = random().ok_or(entropy)?;
    // RFC 9562, section 5.4: a version 4 UUID.
    id_bytes[6] = (id_bytes[6] & 0x0f) | 0x40;
    id_bytes[8] = (id_bytes[8] & 0x3f) | 0x80;
    let id = Id::from_bytes(id_bytes);
    let password = generated_password(random().ok_or(entropy)?);
    let hash = PasswordHash::create(password.as_bytes(), random().ok_or(entropy)?, PASSWORD_PARAMS)
        .map_err(|_| "the password could not be hashed")?;
    let seed = TotpSeed::new(random().ok_or(entropy)?);
    let totp = keys
        .seal(SealedPlace::OperatorTotpSeed, &id, random().ok_or(entropy)?, seed.bytes())
        .map_err(|_| "the TOTP seed could not be sealed")?;
    let operator = NewOperator { id, email, display_name: name.to_owned(), is_super_admin: true, created_ms: now_ms };
    Ok(Bootstrap { first: FirstOperator { operator, password: hash, totp }, password, seed })
}

/// What the operator is shown, once.
fn credentials(made: &Bootstrap) -> String {
    let email = &made.first.operator.email;
    format!(
        "Created the first operator, a super_admin: {email}\n\
         \n\
         Password (shown once):     {}\n\
         TOTP secret (shown once):  {}\n\
         For an authenticator app:  {}\n\
         \n\
         Add the TOTP secret to an authenticator app now, and keep the password in a password manager.\n\
         Neither can be shown again. Signing in needs both.\n",
        made.password,
        made.seed.base32(),
        made.seed.otpauth_uri("OwnRMM", email),
    )
}

fn bootstrap(email: &str, name: &str) -> ExitCode {
    let variable = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty()).map(Zeroizing::new);
    let (Some(url), Some(keys)) = (variable(WEB_URL_VARIABLE), variable(SEALING_KEYS_VARIABLE)) else {
        eprintln!("ownrmm-cli: {WEB_URL_VARIABLE} and {SEALING_KEYS_VARIABLE} must both be set");
        return ExitCode::from(2);
    };
    let made = match prepare(email, name, &keys, now_ms()) {
        Ok(made) => made,
        Err(problem) => {
            eprintln!("ownrmm-cli: {problem}");
            return ExitCode::from(2);
        }
    };
    drop(keys);
    match bootstrap_blocking(&url, &made.first) {
        Ok(true) => {
            // Standard output, and nowhere else: not a log, not a file.
            print!("{}", credentials(&made));
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("ownrmm-cli: this instance already has an operator; nothing was changed");
            ExitCode::from(1)
        }
        Err(error) => {
            // The error never carries the connection string or the database's own message.
            eprintln!("ownrmm-cli: the first operator could not be created: {error}");
            ExitCode::from(2)
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

/// A setup token made here: what the operator is shown, once, and what the database is given, which is its
/// SHA-256 and never the token (OA-25).
struct MadeToken {
    text: String,
    row: HostToken,
}

fn make_token() -> Option<MadeToken> {
    let bytes: [u8; 32] = random()?;
    let mut id_bytes: [u8; 16] = random()?;
    // RFC 9562, section 5.4: a version 4 UUID.
    id_bytes[6] = (id_bytes[6] & 0x0f) | 0x40;
    id_bytes[8] = (id_bytes[8] & 0x3f) | 0x80;
    Some(MadeToken {
        text: b64_encode(&bytes),
        row: HostToken {
            id: Id::from_bytes(id_bytes),
            token_sha256: sha256(&bytes),
            lifetime_ms: SETUP_TOKEN_LIFETIME_MS,
        },
    })
}

/// What whoever ran the tool is shown, once.
fn recovered(email: &str, token: &str, issued: &IssuedSetup) -> String {
    let had = |have: bool| if have { "yes" } else { "no" };
    format!(
        "Recovered the operator: {email}\n\
         \n\
         Setup token (shown once, good for an hour):  {token}\n\
         \n\
         Removed: {} passkeys; password: {}; TOTP secret: {}. Sessions ended: {}.\n\
         Give the token to the operator, and to nobody else. They type it into the console's setup page and\n\
         set a passkey, or a password and a TOTP secret, of their own. Until then they sign in by nothing.\n",
        issued.removed.passkeys,
        had(issued.removed.password),
        had(issued.removed.totp),
        issued.sessions_ended,
    )
}

fn operator_recover(email: &str) -> ExitCode {
    let Some(url) = std::env::var(WEB_URL_VARIABLE).ok().filter(|value| !value.is_empty()) else {
        eprintln!("ownrmm-cli: {WEB_URL_VARIABLE} must be set");
        return ExitCode::from(2);
    };
    let Some(email) = normalize_email(email) else {
        eprintln!("ownrmm-cli: the e-mail address is not one: 3 to 254 visible ASCII characters with one @");
        return ExitCode::from(2);
    };
    let Some(made) = make_token() else {
        eprintln!("ownrmm-cli: the operating system gave no random bytes");
        return ExitCode::from(2);
    };
    // The clock is read after the recovery holds its rows: that is when the token is issued.
    match recover_from_host_blocking(&url, &email, &made.row, now_ms) {
        Ok(HostRecovery::Recovered { issued, .. }) => {
            // Standard output, and nowhere else: not a log, not a file.
            print!("{}", recovered(&email, &made.text, &issued));
            ExitCode::SUCCESS
        }
        Ok(HostRecovery::NoSuchOperator) => {
            eprintln!("ownrmm-cli: no operator has that address; nothing was changed");
            ExitCode::from(1)
        }
        Ok(HostRecovery::Disabled) => {
            eprintln!(
                "ownrmm-cli: that operator is disabled, and a disabled operator gets no setup token; nothing was changed"
            );
            ExitCode::from(1)
        }
        Err(error) => {
            // The error never carries the connection string or the database's own message.
            eprintln!("ownrmm-cli: the operator could not be recovered: {error}");
            ExitCode::from(2)
        }
    }
}

fn describe(problem: ChainProblem) -> String {
    match problem {
        ChainProblem::Chain(ChainError::Sequence { expected, found }) => {
            format!("position {expected} is missing: found {found} (an entry was removed, added or reordered)")
        }
        ChainProblem::Chain(ChainError::Link { seq }) => {
            format!("entry {seq} does not follow the entry before it")
        }
        ChainProblem::Chain(ChainError::Hash { seq }) => format!("entry {seq} was edited: its hash does not match"),
        ChainProblem::Chain(ChainError::Entry { seq }) => format!("entry {seq} is not an entry of this chain"),
        ChainProblem::Unreadable { after_seq } => format!("the entry after {after_seq} cannot be read"),
        ChainProblem::Head => {
            "the recorded head disagrees with the entries: the newest were removed, or the head was changed".to_owned()
        }
    }
}

/// One line for each chain, and whether every chain verified. The head's hash is printed so that it can be
/// compared with the copy anchored off the host (Q-17).
pub(crate) fn render(reports: &[ChainReport]) -> (String, bool) {
    let mut text = String::new();
    let mut intact = true;
    for report in reports {
        let chain = match &report.chain {
            AuditChain::Platform => "platform".to_owned(),
            AuditChain::Tenant(tenant) => format!("tenant {tenant}"),
        };
        let head = hex_encode(&report.head);
        match report.problem {
            None => text.push_str(&format!("ok      {chain}  entries={}  head={head}\n", report.entries)),
            Some(problem) => {
                intact = false;
                text.push_str(&format!(
                    "BROKEN  {chain}  verified={}  head={head}  {}\n",
                    report.entries,
                    describe(problem)
                ));
            }
        }
    }
    let broken = reports.iter().filter(|report| report.problem.is_some()).count();
    text.push_str(&format!("{} chains, {broken} broken\n", reports.len()));
    (text, intact)
}

#[cfg(test)]
mod tests {
    use ownrmm_proto::encoding::Id;

    use super::*;

    fn report(chain: AuditChain, entries: u64, problem: Option<ChainProblem>) -> ChainReport {
        ChainReport { chain, entries, head: [0xab; 32], problem }
    }

    #[test]
    fn every_chain_gets_a_line_and_one_broken_chain_fails_the_run() {
        let tenant = AuditChain::Tenant(Id::from_bytes([7; 16]));
        let (text, intact) = render(&[report(AuditChain::Platform, 3, None), report(tenant.clone(), 12, None)]);
        assert!(intact);
        let head = "ab".repeat(32);
        assert_eq!(
            text,
            format!(
                "ok      platform  entries=3  head={head}\n\
                 ok      tenant 07070707-0707-0707-0707-070707070707  entries=12  head={head}\n\
                 2 chains, 0 broken\n"
            )
        );

        let edited = Some(ChainProblem::Chain(ChainError::Hash { seq: 5 }));
        let (text, intact) = render(&[report(AuditChain::Platform, 3, None), report(tenant, 4, edited)]);
        assert!(!intact);
        assert!(text.contains("BROKEN  tenant 07070707-0707-0707-0707-070707070707  verified=4"), "{text}");
        assert!(text.contains("entry 5 was edited"), "{text}");
        assert!(text.ends_with("2 chains, 1 broken\n"), "{text}");
    }

    #[test]
    fn every_problem_is_described() {
        for (problem, words) in [
            (ChainProblem::Chain(ChainError::Sequence { expected: 3, found: 4 }), "position 3 is missing"),
            (ChainProblem::Chain(ChainError::Link { seq: 2 }), "entry 2 does not follow"),
            (ChainProblem::Chain(ChainError::Hash { seq: 9 }), "entry 9 was edited"),
            (ChainProblem::Chain(ChainError::Entry { seq: 1 }), "entry 1 is not an entry of this chain"),
            (ChainProblem::Unreadable { after_seq: 4 }, "the entry after 4 cannot be read"),
            (ChainProblem::Head, "the recorded head disagrees"),
        ] {
            assert!(describe(problem).contains(words), "{problem:?}");
        }
    }

    #[test]
    fn a_generated_password_is_24_unambiguous_characters_in_groups_of_four() {
        let password = generated_password([0; 15]);
        assert_eq!(password, "aaaa-aaaa-aaaa-aaaa-aaaa-aaaa");
        let password = generated_password([0xff; 15]);
        assert_eq!(password, "9999-9999-9999-9999-9999-9999");
        // Every bit of the 15 bytes is in the text: two inputs that differ in one bit differ in one character.
        let mut bytes = [0x5a; 15];
        let first = generated_password(bytes);
        bytes[14] ^= 1;
        let second = generated_password(bytes);
        assert_eq!(first.chars().zip(second.chars()).filter(|(a, b)| a != b).count(), 1);
        // No character that is easily mistaken for another, and inside the server's own bounds.
        assert!(!first.contains(['l', 'o', '0', '1']), "{first}");
        assert!(ownrmm_db::credentials::PASSWORD_BYTES.contains(&first.len()));
    }

    #[test]
    fn bootstrap_refuses_what_it_cannot_use_and_names_no_value() {
        let keys = format!("1:{}", "5a".repeat(32));
        for (email, name, keys, words) in [
            ("not an address", "Ada", keys.as_str(), "e-mail address"),
            ("ada@example.test", "", keys.as_str(), "name"),
            ("ada@example.test", "A\nda", keys.as_str(), "name"),
            ("ada@example.test", "Ada", "5a5a", "OWNRMM_SEALING_KEYS"),
        ] {
            let problem = prepare(email, name, keys, 1).err().expect("refused");
            assert!(problem.contains(words), "{problem}");
            assert!(!problem.contains("5a5a"), "{problem}");
        }
    }

    #[test]
    fn bootstrap_makes_a_super_admin_whose_secrets_are_shown_once_and_stored_only_hashed_and_sealed() {
        let keys = format!("1:{}", "5a".repeat(32));
        let made = prepare("Ada@Example.Test", "Ada Lovelace", &keys, 1_800_000_000_000).expect("made");
        let operator = &made.first.operator;
        assert_eq!((operator.email.as_str(), operator.is_super_admin), ("ada@example.test", true));
        assert!(made.first.password.verify(made.password.as_bytes()));
        let opened = SealingKeys::parse(&keys)
            .expect("keys")
            .open(SealedPlace::OperatorTotpSeed, &operator.id, &made.first.totp)
            .expect("opens for its own row");
        assert_eq!(opened, made.seed.bytes());
        let shown = credentials(&made);
        assert!(shown.contains(&made.password) && shown.contains(&made.seed.base32()), "{shown}");
        assert!(shown.contains("otpauth://totp/OwnRMM:ada%40example.test?secret="), "{shown}");
        // Two runs never make the same operator, password or seed.
        let again = prepare("ada@example.test", "Ada Lovelace", &keys, 1_800_000_000_000).expect("made");
        assert_ne!(again.first.operator.id, operator.id);
        assert_ne!(again.password, made.password);
        assert_ne!(again.seed, made.seed);
    }

    #[test]
    fn oa_34_a_recovery_token_is_shown_once_and_only_its_hash_goes_to_the_database() {
        let made = make_token().expect("a token");
        assert_eq!(made.text.len(), 43);
        let bytes = ownrmm_proto::encoding::b64_decode(&made.text, 32).expect("base64url");
        assert_eq!(made.row.token_sha256, sha256(&bytes));
        // An hour from when it is issued, the server's own default (OA-25).
        assert_eq!(made.row.lifetime_ms, 3_600_000);
        assert!(!format!("{:?}", made.row).contains(&made.text));
        let again = make_token().expect("a token");
        assert_ne!((again.text, again.row.id), (made.text.clone(), made.row.id.clone()));

        let removed =
            ownrmm_db::platform::SignInMethods { passkeys: 2, password: true, totp: true, totp_confirmed: true };
        let issued = IssuedSetup { replaced: false, removed, sessions_ended: 3 };
        let shown = recovered("ada@example.test", &made.text, &issued);
        assert!(shown.contains(&made.text) && shown.contains("ada@example.test"), "{shown}");
        assert!(shown.contains("Removed: 2 passkeys; password: yes; TOTP secret: yes. Sessions ended: 3."), "{shown}");
    }

    #[test]
    fn no_chain_at_all_is_not_a_failure() {
        assert_eq!(render(&[]), ("0 chains, 0 broken\n".to_owned(), true));
    }
}
