//! Backup snapshot, sealing-key verification, and TM-53 isolated restore commands for `ownrmm-cli`
//! (`P1.9b`: TM-33, TM-34, TM-53, PR-148, Q-48, Q-56).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use ownrmm_db::credentials::{SealedPlace, SealingKeys};
use ownrmm_db::cross_tenant::OUTPUT_PURGE_BATCH;
use ownrmm_db::maintenance::{
    AnchorCheckMode, AnchorMismatch, ChainReport, DEFAULT_RESEAL_BATCH_SIZE, HostDeviceRevoke, HostOperatorDisable,
    MAX_RESEAL_BATCH_SIZE, ResealOptions, RestoreReadinessReport, RestoreReleaseResult, SyntheticCheckOutcome,
    SyntheticSealedCheck, check_sealing_key_retire_blocking, release_restore_quarantine_with_age_blocking,
    reseal_sealed_columns_blocking, restore_disable_operator_blocking, restore_quarantine_db_blocking,
    restore_revoke_device_blocking, sealing_key_status_blocking, verify_audit_chains_against_anchor_blocking,
    verify_audit_chains_at_snapshot_blocking, verify_audit_chains_blocking, verify_sealed_columns_checked_blocking,
    with_snapshot_blocking,
};
use ownrmm_db::recovery::{
    AuditAnchor, AuditWatermark, MAX_ANCHOR_MAX_AGE_SECS, QuarantineReason, QuarantineState, StateDir,
};
use ownrmm_proto::audit::AuditChain;
use ownrmm_proto::encoding::{Id, hex_encode};
use zeroize::Zeroizing;

use crate::{SEALING_KEYS_VARIABLE, URL_VARIABLE, render};

/// Maximum file size accepted for `--expected-sha256-file` (`MT-321`).
const EXPECTED_SHA256_FILE_MAX_BYTES: u64 = 256;

/// Parses a strictly canonical positive base-10 integer (`[1-9][0-9]*`, no `+`, no leading `0`; `MT-320`, `MT-321`).
fn parse_canonical_positive_u64(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    raw.parse::<u64>().ok().filter(|&v| v >= 1)
}

fn parse_max_anchor_age_secs(raw: &str) -> Result<u64, ExitCode> {
    let Some(secs) = parse_canonical_positive_u64(raw) else {
        eprintln!(
            "ownrmm-cli: --max-anchor-age-secs must be a canonical integer between 1 and {MAX_ANCHOR_MAX_AGE_SECS}"
        );
        return Err(ExitCode::from(2));
    };
    if secs > MAX_ANCHOR_MAX_AGE_SECS {
        eprintln!("ownrmm-cli: --max-anchor-age-secs must be between 1 and {MAX_ANCHOR_MAX_AGE_SECS}");
        return Err(ExitCode::from(2));
    }
    Ok(secs)
}

fn hex_nibble_lower(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Reads a single 64-char lowercase hex SHA-256 digest from a regular, non-symlink file `<= 256` bytes into a
/// `Zeroizing<[u8; 32]>` without ever printing its contents (`MT-321`, `TM-34`).
fn read_expected_sha256_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let lmeta = fs::symlink_metadata(path).map_err(|_| "expected SHA-256 file could not be inspected")?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err("expected SHA-256 path must be a regular non-symlink file");
    }
    if lmeta.len() > EXPECTED_SHA256_FILE_MAX_BYTES {
        return Err("expected SHA-256 file exceeds 256 bytes");
    }
    let file = File::open(path).map_err(|_| "expected SHA-256 file could not be opened")?;
    let fmeta = file.metadata().map_err(|_| "expected SHA-256 file metadata could not be read")?;
    if !fmeta.is_file() || fmeta.len() > EXPECTED_SHA256_FILE_MAX_BYTES {
        return Err("expected SHA-256 path must be a regular file of at most 256 bytes");
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(EXPECTED_SHA256_FILE_MAX_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "expected SHA-256 file could not be read")?;
    if raw.len() as u64 > EXPECTED_SHA256_FILE_MAX_BYTES {
        return Err("expected SHA-256 file exceeds 256 bytes");
    }
    // Trim trailing CR/LF only; reject leading/embedded whitespace or extra lines.
    let mut trimmed = raw.as_slice();
    while let Some((&last, rest)) = trimmed.split_last() {
        if last == b'\n' || last == b'\r' {
            trimmed = rest;
        } else {
            break;
        }
    }
    if trimmed.len() != 64 {
        return Err("expected SHA-256 file must contain exactly 64 lowercase hex characters");
    }
    let mut digest = Zeroizing::new([0u8; 32]);
    let (pairs, _) = trimmed.as_chunks::<2>();
    for (slot, &[hi_b, lo_b]) in digest.iter_mut().zip(pairs) {
        let (Some(hi), Some(lo)) = (hex_nibble_lower(hi_b), hex_nibble_lower(lo_b)) else {
            return Err("expected SHA-256 file must contain only lowercase hexadecimal characters");
        };
        *slot = (hi << 4) | lo;
    }
    Ok(digest)
}

/// Complete, non-secret `threat-model.md` section 6 item 12 post-backup reconciliation checklist (`MT-322`).
const RESTORE_RECONCILIATION_CHECKLIST: &str = "\
TM-53 / threat-model.md §6 item 12 post-backup withdrawal & loss reconciliation checklist:
  [MECHANICALLY RECONCILED by restore quarantine-db, gated by restore release]
    1. Operator sign-outs, active sessions, open ceremonies, and live setup tokens -> voided.
    2. Cancelled / unfinished jobs -> ended as 'lost'; jobs.secret_env_sealed and statement_salt_sealed erased (PR-148, Q-56).
    3. Open interactive terminals -> ended with terminal.close audit entries (MT-160).
    4. Running agent rollouts -> paused (UP-41).
    5. Pending signed-mode trust changes -> deleted (MT-173); re-upload from root holder file if still wanted.
    6. Enabled signed rules -> disabled with signatures kept (MT-176); re-upload post-backup taken-back-*.json before re-enabling.
    7. Pending remote uninstall requests & unused per-PC policy statements -> quarantined / cleared (MT-284, Q-280).
  [RECONCILE OFFLINE BEFORE RELEASE from the separate change record, or LOST]
    8. Device revocations -> ownrmm-cli restore revoke-device <tenant_id> <device_id> (OWNRMM_MIGRATION_DATABASE_URL).
    9. Disabled operators -> ownrmm-cli restore disable-operator <email> (OWNRMM_MIGRATION_DATABASE_URL).
   10. Changed or removed passwords / second factors (TOTP/passkeys) -> ownrmm-cli operator recover <email> (OWNRMM_DATABASE_URL; run BEFORE restore quarantine-db to wipe old factors and void the temporary token, then re-issue after reopen).
  [RE-ENTER VIA CONSOLE ON REOPEN with public agent origin blocked at proxy, or ACCEPTED LOST within RPO]
   11. Revoked enrollment tokens, removed operator roles, and archived tenants.
   12. Withdrawn script approvals, withdrawn Windows Update approvals, and new update holds/declines (MT-181).
   13. Deleted/edited unsigned schedules/rules and policy/Defender exclusion tightenings.
   14. Rotated operator signing key lists, removed tenant protection exceptions (PF-n), and per-PC taken-back-*.json withdrawals (MT-284).
  [LOST WITHIN BACKUP RPO (no server-side reconstruction)]
   15. Devices enrolled after the backup snapshot -> agents receive 4401 and refuse automatic re-enrollment until locally reset and re-enrolled by an administrator (PR-133, Q-55).
";

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

fn env_required(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn env_secret_required(name: &str) -> Option<Zeroizing<String>> {
    std::env::var(name).ok().filter(|value| !value.is_empty()).map(Zeroizing::new)
}

fn parse_sealing_keys_env() -> Result<SealingKeys, ExitCode> {
    let Some(keys_raw) = env_secret_required(SEALING_KEYS_VARIABLE) else {
        eprintln!("ownrmm-cli: {SEALING_KEYS_VARIABLE} is not set");
        return Err(ExitCode::from(2));
    };
    let parsed = SealingKeys::parse(&keys_raw).map_err(|_| {
        eprintln!("ownrmm-cli: {SEALING_KEYS_VARIABLE} is not valid version:key entries");
        ExitCode::from(2)
    });
    drop(keys_raw);
    parsed
}

fn format_chain(chain: &AuditChain) -> String {
    match chain {
        AuditChain::Platform => "platform".to_owned(),
        AuditChain::Tenant(id) => format!("tenant {id}"),
    }
}

fn describe_mismatch(mismatch: &AnchorMismatch) -> String {
    match mismatch {
        AnchorMismatch::MissingChain(chain) => format!("missing chain: {}", format_chain(chain)),
        AnchorMismatch::UnexpectedChain(chain) => format!("unexpected chain: {}", format_chain(chain)),
        AnchorMismatch::EntryCount { chain, expected, found } => {
            format!("{} entry count mismatch: anchor={expected}, database={found}", format_chain(chain))
        }
        AnchorMismatch::HashMismatch { chain, seq } => {
            format!("{} hash mismatch at seq {seq} (history disagrees with anchor)", format_chain(chain))
        }
    }
}

/// `ownrmm-cli audit verify [--snapshot <ID>] [--anchor <FILE>] [--anchor-prefix <FILE>]
/// [--max-anchor-age-secs <N>] [--write-anchor <FILE>]`
pub(crate) fn audit_verify_args(args: &[&str]) -> ExitCode {
    let mut snapshot: Option<&str> = None;
    let mut anchor_exact: Option<&str> = None;
    let mut anchor_prefix: Option<&str> = None;
    let mut max_anchor_age_secs: Option<u64> = None;
    let mut write_anchor: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i];
        let Some(&value) = args.get(i + 1) else {
            eprintln!("ownrmm-cli: {flag} requires a value");
            return ExitCode::from(2);
        };
        match flag {
            "--snapshot" if snapshot.is_none() => snapshot = Some(value),
            "--anchor" if anchor_exact.is_none() => anchor_exact = Some(value),
            "--anchor-prefix" if anchor_prefix.is_none() => anchor_prefix = Some(value),
            "--max-anchor-age-secs" if max_anchor_age_secs.is_none() => match parse_max_anchor_age_secs(value) {
                Ok(secs) => max_anchor_age_secs = Some(secs),
                Err(code) => return code,
            },
            "--write-anchor" if write_anchor.is_none() => write_anchor = Some(value),
            _ => {
                eprintln!("ownrmm-cli: unknown or repeated audit verify option: {flag}");
                return ExitCode::from(2);
            }
        }
        i += 2;
    }

    if anchor_exact.is_some() && anchor_prefix.is_some() {
        eprintln!("ownrmm-cli: --anchor and --anchor-prefix cannot be used together");
        return ExitCode::from(2);
    }
    if snapshot.is_some() && (anchor_exact.is_some() || anchor_prefix.is_some()) {
        eprintln!("ownrmm-cli: --snapshot cannot be combined with --anchor or --anchor-prefix");
        return ExitCode::from(2);
    }
    if max_anchor_age_secs.is_some() && anchor_exact.is_none() && anchor_prefix.is_none() {
        eprintln!("ownrmm-cli: --max-anchor-age-secs requires --anchor or --anchor-prefix");
        return ExitCode::from(2);
    }

    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };

    if let Some((path, mode)) = anchor_exact
        .map(|p| (p, AnchorCheckMode::Exact))
        .or_else(|| anchor_prefix.map(|p| (p, AnchorCheckMode::PrefixExtension)))
    {
        let anchor = match AuditAnchor::read_file(Path::new(path)) {
            Ok(anchor) => anchor,
            Err(error) => {
                eprintln!("ownrmm-cli: the anchor file could not be read: {error}");
                return ExitCode::from(2);
            }
        };
        let freshness = max_anchor_age_secs.map(|max_age| anchor.check_freshness(now_ms(), max_age));
        match verify_audit_chains_against_anchor_blocking(&url, &anchor, mode) {
            Ok(verified) => {
                let (text, intact) = render(&verified.reports);
                print!("{text}");
                for mismatch in &verified.mismatches {
                    eprintln!("ANCHOR MISMATCH  {}", describe_mismatch(mismatch));
                }
                let mut freshness_ok = true;
                match freshness {
                    Some(Ok(age_secs)) => {
                        println!("anchor freshness: ok (captured_at_ms={} age_secs={age_secs})", anchor.captured_at_ms);
                    }
                    Some(Err(error)) => {
                        freshness_ok = false;
                        eprintln!("ANCHOR FRESHNESS  {error}");
                    }
                    None => {}
                }
                if !intact || !verified.mismatches.is_empty() || !freshness_ok {
                    return ExitCode::from(1);
                }
                if let Some(out) = write_anchor
                    && let Err(code) = write_anchor_file(out, &verified.reports)
                {
                    return code;
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("ownrmm-cli: the audit chains could not be read: {error}");
                ExitCode::from(2)
            }
        }
    } else {
        let result = match snapshot {
            Some(id) => verify_audit_chains_at_snapshot_blocking(&url, id),
            None => verify_audit_chains_blocking(&url),
        };
        match result {
            Ok(reports) => {
                let (text, intact) = render(&reports);
                print!("{text}");
                if !intact {
                    return ExitCode::from(1);
                }
                if let Some(out) = write_anchor
                    && let Err(code) = write_anchor_file(out, &reports)
                {
                    return code;
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("ownrmm-cli: the audit chains could not be read: {error}");
                ExitCode::from(2)
            }
        }
    }
}

fn write_anchor_file(path: &str, reports: &[ChainReport]) -> Result<(), ExitCode> {
    let anchor = AuditAnchor::from_reports(reports, now_ms()).map_err(|error| {
        eprintln!("ownrmm-cli: anchor could not be built: {error}");
        ExitCode::from(1)
    })?;
    anchor.write_file(Path::new(path)).map_err(|error| {
        eprintln!("ownrmm-cli: anchor could not be written: {error}");
        ExitCode::from(2)
    })
}

/// Parsed PostgreSQL connection parameters for passing to `pg_dump` via `PG*` environment variables
/// without ever placing a password or connection string on the command line (AGENTS.md section 10).
#[derive(PartialEq, Eq)]
pub(crate) struct PgEnv {
    pub(crate) host: Option<String>,
    pub(crate) port: Option<String>,
    pub(crate) user: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) database: Option<String>,
    pub(crate) sslmode: Option<String>,
    pub(crate) sslrootcert: Option<String>,
    pub(crate) sslcert: Option<String>,
    pub(crate) sslkey: Option<String>,
}

impl fmt::Debug for PgEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgEnv")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("database", &self.database)
            .field("sslmode", &self.sslmode)
            .field("sslrootcert", &self.sslrootcert)
            .field("sslcert", &self.sslcert)
            .field("sslkey", &self.sslkey)
            .finish()
    }
}

fn percent_decode(input: &str) -> Result<String, &'static str> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err("incomplete percent-encoding in connection URL");
            };
            let hi = (h1 as char).to_digit(16).ok_or("invalid percent-encoding in connection URL")?;
            let lo = (h2 as char).to_digit(16).ok_or("invalid percent-encoding in connection URL")?;
            out.push(u8::try_from((hi << 4) | lo).unwrap_or(0));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "connection URL contains non-UTF-8 bytes")
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Parses a `postgres://` or `postgresql://` URL into `PG*` environment variables so `pg_dump` receives
/// credentials exclusively via environment variables and never via argv.
pub(crate) fn parse_pg_url(url: &str) -> Result<PgEnv, &'static str> {
    let rest = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .ok_or("connection URL must start with postgres:// or postgresql://")?;
    let (before_query, query) = rest.split_once('?').map_or((rest, ""), |(a, b)| (a, b));
    let (authority, path) = before_query.split_once('/').map_or((before_query, ""), |(a, b)| (a, b));

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };

    let (user, password) = match userinfo {
        Some(info) => match info.split_once(':') {
            Some((u, p)) => (Some(percent_decode(u)?), Some(percent_decode(p)?)),
            None => (Some(percent_decode(info)?), None),
        },
        None => (None, None),
    };

    let (mut host, mut port) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let (addr, tail) = after_bracket.split_once(']').ok_or("unclosed IPv6 host in connection URL")?;
        if addr.is_empty() {
            return Err("empty IPv6 host in connection URL");
        }
        let p = match tail.strip_prefix(':') {
            Some(p) if valid_port(p) => Some(p.to_owned()),
            Some(_) => return Err("invalid port in connection URL"),
            None if tail.is_empty() => None,
            None => return Err("invalid host/port in connection URL"),
        };
        (Some(addr.to_owned()), p)
    } else if hostport.is_empty() {
        (None, None)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        if !valid_port(p) {
            return Err("invalid port in connection URL");
        }
        ((!h.is_empty()).then(|| percent_decode(h)).transpose()?, Some(p.to_owned()))
    } else {
        (Some(percent_decode(hostport)?), None)
    };

    let database = if path.is_empty() { None } else { Some(percent_decode(path)?) };
    let mut sslmode = None;
    let mut sslrootcert = None;
    let mut sslcert = None;
    let mut sslkey = None;

    // Honour optional `?host=...&port=...&sslmode=...` query parameters.
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "host" if host.is_none() => host = Some(percent_decode(v)?),
                "port" if port.is_none() => {
                    let decoded = percent_decode(v)?;
                    if !valid_port(&decoded) {
                        return Err("invalid port in connection URL");
                    }
                    port = Some(decoded);
                }
                "sslmode" if sslmode.is_none() => sslmode = Some(percent_decode(v)?),
                "sslrootcert" if sslrootcert.is_none() => sslrootcert = Some(percent_decode(v)?),
                "sslcert" if sslcert.is_none() => sslcert = Some(percent_decode(v)?),
                "sslkey" if sslkey.is_none() => sslkey = Some(percent_decode(v)?),
                _ => {}
            }
        }
    }

    Ok(PgEnv { host, port, user, password, database, sslmode, sslrootcert, sslcert, sslkey })
}

const CLEARED_CHILD_ENV: &[&str] = &[
    URL_VARIABLE,
    SEALING_KEYS_VARIABLE,
    "OWNRMM_DATABASE_URL",
    "DATABASE_URL",
    "PGHOST",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGDATABASE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGSERVICE",
    "PGPASSFILE",
    "PGOPTIONS",
];

/// `ownrmm-cli backup snapshot <DUMP_FILE> <ANCHOR_FILE>`:
/// Exports a PostgreSQL snapshot inside a `REPEATABLE READ READ ONLY` transaction, verifies every audit
/// chain inside that exact snapshot, runs `pg_dump --snapshot=<id> --format=custom --schema=app` while the
/// snapshot stays open, and writes both `<ANCHOR_FILE>` and `<DUMP_FILE>` atomically (`0600` on Unix).
pub(crate) fn backup_snapshot(dump_file: &str, anchor_file: &str) -> ExitCode {
    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let pg_env = match parse_pg_url(&url) {
        Ok(env) => env,
        Err(problem) => {
            eprintln!("ownrmm-cli: {URL_VARIABLE}: {problem}");
            return ExitCode::from(2);
        }
    };
    let dump_path = PathBuf::from(dump_file);
    let anchor_path = PathBuf::from(anchor_file);
    let dump_parent = dump_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let Some(dump_name) = dump_path.file_name().and_then(|n| n.to_str()) else {
        eprintln!("ownrmm-cli: dump path has no valid file name");
        return ExitCode::from(2);
    };
    let mut rand_bytes = [0u8; 8];
    if getrandom::fill(&mut rand_bytes).is_err() {
        eprintln!("ownrmm-cli: random suffix could not be generated");
        return ExitCode::from(2);
    }
    let tmp_dump = dump_parent.join(format!(".{dump_name}.tmp.{}.{}", std::process::id(), hex_encode(&rand_bytes)));

    let outcome = with_snapshot_blocking(&url, |snapshot_id, db_name, reports| -> Result<usize, ExitCode> {
        let (text, intact) = render(reports);
        print!("{text}");
        if !intact {
            eprintln!("ownrmm-cli: refusing to capture backup snapshot while an audit chain is broken");
            return Err(ExitCode::from(1));
        }

        let anchor = AuditAnchor::from_reports(reports, now_ms()).map_err(|error| {
            eprintln!("ownrmm-cli: anchor could not be built: {error}");
            ExitCode::from(1)
        })?;

        // Create the temporary dump file with mode 0600 and O_EXCL before starting pg_dump so the
        // dump never exists with group/world-readable permissions even briefly.
        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }
        let dump_out = match open_opts.open(&tmp_dump) {
            Ok(file) => file,
            Err(_) => {
                eprintln!("ownrmm-cli: temporary dump file could not be created");
                return Err(ExitCode::from(2));
            }
        };

        let owner_role = format!("{db_name}_owner");
        let mut cmd = Command::new("pg_dump");
        cmd.arg(format!("--snapshot={snapshot_id}"))
            .arg("--format=custom")
            .arg("--schema=app")
            .arg(format!("--role={owner_role}"))
            .stdout(Stdio::from(dump_out));
        for var in CLEARED_CHILD_ENV {
            cmd.env_remove(var);
        }
        if let Some(host) = &pg_env.host {
            cmd.env("PGHOST", host);
        }
        if let Some(port) = &pg_env.port {
            cmd.env("PGPORT", port);
        }
        if let Some(user) = &pg_env.user {
            cmd.env("PGUSER", user);
        }
        if let Some(password) = &pg_env.password {
            cmd.env("PGPASSWORD", password);
        }
        if let Some(database) = &pg_env.database {
            cmd.env("PGDATABASE", database);
        } else {
            cmd.env("PGDATABASE", db_name);
        }
        if let Some(sslmode) = &pg_env.sslmode {
            cmd.env("PGSSLMODE", sslmode);
        }
        if let Some(sslrootcert) = &pg_env.sslrootcert {
            cmd.env("PGSSLROOTCERT", sslrootcert);
        }
        if let Some(sslcert) = &pg_env.sslcert {
            cmd.env("PGSSLCERT", sslcert);
        }
        if let Some(sslkey) = &pg_env.sslkey {
            cmd.env("PGSSLKEY", sslkey);
        }

        let status = match cmd.status() {
            Ok(status) => status,
            Err(_) => {
                let _ = fs::remove_file(&tmp_dump);
                eprintln!("ownrmm-cli: pg_dump could not be started (is PostgreSQL 18 pg_dump on PATH?)");
                return Err(ExitCode::from(2));
            }
        };
        if !status.success() {
            let _ = fs::remove_file(&tmp_dump);
            eprintln!("ownrmm-cli: pg_dump failed with status {}", status.code().unwrap_or(1));
            return Err(ExitCode::from(1));
        }

        // Durability: sync the temp dump, write the independent anchor first, then rename the dump into place.
        if File::open(&tmp_dump).and_then(|file| file.sync_all()).is_err() {
            let _ = fs::remove_file(&tmp_dump);
            eprintln!("ownrmm-cli: dump file could not be synced");
            return Err(ExitCode::from(2));
        }
        if let Err(error) = anchor.write_file(&anchor_path) {
            let _ = fs::remove_file(&tmp_dump);
            eprintln!("ownrmm-cli: anchor file could not be written: {error}");
            return Err(ExitCode::from(2));
        }
        if fs::rename(&tmp_dump, &dump_path).is_err() {
            let _ = fs::remove_file(&tmp_dump);
            eprintln!("ownrmm-cli: dump file could not be moved into place");
            return Err(ExitCode::from(2));
        }
        if let Ok(dir) = File::open(dump_parent) {
            let _ = dir.sync_all();
        }
        Ok(anchor.chains.len())
    });

    match outcome {
        Ok(Ok(chains)) => {
            println!("Snapshot captured: {chains} chains anchored -> {anchor_file}; dump -> {dump_file}");
            ExitCode::SUCCESS
        }
        Ok(Err(code)) => code,
        Err(error) => {
            let _ = fs::remove_file(&tmp_dump);
            eprintln!("ownrmm-cli: backup snapshot failed: {error}");
            ExitCode::from(2)
        }
    }
}

/// `ownrmm-cli sealing verify [--min-rows <N>] [--check-row <column>:<uuid> --expected-sha256-file <FILE>]`:
/// verifies every non-null sealed column opens with `OWNRMM_SEALING_KEYS` without printing any plaintext secret,
/// key material, or digest hex (Q-48, R-13, TM-34, MT-310, MT-312, MT-321).
pub(crate) fn sealing_verify(args: &[&str]) -> ExitCode {
    let mut min_rows: Option<u64> = None;
    let mut check_row_raw: Option<&str> = None;
    let mut expected_sha256_file: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i];
        let Some(&value) = args.get(i + 1) else {
            eprintln!("ownrmm-cli: {flag} requires a value");
            return ExitCode::from(2);
        };
        match flag {
            "--min-rows" if min_rows.is_none() => {
                let Some(parsed) = parse_canonical_positive_u64(value) else {
                    eprintln!("ownrmm-cli: --min-rows must be a canonical positive integer");
                    return ExitCode::from(2);
                };
                min_rows = Some(parsed);
            }
            "--check-row" if check_row_raw.is_none() => check_row_raw = Some(value),
            "--expected-sha256-file" if expected_sha256_file.is_none() => expected_sha256_file = Some(value),
            _ => {
                eprintln!("ownrmm-cli: unknown or repeated sealing verify option: {flag}");
                return ExitCode::from(2);
            }
        }
        i += 2;
    }

    let synthetic_check = match (check_row_raw, expected_sha256_file) {
        (Some(spec), Some(file_path)) => {
            let Some((col_name, row_uuid)) = spec.split_once(':') else {
                eprintln!("ownrmm-cli: --check-row must have the form <table.column>:<uuid>");
                return ExitCode::from(2);
            };
            let Some(place) = SealedPlace::parse_column_name(col_name) else {
                eprintln!("ownrmm-cli: unknown sealed column for --check-row: {col_name}");
                return ExitCode::from(2);
            };
            let Ok(row_id) = Id::parse(row_uuid) else {
                eprintln!("ownrmm-cli: --check-row row identifier must be a valid UUID");
                return ExitCode::from(2);
            };
            let expected_sha256 = match read_expected_sha256_file(Path::new(file_path)) {
                Ok(digest) => digest,
                Err(problem) => {
                    eprintln!("ownrmm-cli: --expected-sha256-file: {problem}");
                    return ExitCode::from(2);
                }
            };
            Some(SyntheticSealedCheck { place, row_id, expected_sha256 })
        }
        (None, None) => None,
        _ => {
            eprintln!("ownrmm-cli: --check-row and --expected-sha256-file must be provided together");
            return ExitCode::from(2);
        }
    };

    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let keys = match parse_sealing_keys_env() {
        Ok(keys) => keys,
        Err(code) => return code,
    };

    match verify_sealed_columns_checked_blocking(&url, &keys, synthetic_check.as_ref()) {
        Ok(report) => {
            for (column, count) in &report.checked {
                println!("checked {column}: {count} rows");
            }
            for failure in &report.failures {
                let kind = if failure.missing_key { "missing_key_version" } else { "decrypt_failed" };
                eprintln!(
                    "SEALED FAILURE  column={}  row={}  key_version={}  reason={kind}",
                    failure.column, failure.row_id, failure.key_version
                );
            }
            let total = report.total_checked();
            let mut ok = report.is_ok();
            if let Some(target) = &synthetic_check
                && let Some(outcome) = report.synthetic_check
            {
                match outcome {
                    SyntheticCheckOutcome::Matched { key_version } => {
                        println!(
                            "synthetic sealed check: ok (column={} row={} key_version=v{key_version})",
                            target.place.column_name(),
                            target.row_id
                        );
                    }
                    SyntheticCheckOutcome::NotFound => {
                        eprintln!(
                            "SYNTHETIC SEALED FAILURE  column={}  row={}  reason=missing_row",
                            target.place.column_name(),
                            target.row_id
                        );
                    }
                    SyntheticCheckOutcome::FailedOpen { key_version, missing_key } => {
                        let reason = if missing_key { "missing_key_version" } else { "decrypt_failed" };
                        eprintln!(
                            "SYNTHETIC SEALED FAILURE  column={}  row={}  key_version={key_version}  reason={reason}",
                            target.place.column_name(),
                            target.row_id
                        );
                    }
                    SyntheticCheckOutcome::DigestMismatch { key_version } => {
                        eprintln!(
                            "SYNTHETIC SEALED FAILURE  column={}  row={}  key_version={key_version}  reason=digest_mismatch",
                            target.place.column_name(),
                            target.row_id
                        );
                    }
                }
            }
            if let Some(min) = min_rows
                && total < min
            {
                ok = false;
                eprintln!("SEALED FAILURE  min_rows_not_met  checked={total}  min_rows={min}");
            }
            println!("sealing verify: {total} rows checked, {} failures", report.failures.len());
            if ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        Err(error) => {
            eprintln!("ownrmm-cli: sealing verification failed: {error}");
            ExitCode::from(2)
        }
    }
}

/// `ownrmm-cli sealing status`: reports per-column sealing key version counts across all five sealed columns
/// without printing any secret or key material (`MT-310`, `MT-312`).
pub(crate) fn sealing_status() -> ExitCode {
    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let configured = match env_secret_required(SEALING_KEYS_VARIABLE) {
        Some(raw) => match SealingKeys::parse(&raw) {
            Ok(keys) => Some(keys),
            Err(_) => {
                eprintln!("ownrmm-cli: {SEALING_KEYS_VARIABLE} is not valid version:key entries");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    match sealing_key_status_blocking(&url) {
        Ok(report) => {
            if let Some(keys) = &configured {
                let versions: Vec<String> = keys.versions().into_iter().map(|v| format!("v{v}")).collect();
                println!("configured keys: [{}]  active=v{}", versions.join(", "), keys.current_version());
            }
            for (column, by_ver) in &report.columns {
                let total: u64 = by_ver.values().copied().sum();
                if by_ver.is_empty() {
                    println!("{column}: 0 rows");
                } else {
                    let parts: Vec<String> = by_ver.iter().map(|(ver, count)| format!("v{ver}={count}")).collect();
                    println!("{column}: {total} rows ({})", parts.join(", "));
                }
            }
            println!("sealing status: {} sealed values across {} columns", report.total_rows(), report.columns.len());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ownrmm-cli: sealing status failed: {error}");
            ExitCode::from(2)
        }
    }
}

/// `ownrmm-cli sealing reseal [--batch-size <1..=1000>] [--max-rows <N>]` (`MT-311`).
pub(crate) fn sealing_reseal(args: &[&str]) -> ExitCode {
    let mut batch_size: Option<u32> = None;
    let mut max_rows: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i];
        let Some(&value) = args.get(i + 1) else {
            eprintln!("ownrmm-cli: {flag} requires a value");
            return ExitCode::from(2);
        };
        match flag {
            "--batch-size" if batch_size.is_none() => {
                let Ok(parsed) = value.parse::<u32>() else {
                    eprintln!("ownrmm-cli: --batch-size must be an integer between 1 and {MAX_RESEAL_BATCH_SIZE}");
                    return ExitCode::from(2);
                };
                if !(1..=MAX_RESEAL_BATCH_SIZE).contains(&parsed) {
                    eprintln!("ownrmm-cli: --batch-size must be between 1 and {MAX_RESEAL_BATCH_SIZE}");
                    return ExitCode::from(2);
                }
                batch_size = Some(parsed);
            }
            "--max-rows" if max_rows.is_none() => {
                let Ok(parsed) = value.parse::<u64>() else {
                    eprintln!("ownrmm-cli: --max-rows must be a positive integer");
                    return ExitCode::from(2);
                };
                if parsed == 0 {
                    eprintln!("ownrmm-cli: --max-rows must be at least 1");
                    return ExitCode::from(2);
                }
                max_rows = Some(parsed);
            }
            _ => {
                eprintln!("ownrmm-cli: unknown or repeated sealing reseal option: {flag}");
                return ExitCode::from(2);
            }
        }
        i += 2;
    }

    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let keys = match parse_sealing_keys_env() {
        Ok(keys) => keys,
        Err(code) => return code,
    };
    let options = ResealOptions { batch_size: batch_size.unwrap_or(DEFAULT_RESEAL_BATCH_SIZE), max_rows };

    let outcome = reseal_sealed_columns_blocking(&url, &keys, options, now_ms(), || {
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).ok().map(|()| nonce)
    });

    match outcome {
        Ok(report) => {
            for (column, count) in &report.columns_resealed {
                let rem = report.remaining_by_column.get(column).copied().unwrap_or(0);
                println!("resealed {column}: {count} values (remaining={rem})");
            }
            for failure in &report.failures {
                let kind = if failure.missing_key { "missing_key_version" } else { "decrypt_failed" };
                eprintln!(
                    "RESEAL FAILURE  column={}  row={}  key_version={}  reason={kind}",
                    failure.column, failure.row_id, failure.key_version
                );
            }
            let total_remaining: u64 = report.remaining_by_column.values().copied().sum();
            println!(
                "sealing reseal: target=v{} rows_resealed={} batches={} remaining_values={} failures={}",
                report.target_version,
                report.rows_resealed,
                report.batches,
                total_remaining,
                report.failures.len()
            );
            if !report.failures.is_empty() {
                ExitCode::from(1)
            } else if options.max_rows.is_none() && report.has_remaining() {
                eprintln!(
                    "ownrmm-cli: rows still remain on non-target key versions after retries \
                     (ensure every ownrmm-server instance has been restarted with the new active key and re-run)"
                );
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            eprintln!("ownrmm-cli: sealing reseal failed: {error}");
            ExitCode::from(2)
        }
    }
}

/// `ownrmm-cli sealing check-retire <version>` (`MT-312`).
pub(crate) fn sealing_check_retire(args: &[&str]) -> ExitCode {
    let [version_raw] = args else {
        eprintln!("usage: ownrmm-cli sealing check-retire <version>");
        return ExitCode::from(2);
    };
    let Some(version) = SealingKeys::parse_version(version_raw) else {
        eprintln!("ownrmm-cli: version must be a canonical integer between 1 and 999999999");
        return ExitCode::from(2);
    };
    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let keys = match parse_sealing_keys_env() {
        Ok(keys) => keys,
        Err(code) => return code,
    };

    match check_sealing_key_retire_blocking(&url, &keys, version) {
        Ok(report) => {
            if report.is_active_key {
                eprintln!("REFUSE RETIRE  version=v{}  reason=active_key_cannot_be_retired", report.version);
            }
            if report.would_leave_no_keys {
                eprintln!("REFUSE RETIRE  version=v{}  reason=removing_key_leaves_no_keys", report.version);
            }
            for (column, count) in &report.blocking_rows {
                eprintln!("REFUSE RETIRE  version=v{}  column={column}  rows={count}", report.version);
            }
            if let Some(verify) = &report.verification_without_key {
                for failure in &verify.failures {
                    let kind = if failure.missing_key { "missing_key_version" } else { "decrypt_failed" };
                    eprintln!(
                        "REFUSE RETIRE  verify_without_v{}  column={}  row={}  key_version={}  reason={kind}",
                        report.version, failure.column, failure.row_id, failure.key_version
                    );
                }
            }
            if report.can_retire() {
                let verified_rows = report.verification_without_key.as_ref().map_or(0, |v| v.total_checked());
                println!(
                    "sealing check-retire: v{} is safe to remove from live OWNRMM_SEALING_KEYS \
                     (0 rows reference v{}, {} sealed values verified without v{}). \
                     Ensure every running ownrmm-server has already restarted onto the newer active key, \
                     and keep v{} archived offline alongside pre-rotation backups.",
                    report.version, report.version, verified_rows, report.version, report.version
                );
                ExitCode::SUCCESS
            } else {
                eprintln!("ownrmm-cli: refusing to retire sealing key v{}", report.version);
                ExitCode::from(1)
            }
        }
        Err(error) => {
            eprintln!("ownrmm-cli: sealing check-retire failed: {error}");
            ExitCode::from(2)
        }
    }
}

/// `ownrmm-cli restore arm-quarantine --state-dir <DIR>`
pub(crate) fn restore_arm_quarantine(args: &[&str]) -> ExitCode {
    let ["--state-dir", dir] = args else {
        eprintln!("usage: ownrmm-cli restore arm-quarantine --state-dir <ABS_DIR>");
        return ExitCode::from(2);
    };
    let state_dir = match StateDir::new(PathBuf::from(dir)) {
        Ok(dir) => dir,
        Err(error) => {
            eprintln!("ownrmm-cli: {error}");
            return ExitCode::from(2);
        }
    };
    let latch = QuarantineState {
        reason: QuarantineReason::Restore,
        entered_at_ms: now_ms(),
        watermark_seq: None,
        observed_seq: None,
    };
    if let Err(error) = state_dir.write_quarantine(&latch) {
        eprintln!("ownrmm-cli: quarantine latch could not be written: {error}");
        return ExitCode::from(2);
    }
    println!("TM-53 quarantine armed in {}", state_dir.path().display());
    ExitCode::SUCCESS
}

/// `ownrmm-cli restore quarantine-db`
pub(crate) fn restore_quarantine_db() -> ExitCode {
    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    match restore_quarantine_db_blocking(&url, now_ms(), OUTPUT_PURGE_BATCH) {
        Ok(report) => {
            println!(
                "Restored database sanitized: sessions_voided={} ceremonies_voided={} setup_tokens_voided={} \
                 jobs_lost={} tenants_with_lost_jobs={} trust_changes_dropped={} \
                 signed_rules_disabled={} rollouts_paused={} terminals_ended={} \
                 uninstall_requests_quarantined={} device_policy_statements_cleared={} partitions_changed={} \
                 expired_output_rows_deleted={} expired_patch_evidence_rows_deleted={} stale_auth_rows_deleted={}",
                report.sessions_voided,
                report.ceremonies_voided,
                report.setup_tokens_voided,
                report.jobs_lost,
                report.tenants_with_lost_jobs,
                report.trust_changes_dropped,
                report.signed_rules_disabled,
                report.rollouts_paused,
                report.terminals_ended,
                report.uninstall_requests_quarantined,
                report.device_policy_statements_cleared,
                report.partitions_changed,
                report.expired_output_rows_deleted,
                report.expired_patch_evidence_rows_deleted,
                report.stale_auth_rows_deleted,
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ownrmm-cli: restore quarantine-db failed: {error}");
            ExitCode::from(2)
        }
    }
}

/// `ownrmm-cli restore revoke-device <TENANT_ID> <DEVICE_ID>`
pub(crate) fn restore_revoke_device(tenant: &str, device: &str) -> ExitCode {
    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let (Ok(tenant_id), Ok(device_id)) = (Id::parse(tenant), Id::parse(device)) else {
        eprintln!("ownrmm-cli: tenant_id and device_id must be valid UUIDs");
        return ExitCode::from(2);
    };
    match restore_revoke_device_blocking(&url, &tenant_id, &device_id, now_ms()) {
        Ok(HostDeviceRevoke::Revoked { jobs_revoked }) => {
            println!("Revoked device {device_id} in tenant {tenant_id} (jobs_revoked={jobs_revoked})");
            ExitCode::SUCCESS
        }
        Ok(HostDeviceRevoke::AlreadyRevoked) => {
            println!("Device {device_id} in tenant {tenant_id} was already revoked");
            ExitCode::SUCCESS
        }
        Ok(HostDeviceRevoke::NotFound) => {
            eprintln!("ownrmm-cli: tenant or device not found; nothing was changed");
            ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("ownrmm-cli: restore revoke-device failed: {error}");
            ExitCode::from(2)
        }
    }
}

/// `ownrmm-cli restore disable-operator <EMAIL>`
pub(crate) fn restore_disable_operator(email: &str) -> ExitCode {
    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    match restore_disable_operator_blocking(&url, email, now_ms()) {
        Ok(HostOperatorDisable::Disabled { operator, sessions_ended }) => {
            println!("Disabled operator {operator} (sessions_ended={sessions_ended})");
            ExitCode::SUCCESS
        }
        Ok(HostOperatorDisable::AlreadyDisabled { operator }) => {
            println!("Operator {operator} was already disabled");
            ExitCode::SUCCESS
        }
        Ok(HostOperatorDisable::NotFound) => {
            eprintln!("ownrmm-cli: no operator has that address; nothing was changed");
            ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("ownrmm-cli: restore disable-operator failed: {error}");
            ExitCode::from(2)
        }
    }
}

/// `ownrmm-cli restore checklist` (`MT-322`, `threat-model.md` §6 item 12).
pub(crate) fn restore_checklist(args: &[&str]) -> ExitCode {
    if !args.is_empty() {
        eprintln!("usage: ownrmm-cli restore checklist");
        return ExitCode::from(2);
    }
    print!("{RESTORE_RECONCILIATION_CHECKLIST}");
    ExitCode::SUCCESS
}

fn print_blockers(readiness: &RestoreReadinessReport) {
    let (text, intact) = render(&readiness.audit.reports);
    if !intact {
        eprint!("{text}");
    }
    for mismatch in &readiness.audit.mismatches {
        eprintln!("BLOCKED  anchor: {}", describe_mismatch(mismatch));
    }
    if let Some(freshness) = readiness.anchor_freshness {
        eprintln!("BLOCKED  anchor_freshness: {freshness}");
    }
    for failure in &readiness.sealed.failures {
        let kind = if failure.missing_key { "missing_key_version" } else { "decrypt_failed" };
        eprintln!(
            "BLOCKED  sealing: column={} row={} key_version={} reason={kind}",
            failure.column, failure.row_id, failure.key_version
        );
    }
    if readiness.active_sessions > 0 {
        eprintln!(
            "BLOCKED  active_sessions={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.active_sessions
        );
    }
    if readiness.open_ceremonies > 0 {
        eprintln!(
            "BLOCKED  open_ceremonies={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.open_ceremonies
        );
    }
    if readiness.live_setup_tokens > 0 {
        eprintln!(
            "BLOCKED  live_setup_tokens={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.live_setup_tokens
        );
    }
    if readiness.unfinished_jobs > 0 {
        eprintln!(
            "BLOCKED  unfinished_jobs={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.unfinished_jobs
        );
    }
    if readiness.sealed_job_secrets > 0 {
        eprintln!(
            "BLOCKED  sealed_job_secrets={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.sealed_job_secrets
        );
    }
    if readiness.waiting_trust_changes > 0 {
        eprintln!(
            "BLOCKED  waiting_trust_changes={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.waiting_trust_changes
        );
    }
    if readiness.enabled_signed_rules > 0 {
        eprintln!(
            "BLOCKED  enabled_signed_rules={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.enabled_signed_rules
        );
    }
    if readiness.running_rollouts > 0 {
        eprintln!(
            "BLOCKED  running_rollouts={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.running_rollouts
        );
    }
    if readiness.open_terminals > 0 {
        eprintln!(
            "BLOCKED  open_terminals={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.open_terminals
        );
    }
    if readiness.pending_uninstall_requests > 0 {
        eprintln!(
            "BLOCKED  pending_uninstall_requests={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.pending_uninstall_requests
        );
    }
    if readiness.device_policy_statements > 0 {
        eprintln!(
            "BLOCKED  device_policy_statements={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.device_policy_statements
        );
    }
}

/// `ownrmm-cli restore release --state-dir <DIR> --confirm-withdrawals-reconciled [--anchor <FILE> [--max-anchor-age-secs <N>]]`
pub(crate) fn restore_release(args: &[&str]) -> ExitCode {
    let mut state_dir_arg: Option<&str> = None;
    let mut anchor_arg: Option<&str> = None;
    let mut max_anchor_age_secs: Option<u64> = None;
    let mut confirmed = false;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--confirm-withdrawals-reconciled" if !confirmed => {
                confirmed = true;
                i += 1;
            }
            "--state-dir" if state_dir_arg.is_none() => {
                let Some(&val) = args.get(i + 1) else {
                    eprintln!("ownrmm-cli: --state-dir requires a path");
                    return ExitCode::from(2);
                };
                state_dir_arg = Some(val);
                i += 2;
            }
            "--anchor" if anchor_arg.is_none() => {
                let Some(&val) = args.get(i + 1) else {
                    eprintln!("ownrmm-cli: --anchor requires a path");
                    return ExitCode::from(2);
                };
                anchor_arg = Some(val);
                i += 2;
            }
            "--max-anchor-age-secs" if max_anchor_age_secs.is_none() => {
                let Some(&val) = args.get(i + 1) else {
                    eprintln!("ownrmm-cli: --max-anchor-age-secs requires a value");
                    return ExitCode::from(2);
                };
                match parse_max_anchor_age_secs(val) {
                    Ok(secs) => max_anchor_age_secs = Some(secs),
                    Err(code) => return code,
                }
                i += 2;
            }
            other => {
                eprintln!("ownrmm-cli: unknown or repeated restore release option: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let Some(dir) = state_dir_arg else {
        eprintln!(
            "usage: ownrmm-cli restore release --state-dir <ABS_DIR> --confirm-withdrawals-reconciled \
             [--anchor <FILE> [--max-anchor-age-secs <N>]]"
        );
        return ExitCode::from(2);
    };
    if max_anchor_age_secs.is_some() && anchor_arg.is_none() {
        eprintln!("ownrmm-cli: --max-anchor-age-secs requires --anchor");
        return ExitCode::from(2);
    }
    if !confirmed {
        eprint!("{RESTORE_RECONCILIATION_CHECKLIST}");
        eprintln!(
            "ownrmm-cli: refusing to release TM-53 quarantine without --confirm-withdrawals-reconciled \
             (apply post-backup revocations and disables from the change record first)"
        );
        return ExitCode::from(2);
    }

    let state_dir = match StateDir::new(PathBuf::from(dir)) {
        Ok(dir) => dir,
        Err(error) => {
            eprintln!("ownrmm-cli: {error}");
            return ExitCode::from(2);
        }
    };
    if !state_dir.path().is_dir() {
        eprintln!("ownrmm-cli: state directory does not exist or is not a directory: {}", state_dir.path().display());
        return ExitCode::from(2);
    }
    if !state_dir.has_quarantine_file() {
        eprintln!("ownrmm-cli: no quarantine.json latch found in {} (nothing to release)", state_dir.path().display());
        return ExitCode::from(2);
    }
    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let keys = match parse_sealing_keys_env() {
        Ok(keys) => keys,
        Err(code) => return code,
    };
    let anchor = match anchor_arg {
        Some(path) => match AuditAnchor::read_file(Path::new(path)) {
            Ok(anchor) => Some(anchor),
            Err(error) => {
                eprintln!("ownrmm-cli: the anchor file could not be read: {error}");
                return ExitCode::from(2);
            }
        },
        None => {
            eprintln!(
                "WARNING: releasing TM-53 quarantine without --anchor (TM-33 off-host audit anchor check skipped)"
            );
            None
        }
    };

    let release_now_ms = now_ms();
    match release_restore_quarantine_with_age_blocking(
        &url,
        &keys,
        anchor.as_ref(),
        max_anchor_age_secs,
        release_now_ms,
    ) {
        Ok(RestoreReleaseResult::Blocked(readiness)) => {
            print_blockers(&readiness);
            eprint!("{RESTORE_RECONCILIATION_CHECKLIST}");
            eprintln!("ownrmm-cli: TM-53 quarantine remains armed");
            ExitCode::from(1)
        }
        Ok(RestoreReleaseResult::Released { platform_head, readiness }) => {
            if let Err(error) = state_dir.write_watermark(AuditWatermark::from_head(platform_head)) {
                eprintln!("ownrmm-cli: audit-watermark.json could not be updated: {error}");
                return ExitCode::from(2);
            }
            if let Err(error) = state_dir.remove_quarantine() {
                eprintln!("ownrmm-cli: quarantine.json could not be removed: {error}");
                return ExitCode::from(2);
            }
            print!("{RESTORE_RECONCILIATION_CHECKLIST}");
            let anchor_age_note = anchor.as_ref().map_or_else(String::new, |a| {
                format!(" anchor_age_secs={}", release_now_ms.saturating_sub(a.captured_at_ms) / 1_000)
            });
            println!(
                "TM-53 quarantine released: chains={} sealed_rows={} watermark_seq={} head={}{anchor_age_note}",
                readiness.audit.reports.len(),
                readiness.sealed.total_checked(),
                platform_head.seq,
                hex_encode(&platform_head.hash),
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ownrmm-cli: restore release failed: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_url_parser_handles_credentials_ipv6_ssl_and_redacts_password_in_debug() {
        let env = parse_pg_url("postgres://ownrmm_migration:p%40ss%3A1@127.0.0.1:5432/ownrmm?sslmode=verify-full")
            .expect("url");
        assert_eq!(
            env,
            PgEnv {
                host: Some("127.0.0.1".to_owned()),
                port: Some("5432".to_owned()),
                user: Some("ownrmm_migration".to_owned()),
                password: Some("p@ss:1".to_owned()),
                database: Some("ownrmm".to_owned()),
                sslmode: Some("verify-full".to_owned()),
                sslrootcert: None,
                sslcert: None,
                sslkey: None,
            }
        );
        let dbg = format!("{env:?}");
        assert!(!dbg.contains("p@ss:1"), "password leaked in Debug: {dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");

        let v6 = parse_pg_url("postgresql://user@[::1]:5433/db").expect("v6");
        assert_eq!(v6.host.as_deref(), Some("::1"));
        assert_eq!(v6.port.as_deref(), Some("5433"));
        assert_eq!(v6.user.as_deref(), Some("user"));
        assert_eq!(v6.password, None);
        assert_eq!(v6.database.as_deref(), Some("db"));

        let sock = parse_pg_url("postgres:///ownrmm?host=%2Ftmp").expect("sock");
        assert_eq!(sock.host.as_deref(), Some("/tmp"));
        assert_eq!(sock.database.as_deref(), Some("ownrmm"));

        assert!(parse_pg_url("http://localhost/ownrmm").is_err());
        assert!(parse_pg_url("postgres://localhost:notaport/ownrmm").is_err());
        assert!(parse_pg_url("postgres://[]:5432/ownrmm").is_err());
        assert!(parse_pg_url("postgres://[::1]:notaport/ownrmm").is_err());
        assert!(parse_pg_url("postgres:///ownrmm?port=abc").is_err());
    }

    #[test]
    fn mt_320_mt_321_canonical_positive_u64_and_expected_sha256_file_reader() {
        assert_eq!(parse_canonical_positive_u64("1"), Some(1));
        assert_eq!(parse_canonical_positive_u64("129600"), Some(129_600));
        assert_eq!(parse_canonical_positive_u64("0"), None);
        assert_eq!(parse_canonical_positive_u64("01"), None);
        assert_eq!(parse_canonical_positive_u64("+1"), None);
        assert_eq!(parse_canonical_positive_u64("-1"), None);
        assert_eq!(parse_canonical_positive_u64(" 1"), None);
        assert_eq!(parse_canonical_positive_u64(""), None);

        let work = std::env::temp_dir().join(format!("ownrmm-cli-sha-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).expect("work dir");

        let good_hex = "ab".repeat(32);
        let good_path = work.join("good.sha256");
        fs::write(&good_path, format!("{good_hex}\n")).expect("write good");
        let parsed = read_expected_sha256_file(&good_path).expect("parse good");
        assert_eq!(*parsed, [0xab; 32]);

        let crlf_path = work.join("crlf.sha256");
        fs::write(&crlf_path, format!("{good_hex}\r\n")).expect("write crlf");
        assert_eq!(*read_expected_sha256_file(&crlf_path).expect("parse crlf"), [0xab; 32]);

        let upper_path = work.join("upper.sha256");
        fs::write(&upper_path, format!("{}\n", "AB".repeat(32))).expect("write upper");
        assert!(read_expected_sha256_file(&upper_path).is_err());

        let short_path = work.join("short.sha256");
        fs::write(&short_path, "abcd\n").expect("write short");
        assert!(read_expected_sha256_file(&short_path).is_err());

        let big_path = work.join("big.sha256");
        fs::write(&big_path, vec![b'a'; 300]).expect("write big");
        assert!(read_expected_sha256_file(&big_path).is_err());

        assert!(read_expected_sha256_file(&work).is_err(), "directory must be rejected");
        assert!(read_expected_sha256_file(&work.join("missing.sha256")).is_err());

        #[cfg(unix)]
        {
            let link_path = work.join("link.sha256");
            std::os::unix::fs::symlink(&good_path, &link_path).expect("symlink");
            assert!(read_expected_sha256_file(&link_path).is_err(), "symlink must be rejected");
        }

        let _ = fs::remove_dir_all(&work);
    }
}
