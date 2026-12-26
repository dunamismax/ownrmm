//! Backup snapshot, sealing-key verification, and TM-53 isolated restore commands for `ownrmm-cli`
//! (`P1.9b`: TM-33, TM-34, TM-53, PR-148, Q-48, Q-56).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use ownrmm_db::credentials::SealingKeys;
use ownrmm_db::cross_tenant::OUTPUT_PURGE_BATCH;
use ownrmm_db::maintenance::{
    AnchorCheckMode, AnchorMismatch, ChainReport, HostDeviceRevoke, HostOperatorDisable, RestoreReadinessReport,
    RestoreReleaseResult, release_restore_quarantine_blocking, restore_disable_operator_blocking,
    restore_quarantine_db_blocking, restore_revoke_device_blocking, verify_audit_chains_against_anchor_blocking,
    verify_audit_chains_at_snapshot_blocking, verify_audit_chains_blocking, verify_sealed_columns_blocking,
    with_snapshot_blocking,
};
use ownrmm_db::recovery::{AuditAnchor, AuditWatermark, QuarantineReason, QuarantineState, StateDir};
use ownrmm_proto::audit::AuditChain;
use ownrmm_proto::encoding::{Id, hex_encode};

use crate::{SEALING_KEYS_VARIABLE, URL_VARIABLE, render};

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

fn env_required(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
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

/// `ownrmm-cli audit verify [--snapshot <ID>] [--anchor <FILE>] [--anchor-prefix <FILE>] [--write-anchor <FILE>]`
pub(crate) fn audit_verify_args(args: &[&str]) -> ExitCode {
    let mut snapshot: Option<&str> = None;
    let mut anchor_exact: Option<&str> = None;
    let mut anchor_prefix: Option<&str> = None;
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
        match verify_audit_chains_against_anchor_blocking(&url, &anchor, mode) {
            Ok(verified) => {
                let (text, intact) = render(&verified.reports);
                print!("{text}");
                for mismatch in &verified.mismatches {
                    eprintln!("ANCHOR MISMATCH  {}", describe_mismatch(mismatch));
                }
                if !intact || !verified.mismatches.is_empty() {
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

/// `ownrmm-cli sealing verify`: verifies every non-null sealed column opens with `OWNRMM_SEALING_KEYS`
/// without printing any plaintext secret or key material (Q-48, R-13, TM-34).
pub(crate) fn sealing_verify() -> ExitCode {
    let Some(url) = env_required(URL_VARIABLE) else {
        eprintln!("ownrmm-cli: {URL_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let Some(keys_raw) = env_required(SEALING_KEYS_VARIABLE) else {
        eprintln!("ownrmm-cli: {SEALING_KEYS_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let Ok(keys) = SealingKeys::parse(&keys_raw) else {
        eprintln!("ownrmm-cli: {SEALING_KEYS_VARIABLE} is not valid version:key entries");
        return ExitCode::from(2);
    };

    match verify_sealed_columns_blocking(&url, &keys) {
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
            println!("sealing verify: {} rows checked, {} failures", report.total_checked(), report.failures.len());
            if report.is_ok() { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        Err(error) => {
            eprintln!("ownrmm-cli: sealing verification failed: {error}");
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
                 signed_rules_disabled={} rollouts_paused={} terminals_ended={} partitions_changed={} expired_output_rows_deleted={}",
                report.sessions_voided,
                report.ceremonies_voided,
                report.setup_tokens_voided,
                report.jobs_lost,
                report.tenants_with_lost_jobs,
                report.trust_changes_dropped,
                report.signed_rules_disabled,
                report.rollouts_paused,
                report.terminals_ended,
                report.partitions_changed,
                report.expired_output_rows_deleted,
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

fn print_blockers(readiness: &RestoreReadinessReport) {
    let (text, intact) = render(&readiness.audit.reports);
    if !intact {
        eprint!("{text}");
    }
    for mismatch in &readiness.audit.mismatches {
        eprintln!("BLOCKED  anchor: {}", describe_mismatch(mismatch));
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
    if readiness.open_terminals > 0 {
        eprintln!(
            "BLOCKED  open_terminals={} (run `ownrmm-cli restore quarantine-db` first)",
            readiness.open_terminals
        );
    }
}

/// `ownrmm-cli restore release --state-dir <DIR> --confirm-withdrawals-reconciled [--anchor <FILE>]`
pub(crate) fn restore_release(args: &[&str]) -> ExitCode {
    let mut state_dir_arg: Option<&str> = None;
    let mut anchor_arg: Option<&str> = None;
    let mut confirmed = false;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--confirm-withdrawals-reconciled" => {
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
            other => {
                eprintln!("ownrmm-cli: unknown or repeated restore release option: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let Some(dir) = state_dir_arg else {
        eprintln!(
            "usage: ownrmm-cli restore release --state-dir <ABS_DIR> --confirm-withdrawals-reconciled [--anchor <FILE>]"
        );
        return ExitCode::from(2);
    };
    if !confirmed {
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
    let Some(keys_raw) = env_required(SEALING_KEYS_VARIABLE) else {
        eprintln!("ownrmm-cli: {SEALING_KEYS_VARIABLE} is not set");
        return ExitCode::from(2);
    };
    let Ok(keys) = SealingKeys::parse(&keys_raw) else {
        eprintln!("ownrmm-cli: {SEALING_KEYS_VARIABLE} is not valid version:key entries");
        return ExitCode::from(2);
    };
    let anchor = match anchor_arg {
        Some(path) => match AuditAnchor::read_file(Path::new(path)) {
            Ok(anchor) => Some(anchor),
            Err(error) => {
                eprintln!("ownrmm-cli: the anchor file could not be read: {error}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    match release_restore_quarantine_blocking(&url, &keys, anchor.as_ref(), now_ms()) {
        Ok(RestoreReleaseResult::Blocked(readiness)) => {
            print_blockers(&readiness);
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
            println!(
                "TM-53 quarantine released: chains={} sealed_rows={} watermark_seq={} head={}",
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
}
