//! Standalone protocol-faithful load generator and failure-detection verifier for `P6.1a`, `P6.1b`,
//! and `P6.1` (`D-23`, `D-25`, `TM-10`, `TM-11`, `TM-13`, `TM-15`, `TM-41`, `TM-47`, `TM-56`,
//! `PR-104`, `PR-118`, `PR-145`, `PR-149`, `PR-195`, `MT-23`, `MT-40`, `MT-84`, `MT-315`–`MT-317`,
//! `Q-15`, `Q-62`, `Q-63`, `Q-136`).
//!
//! Compiled solely as an example target (`cargo build --locked -p ownrmm-server --example load_generator`)
//! so zero load-testing code enters the production `ownrmm-server` binary.
//!
//! Key safety and fidelity guarantees:
//! - Targets loopback staging listeners by default (refuses non-loopback endpoints unless explicitly
//!   permitted with `--allow-non-loopback-staging`) and changes zero DNS or production configuration.
//! - Uses an isolated staging tenant (named `load-staging-*` unless explicitly overridden), reading
//!   proxy marks and operator credentials strictly from files or environment variables and never
//!   printing any secret to stdout, stderr, or report files.
//! - Speaks authentic `ownrmm.agent.v1`: Ed25519 device enrollment, RFC 6455 WebSocket upgrade with
//!   `Sec-WebSocket-Protocol: ownrmm.agent.v1`, Ed25519 challenge-response handshake (`challenge` ->
//!   `auth` -> `welcome`), `hello` (supporting modern peers, oldest `start-grant`-only peers, and
//!   feature-free `PR-149` peers), `heartbeat` -> `heartbeat.ack` latency tracking, canonical
//!   `inventory.v1` chunks, and full `job.offer` -> `job.ack` -> `job.start_request` ->
//!   `job.start_grant` -> `job.status` -> `job.output` -> `job.result` -> `job.result_ack` execution
//!   with per-job receipt and SHA-256 reconciliation against the server's persisted job records.
//! - Scrapes `/metrics` before, during, and after the run to record `ownrmm_stage_full_total` deltas,
//!   database pool utilization, queue depth/age, and agent connection budget peaks.
//! - Provides `--self-test` and live `--inject-omit-receipt`, `--inject-duplicate-receipt`, and
//!   `--inject-corrupt-hash` hooks to prove that missing, duplicated, or corrupted job receipts fail
//!   loudly with a nonzero exit code and exact offending job IDs.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit as _, Mac as _};
use ownrmm_proto::api::{
    CreatedEnrollmentToken, CreatedJobs, CreatedScript, JobInfo, JobState, JobSummary, Page, SiteInfo, TenantInfo,
};
use ownrmm_proto::channel::{
    AgentFrame, AgentInfo, Auth, Challenge, Disk, Framed, Heartbeat, Hello, OsInfo, SUBPROTOCOL_V1, ServerFrame,
    Timezone, Welcome, decode_server_frame,
};
use ownrmm_proto::encoding::{Arch, Bytes, FixedBytes, Id, OsFamily, Sha256Hex, Version, b64_encode};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, build_enroll_request};
use ownrmm_proto::inventory::{
    ActivationStatus, BiosInfo, BitLockerConversionStatus, BitLockerLockStatus, BitLockerProtectionStatus,
    BitLockerVolume, CpuInfo, DirectoryJoin, DiskMediaType, FirmwareInfo, FirmwareKind, HardwareInventory,
    INVENTORY_FEATURE, InventorySectionData, InventoryTimeSource, JoinKind, LicenseChannel, MemoryInfo, Observed,
    OsActivation, OsDetail, OsInventory, PendingReboot, PhysicalDisk, SmartStatus, TpmInfo, TriState, VolumeInfo,
    split_section,
};
use ownrmm_proto::job::{
    AckReason, AgentJobState, JobAck, JobOffer, JobOutput, JobResult, JobStatus, START_GRANT_FEATURE, StartNonce,
    StartRequest, Stream,
};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use ownrmm_server::ws::compute_accept_key;
use serde::Serialize;
use serde_json::json;
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, watch};

type HmacSha1 = Hmac<Sha1>;

const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_WS_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
const JOB_OUTPUT_CHUNK_BYTES: usize = 16_384;
const JOB_OUTPUT_WINDOW_BYTES: u64 = 65_536;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------------------------------------
// CLI configuration
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CliConfig {
    self_test: bool,
    agent_url: Option<String>,
    operator_url: Option<String>,
    metrics_url: Option<String>,
    storm_agent_url: Option<String>,
    allow_non_loopback_staging: bool,
    agent_origin: String,
    operator_origin: String,
    agent_proxy_secret_file: Option<PathBuf>,
    operator_proxy_secret_file: Option<PathBuf>,
    operator_cookie_file: Option<PathBuf>,
    operator_email: Option<String>,
    operator_password_file: Option<PathBuf>,
    operator_totp_secret_file: Option<PathBuf>,
    tenant_id: Option<Id>,
    tenant_name: Option<String>,
    allow_any_tenant_name: bool,
    archive_tenant_on_exit: bool,
    agents: usize,
    oldest_peer_count: usize,
    no_feature_peer_count: usize,
    duration_secs: u64,
    client_ips: usize,
    enroll_client_ips: Option<usize>,
    heartbeat_interval_secs: u64,
    inventory_interval_secs: u64,
    job_interval_secs: u64,
    jobs_per_batch: usize,
    job_output_bytes: usize,
    churn_rate: f64,
    storm_at_secs: Option<u64>,
    storm_jitter_max_secs: u64,
    predicted_reconnect_bound_secs: f64,
    reconcile_timeout_secs: u64,
    verify_job_detail: bool,
    inject_omit_receipt: bool,
    inject_duplicate_receipt: bool,
    inject_corrupt_hash: bool,
    report_json: Option<PathBuf>,
    report_md: Option<PathBuf>,
}

fn usage() -> &'static str {
    "Usage: load_generator [OPTIONS]\n\
     \n\
     Modes:\n\
       --self-test                             Run offline reconciliation verifier self-tests and exit\n\
     \n\
     Target endpoints (staging loopback only unless --allow-non-loopback-staging):\n\
       --agent-url <ws://127.0.0.1:PORT>       Staging agent listener URL\n\
       --operator-url <http://127.0.0.1:PORT>  Staging operator listener URL\n\
       --metrics-url <http://127.0.0.1:PORT/metrics>  Optional loopback Prometheus /metrics URL\n\
       --storm-agent-url <ws://127.0.0.1:PORT> Optional second staging URL switched to at --storm-at-secs\n\
       --agent-origin <HOST>                   Expected OWNRMM_AGENT_ORIGIN (default: agent.staging.internal)\n\
       --operator-origin <ORIGIN>              Expected OWNRMM_OPERATOR_ORIGIN (default: http://127.0.0.1:4197)\n\
       --allow-non-loopback-staging            Permit non-loopback staging URLs (never use against prod)\n\
     \n\
     Staging auth & proxy marks (never pass secrets on argv; use files or env vars):\n\
       --agent-proxy-secret-file <PATH>        File holding agent proxy mark (or env OWNRMM_AGENT_PROXY_SECRET)\n\
       --operator-proxy-secret-file <PATH>     File holding operator proxy mark (or env OWNRMM_OPERATOR_PROXY_SECRET)\n\
       --operator-cookie-file <PATH>           Pre-authenticated session cookie file (or env OWNRMM_LOAD_OPERATOR_COOKIE)\n\
       --operator-email <EMAIL>                Operator email (or env OWNRMM_LOAD_OPERATOR_EMAIL)\n\
       --operator-password-file <PATH>         Operator password file (or env OWNRMM_LOAD_OPERATOR_PASSWORD)\n\
       --operator-totp-secret-file <PATH>      Operator base32 TOTP secret file (or env OWNRMM_LOAD_OPERATOR_TOTP_SECRET)\n\
       --tenant-id <UUID>                      Reuse an existing isolated staging tenant\n\
       --tenant-name <NAME>                    New staging tenant name (default: load-staging-<unix-secs>)\n\
       --allow-any-tenant-name                 Skip load-staging-* tenant-name safety guard\n\
       --archive-tenant-on-exit                Archive the staging tenant after reconciliation\n\
     \n\
     Workload & calibration parameters:\n\
       --agents <N>                            Simulated agents (default: 500; Q-136 configurable up to 10000)\n\
       --oldest-peer-count <M>                 Agents advertising only job.start-grant (default: 0)\n\
       --no-feature-peer-count <F>             Agents advertising empty features [] per PR-149 (default: 0)\n\
       --duration-secs <S>                     Active steady-load duration in seconds (default: 60)\n\
       --client-ips <K>                        Distinct simulated client IPs in x-ownrmm-client-address (default: 50)\n\
       --enroll-client-ips <E>                 Distinct IPs used during enrollment (default: max(K, ceil(N/25)))\n\
       --heartbeat-interval-secs <S>           Heartbeat cadence in seconds (default: 60)\n\
       --inventory-interval-secs <S>           Inventory cadence in seconds (default: 300; 0 disables)\n\
       --job-interval-secs <S>                 Job batch dispatch interval in seconds (default: 30; 0 disables)\n\
       --jobs-per-batch <B>                    Target devices per job batch (default: auto clamp(N/20, 1, 100))\n\
       --job-output-bytes <BYTES>              Bounded stdout bytes per job (default: 4096, max 262144)\n\
       --churn-rate <FLOAT>                    Fraction of agents cycling per minute (default: 0.0)\n\
       --storm-at-secs <T>                     Drop all agents simultaneously at T seconds\n\
       --storm-jitter-max-secs <S>             Upper bound for PR-104 reconnect jitter in seconds (default: 30)\n\
       --predicted-reconnect-bound-secs <S>    Pre-test predicted reconnect bound in seconds (default: 45)\n\
       --reconcile-timeout-secs <S>            Grace period after duration for in-flight jobs (default: 30)\n\
       --verify-job-detail                     Fetch GET .../jobs/{id} for every job (auto for <= 400 jobs)\n\
     \n\
     Synthetic failure-detection hooks (P6.1a):\n\
       --inject-omit-receipt                   Deliberately omit 1 receipt and verify nonzero exit\n\
       --inject-duplicate-receipt              Deliberately duplicate 1 receipt and verify nonzero exit\n\
       --inject-corrupt-hash                   Deliberately corrupt 1 expected output hash and verify nonzero exit\n\
     \n\
     Reports:\n\
       --report-json <PATH>                    Write machine-readable JSON report\n\
       --report-md <PATH>                      Write Markdown calibration/load report\n\
       -h, --help                              Show this help"
}

fn parse_u64_flag(flag: &str, raw: Option<String>, min: u64, max: u64) -> Result<u64, String> {
    let text = raw.ok_or_else(|| format!("{flag} requires an integer value"))?;
    let val: u64 = text.parse().map_err(|_| format!("{flag} must be an integer"))?;
    if !(min..=max).contains(&val) {
        return Err(format!("{flag} must be between {min} and {max}"));
    }
    Ok(val)
}

fn parse_usize_flag(flag: &str, raw: Option<String>, min: usize, max: usize) -> Result<usize, String> {
    let text = raw.ok_or_else(|| format!("{flag} requires an integer value"))?;
    let val: usize = text.parse().map_err(|_| format!("{flag} must be an integer"))?;
    if !(min..=max).contains(&val) {
        return Err(format!("{flag} must be between {min} and {max}"));
    }
    Ok(val)
}

fn parse_cli<I>(args: I) -> Result<Option<CliConfig>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut cfg = CliConfig {
        self_test: false,
        agent_url: None,
        operator_url: None,
        metrics_url: None,
        storm_agent_url: None,
        allow_non_loopback_staging: false,
        agent_origin: "agent.staging.internal".to_owned(),
        operator_origin: "http://127.0.0.1:4197".to_owned(),
        agent_proxy_secret_file: None,
        operator_proxy_secret_file: None,
        operator_cookie_file: None,
        operator_email: None,
        operator_password_file: None,
        operator_totp_secret_file: None,
        tenant_id: None,
        tenant_name: None,
        allow_any_tenant_name: false,
        archive_tenant_on_exit: false,
        agents: 500,
        oldest_peer_count: 0,
        no_feature_peer_count: 0,
        duration_secs: 60,
        client_ips: 50,
        enroll_client_ips: None,
        heartbeat_interval_secs: 60,
        inventory_interval_secs: 300,
        job_interval_secs: 30,
        jobs_per_batch: 0,
        job_output_bytes: 4_096,
        churn_rate: 0.0,
        storm_at_secs: None,
        storm_jitter_max_secs: 30,
        predicted_reconnect_bound_secs: 45.0,
        reconcile_timeout_secs: 30,
        verify_job_detail: false,
        inject_omit_receipt: false,
        inject_duplicate_receipt: false,
        inject_corrupt_hash: false,
        report_json: None,
        report_md: None,
    };

    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "-h" | "--help" => return Ok(None),
            "--self-test" => cfg.self_test = true,
            "--agent-url" => {
                cfg.agent_url = Some(iter.next().ok_or_else(|| "--agent-url requires a URL".to_owned())?);
            }
            "--operator-url" => {
                cfg.operator_url = Some(iter.next().ok_or_else(|| "--operator-url requires a URL".to_owned())?);
            }
            "--metrics-url" => {
                cfg.metrics_url = Some(iter.next().ok_or_else(|| "--metrics-url requires a URL".to_owned())?);
            }
            "--storm-agent-url" => {
                cfg.storm_agent_url = Some(iter.next().ok_or_else(|| "--storm-agent-url requires a URL".to_owned())?);
            }
            "--allow-non-loopback-staging" => cfg.allow_non_loopback_staging = true,
            "--agent-origin" => {
                cfg.agent_origin =
                    iter.next().ok_or_else(|| "--agent-origin requires a hostname".to_owned())?.to_ascii_lowercase();
            }
            "--operator-origin" => {
                cfg.operator_origin = iter.next().ok_or_else(|| "--operator-origin requires an origin".to_owned())?;
            }
            "--agent-proxy-secret-file" => {
                cfg.agent_proxy_secret_file = Some(PathBuf::from(
                    iter.next().ok_or_else(|| "--agent-proxy-secret-file requires a path".to_owned())?,
                ));
            }
            "--operator-proxy-secret-file" => {
                cfg.operator_proxy_secret_file = Some(PathBuf::from(
                    iter.next().ok_or_else(|| "--operator-proxy-secret-file requires a path".to_owned())?,
                ));
            }
            "--operator-cookie-file" => {
                cfg.operator_cookie_file = Some(PathBuf::from(
                    iter.next().ok_or_else(|| "--operator-cookie-file requires a path".to_owned())?,
                ));
            }
            "--operator-email" => {
                cfg.operator_email = Some(iter.next().ok_or_else(|| "--operator-email requires an email".to_owned())?);
            }
            "--operator-password-file" => {
                cfg.operator_password_file = Some(PathBuf::from(
                    iter.next().ok_or_else(|| "--operator-password-file requires a path".to_owned())?,
                ));
            }
            "--operator-totp-secret-file" => {
                cfg.operator_totp_secret_file = Some(PathBuf::from(
                    iter.next().ok_or_else(|| "--operator-totp-secret-file requires a path".to_owned())?,
                ));
            }
            "--tenant-id" => {
                let raw = iter.next().ok_or_else(|| "--tenant-id requires a UUID".to_owned())?;
                cfg.tenant_id = Some(Id::parse(raw.trim()).map_err(|_| "--tenant-id must be a canonical UUID")?);
            }
            "--tenant-name" => {
                cfg.tenant_name = Some(iter.next().ok_or_else(|| "--tenant-name requires a name".to_owned())?);
            }
            "--allow-any-tenant-name" => cfg.allow_any_tenant_name = true,
            "--archive-tenant-on-exit" => cfg.archive_tenant_on_exit = true,
            "--agents" => cfg.agents = parse_usize_flag("--agents", iter.next(), 1, 10_000)?,
            "--oldest-peer-count" => {
                cfg.oldest_peer_count = parse_usize_flag("--oldest-peer-count", iter.next(), 0, 10_000)?;
            }
            "--no-feature-peer-count" => {
                cfg.no_feature_peer_count = parse_usize_flag("--no-feature-peer-count", iter.next(), 0, 10_000)?;
            }
            "--duration-secs" => cfg.duration_secs = parse_u64_flag("--duration-secs", iter.next(), 1, 86_400)?,
            "--client-ips" => cfg.client_ips = parse_usize_flag("--client-ips", iter.next(), 1, 65_536)?,
            "--enroll-client-ips" => {
                cfg.enroll_client_ips = Some(parse_usize_flag("--enroll-client-ips", iter.next(), 1, 65_536)?);
            }
            "--heartbeat-interval-secs" => {
                cfg.heartbeat_interval_secs = parse_u64_flag("--heartbeat-interval-secs", iter.next(), 1, 300)?;
            }
            "--inventory-interval-secs" => {
                cfg.inventory_interval_secs = parse_u64_flag("--inventory-interval-secs", iter.next(), 0, 86_400)?;
            }
            "--job-interval-secs" => {
                cfg.job_interval_secs = parse_u64_flag("--job-interval-secs", iter.next(), 0, 86_400)?;
            }
            "--jobs-per-batch" => cfg.jobs_per_batch = parse_usize_flag("--jobs-per-batch", iter.next(), 0, 100)?,
            "--job-output-bytes" => {
                cfg.job_output_bytes = parse_usize_flag("--job-output-bytes", iter.next(), 1, 262_144)?;
            }
            "--churn-rate" => {
                let raw = iter.next().ok_or_else(|| "--churn-rate requires a float".to_owned())?;
                let val: f64 = raw.parse().map_err(|_| "--churn-rate must be a non-negative float".to_owned())?;
                if !val.is_finite() || !(0.0..=1.0).contains(&val) {
                    return Err("--churn-rate must be between 0.0 and 1.0".to_owned());
                }
                cfg.churn_rate = val;
            }
            "--storm-at-secs" => {
                cfg.storm_at_secs = Some(parse_u64_flag("--storm-at-secs", iter.next(), 1, 86_400)?);
            }
            "--storm-jitter-max-secs" => {
                cfg.storm_jitter_max_secs = parse_u64_flag("--storm-jitter-max-secs", iter.next(), 1, 300)?;
            }
            "--predicted-reconnect-bound-secs" => {
                let raw = iter.next().ok_or_else(|| "--predicted-reconnect-bound-secs requires seconds".to_owned())?;
                let val: f64 = raw.parse().map_err(|_| "--predicted-reconnect-bound-secs must be a positive number")?;
                if !val.is_finite() || val <= 0.0 {
                    return Err("--predicted-reconnect-bound-secs must be positive".to_owned());
                }
                cfg.predicted_reconnect_bound_secs = val;
            }
            "--reconcile-timeout-secs" => {
                cfg.reconcile_timeout_secs = parse_u64_flag("--reconcile-timeout-secs", iter.next(), 1, 600)?;
            }
            "--verify-job-detail" => cfg.verify_job_detail = true,
            "--inject-omit-receipt" => cfg.inject_omit_receipt = true,
            "--inject-duplicate-receipt" => cfg.inject_duplicate_receipt = true,
            "--inject-corrupt-hash" => cfg.inject_corrupt_hash = true,
            "--report-json" => {
                cfg.report_json =
                    Some(PathBuf::from(iter.next().ok_or_else(|| "--report-json requires a path".to_owned())?));
            }
            "--report-md" => {
                cfg.report_md =
                    Some(PathBuf::from(iter.next().ok_or_else(|| "--report-md requires a path".to_owned())?));
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }

    if cfg.oldest_peer_count.saturating_add(cfg.no_feature_peer_count) > cfg.agents {
        return Err("--oldest-peer-count + --no-feature-peer-count cannot exceed --agents".to_owned());
    }
    if let Some(storm_at) = cfg.storm_at_secs
        && storm_at >= cfg.duration_secs
    {
        return Err("--storm-at-secs must be strictly less than --duration-secs".to_owned());
    }
    Ok(Some(cfg))
}

// ---------------------------------------------------------------------------------------------------------
// Secret loading, URL parsing, RFC 6238 TOTP, and random helpers
// ---------------------------------------------------------------------------------------------------------

fn read_secret(file: Option<&Path>, env_name: &str, label: &str) -> Result<String, String> {
    let raw = if let Some(path) = file {
        fs::read_to_string(path).map_err(|e| format!("failed to read {label} file: {e}"))?
    } else if let Ok(val) = env::var(env_name) {
        val
    } else {
        return Err(format!("missing {label} (provide file flag or env {env_name})"));
    };
    let trimmed = raw.strip_suffix("\r\n").or_else(|| raw.strip_suffix('\n')).unwrap_or(&raw);
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("{label} must be non-empty without control characters"));
    }
    Ok(trimmed.to_owned())
}

fn read_optional_secret(file: Option<&Path>, env_name: &str, label: &str) -> Result<Option<String>, String> {
    if file.is_some() || env::var(env_name).is_ok_and(|v| !v.is_empty()) {
        read_secret(file, env_name, label).map(Some)
    } else {
        Ok(None)
    }
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    host: String,
    port: u16,
    path: String,
    addr: SocketAddr,
}

fn parse_endpoint(
    raw: &str,
    expected_schemes: &[&str],
    default_path: &str,
    allow_non_loopback: bool,
) -> Result<ParsedEndpoint, String> {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(format!("URL `{raw}` must include a scheme"));
    };
    if !expected_schemes.contains(&scheme) {
        return Err(format!("URL `{raw}` must use one of schemes: {}", expected_schemes.join(", ")));
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, default_path.to_owned()),
    };
    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err(format!("invalid IPv6 bracketed host in `{raw}`"));
        };
        let port = tail.strip_prefix(':').ok_or_else(|| format!("URL `{raw}` must specify a numeric port"))?;
        (ipv6.to_owned(), port)
    } else {
        let Some((h, p)) = authority.rsplit_once(':') else {
            return Err(format!("URL `{raw}` must specify host:port"));
        };
        (h.to_owned(), p)
    };
    let port: u16 = port_str.parse().map_err(|_| format!("invalid port in `{raw}`"))?;
    let ip: std::net::IpAddr = if host.eq_ignore_ascii_case("localhost") {
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        host.parse().map_err(|_| {
            format!("URL `{raw}` must use an IP literal or localhost (DNS resolution avoided for staging safety)")
        })?
    };
    if !allow_non_loopback && !ip.is_loopback() {
        return Err(format!(
            "refusing non-loopback target `{raw}` without --allow-non-loopback-staging (staging safety guard)"
        ));
    }
    Ok(ParsedEndpoint { host, port, path, addr: SocketAddr::new(ip, port) })
}

fn unix_ms() -> u64 {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn random_bytes_exact<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| format!("OS randomness failed: {e}"))?;
    Ok(out)
}

fn random_u64() -> Result<u64, String> {
    Ok(u64::from_le_bytes(random_bytes_exact::<8>()?))
}

fn new_random_id() -> Result<Id, String> {
    let mut bytes = random_bytes_exact::<16>()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Id::from_bytes(bytes))
}

fn decode_base32_rfc4648(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' || b == b' ' || b == b'-' {
            continue;
        }
        let val = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => u32::from(b.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u32::from(b - b'2' + 26),
            _ => return Err("invalid base32 character in TOTP secret".to_owned()),
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err("TOTP secret decoded to zero bytes".to_owned());
    }
    Ok(out)
}

fn totp_code_for_ms(base32_secret: &str, now_ms: u64) -> Result<String, String> {
    let key = decode_base32_rfc4648(base32_secret)?;
    let counter = (now_ms / 1_000) / 30;
    let mut mac = HmacSha1::new_from_slice(&key).map_err(|_| "invalid HMAC-SHA1 key".to_owned())?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let bin = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Ok(format!("{:06}", bin % 1_000_000))
}

/// Deterministic RFC 2544 benchmark-range IPv4 address (`198.18.0.1` .. `198.19.255.254`).
fn simulated_client_ip(index: usize, pool_size: usize) -> String {
    let slot = index % pool_size.max(1);
    let offset = u32::try_from(slot).unwrap_or(0) % 131_070;
    let base = u32::from(Ipv4Addr::new(198, 18, 0, 1));
    Ipv4Addr::from(base.saturating_add(offset)).to_string()
}

// ---------------------------------------------------------------------------------------------------------
// Minimal async HTTP/1.1 client (for operator API, enrollment, and loopback /metrics)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn all_headers(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }

    fn retry_after_secs(&self) -> Option<u64> {
        self.header("retry-after").and_then(|v| v.trim().parse::<u64>().ok())
    }
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("incomplete chunked transfer size line".to_owned());
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).map_err(|_| "non-UTF8 chunk size")?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16).map_err(|_| format!("invalid chunk size `{hex}`"))?;
        pos += rel_end + 2;
        if len == 0 {
            return Ok(out);
        }
        if pos + len + 2 > raw.len() {
            return Err("truncated chunked body".to_owned());
        }
        out.extend_from_slice(&raw[pos..pos + len]);
        pos += len + 2;
    }
    Err("missing zero-length terminating chunk".to_owned())
}

async fn http_request(
    addr: SocketAddr,
    host_header: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse, String> {
    let mut stream = tokio::time::timeout(HTTP_IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("TCP connect to {addr} timed out"))?
        .map_err(|e| format!("TCP connect to {addr} failed: {e}"))?;
    let _ = stream.set_nodelay(true);

    let mut req = format!("{method} {path} HTTP/1.1\r\nhost: {host_header}\r\nconnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(payload) = body {
        req.push_str(&format!("content-length: {}\r\n\r\n", payload.len()));
    } else {
        req.push_str("\r\n");
    }

    let mut wire = req.into_bytes();
    if let Some(payload) = body {
        wire.extend_from_slice(payload);
    }
    tokio::time::timeout(HTTP_IO_TIMEOUT, stream.write_all(&wire))
        .await
        .map_err(|_| "HTTP write timed out".to_owned())?
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    let mut buf = Vec::with_capacity(4_096);
    let mut tmp = [0u8; 8_192];
    loop {
        let n = tokio::time::timeout(HTTP_IO_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| "HTTP read timed out".to_owned())?
            .map_err(|e| format!("HTTP read failed: {e}"))?;
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_HTTP_RESPONSE_BYTES {
            return Err("HTTP response exceeded safety cap".to_owned());
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("HTTP response missing header terminator".to_owned());
    };
    let head_str = std::str::from_utf8(&buf[..head_end]).map_err(|_| "HTTP head is not UTF-8")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| "empty HTTP response".to_owned())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "malformed HTTP status line".to_owned())?
        .parse()
        .map_err(|_| "non-numeric HTTP status".to_owned())?;
    let mut parsed_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            parsed_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    let raw_body = &buf[head_end + 4..];
    let is_chunked =
        parsed_headers.iter().any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked { decode_chunked_body(raw_body)? } else { raw_body.to_vec() };
    Ok(HttpResponse { status, headers: parsed_headers, body })
}

// ---------------------------------------------------------------------------------------------------------
// Operator API client (with automatic 429 retry-after handling)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct OperatorClient {
    endpoint: ParsedEndpoint,
    proxy_secret: String,
    origin: String,
    client_ip: String,
    cookie: String,
}

impl OperatorClient {
    async fn sign_in(
        endpoint: ParsedEndpoint,
        proxy_secret: String,
        origin: String,
        email: &str,
        password: &str,
        totp_secret: &str,
    ) -> Result<Self, String> {
        let code = totp_code_for_ms(totp_secret, unix_ms())?;
        let payload = json!({
            "email": email,
            "password": password,
            "totp": code,
        })
        .to_string();
        let host_hdr = format!("{}:{}", endpoint.host, endpoint.port);
        let resp = http_request(
            endpoint.addr,
            &host_hdr,
            "POST",
            "/api/v1/session",
            &[
                ("x-ownrmm-proxy", &proxy_secret),
                ("x-ownrmm-client-address", "127.0.0.1"),
                ("origin", &origin),
                ("content-type", "application/json"),
            ],
            Some(payload.as_bytes()),
        )
        .await?;
        if resp.status != 200 {
            return Err(format!("operator sign-in failed with HTTP {}", resp.status));
        }
        let cookie = resp
            .all_headers("set-cookie")
            .into_iter()
            .filter_map(|v| v.split(';').next())
            .find(|pair| pair.contains("ownrmm_session="))
            .ok_or_else(|| "operator sign-in response missing session cookie".to_owned())?
            .to_owned();
        Ok(Self { endpoint, proxy_secret, origin, client_ip: "127.0.0.1".to_owned(), cookie })
    }

    fn from_cookie(endpoint: ParsedEndpoint, proxy_secret: String, origin: String, cookie: String) -> Self {
        let normalized = if cookie.contains('=') { cookie } else { format!("__Host-ownrmm_session={cookie}") };
        Self { endpoint, proxy_secret, origin, client_ip: "127.0.0.1".to_owned(), cookie: normalized }
    }

    async fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<HttpResponse, String> {
        let host_hdr = format!("{}:{}", self.endpoint.host, self.endpoint.port);
        let idempotent_retry =
            matches!(method, "GET" | "HEAD" | "PUT") || (method == "POST" && path.ends_with("/jobs"));
        let max_attempts = if idempotent_retry { 20 } else { 5 };
        for attempt in 0..max_attempts {
            let mut hdrs: Vec<(&str, &str)> = vec![
                ("x-ownrmm-proxy", &self.proxy_secret),
                ("x-ownrmm-client-address", &self.client_ip),
                ("cookie", &self.cookie),
            ];
            if method != "GET" && method != "HEAD" {
                hdrs.push(("origin", &self.origin));
            }
            if body.is_some() {
                hdrs.push(("content-type", "application/json"));
            }
            let resp = match http_request(self.endpoint.addr, &host_hdr, method, path, &hdrs, body).await {
                Ok(resp) => resp,
                Err(err) if idempotent_retry && attempt + 1 < max_attempts => {
                    let _ = err;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if resp.status == 429 && attempt + 1 < max_attempts {
                let wait_s = resp.retry_after_secs().unwrap_or(1).clamp(1, 60);
                tokio::time::sleep(Duration::from_secs(wait_s)).await;
                continue;
            }
            if resp.status == 503 && idempotent_retry && attempt + 1 < max_attempts {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            return Ok(resp);
        }
        Err(format!("operator request {method} {path} exhausted retries"))
    }
}

// ---------------------------------------------------------------------------------------------------------
// Async RFC 6455 WebSocket client
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug)]
enum WsEvent {
    Text(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
    Eof,
}

#[derive(Debug)]
enum ConnectError {
    RateLimited { retry_after_s: u64 },
    Retryable,
}

#[derive(Debug)]
struct AgentWs {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
    mask_state: u64,
}

impl AgentWs {
    async fn connect(
        endpoint: &ParsedEndpoint,
        agent_origin: &str,
        proxy_secret: &str,
        client_ip: &str,
    ) -> Result<Self, ConnectError> {
        let mut stream = tokio::time::timeout(HTTP_IO_TIMEOUT, TcpStream::connect(endpoint.addr))
            .await
            .map_err(|_| ConnectError::Retryable)?
            .map_err(|_| ConnectError::Retryable)?;
        let _ = stream.set_nodelay(true);

        let key_bytes = random_bytes_exact::<16>().map_err(|_| ConnectError::Retryable)?;
        let ws_key = b64_encode(&key_bytes);
        // RFC 6455 Sec-WebSocket-Key expects standard base64 with `=` padding (24 chars for 16 bytes).
        let ws_key_std = to_std_base64(&key_bytes);
        let _ = ws_key;

        let path = if endpoint.path.is_empty() || endpoint.path == "/" { "/v1/agent/channel" } else { &endpoint.path };
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             host: {agent_origin}\r\n\
             x-ownrmm-proxy: {proxy_secret}\r\n\
             x-ownrmm-client-address: {client_ip}\r\n\
             connection: Upgrade\r\n\
             upgrade: websocket\r\n\
             sec-websocket-version: 13\r\n\
             sec-websocket-key: {ws_key_std}\r\n\
             sec-websocket-protocol: {SUBPROTOCOL_V1}\r\n\r\n"
        );
        tokio::time::timeout(HTTP_IO_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| ConnectError::Retryable)?
            .map_err(|_| ConnectError::Retryable)?;

        let mut head = Vec::with_capacity(1_024);
        let mut tmp = [0u8; 1_024];
        let head_end = loop {
            if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if head.len() > 16_384 {
                return Err(ConnectError::Retryable);
            }
            let n = tokio::time::timeout(HTTP_IO_TIMEOUT, stream.read(&mut tmp))
                .await
                .map_err(|_| ConnectError::Retryable)?
                .map_err(|_| ConnectError::Retryable)?;
            if n == 0 {
                return Err(ConnectError::Retryable);
            }
            head.extend_from_slice(&tmp[..n]);
        };

        let head_text = std::str::from_utf8(&head[..head_end - 4]).map_err(|_| ConnectError::Retryable)?;
        let mut lines = head_text.split("\r\n");
        let status_line = lines.next().ok_or(ConnectError::Retryable)?;
        let status: u16 =
            status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or(ConnectError::Retryable)?;

        let mut accept_hdr: Option<String> = None;
        let mut retry_after_s: Option<u64> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("sec-websocket-accept") {
                    accept_hdr = Some(v.trim().to_owned());
                } else if k.eq_ignore_ascii_case("retry-after") {
                    retry_after_s = v.trim().parse().ok();
                }
            }
        }

        if status == 429 {
            return Err(ConnectError::RateLimited { retry_after_s: retry_after_s.unwrap_or(60).clamp(1, 3_600) });
        }
        if status != 101 {
            return Err(ConnectError::Retryable);
        }
        let expected_accept = compute_accept_key(&ws_key_std);
        if accept_hdr.as_deref() != Some(expected_accept.as_str()) {
            return Err(ConnectError::Retryable);
        }

        let leftover = head[head_end..].to_vec();
        let mask_state = random_u64().unwrap_or(0x9e37_79b9_7f4a_7c15);
        Ok(Self { stream, buf: leftover, pos: 0, mask_state })
    }

    fn next_mask(&mut self) -> [u8; 4] {
        self.mask_state =
            self.mask_state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.mask_state >> 32) as u32).to_be_bytes()
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mask = self.next_mask();
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0f));
        if payload.len() <= 125 {
            frame.push(0x80 | u8::try_from(payload.len()).unwrap_or(0));
        } else if let Ok(len16) = u16::try_from(payload.len()) {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&len16.to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        tokio::time::timeout(HTTP_IO_TIMEOUT, self.stream.write_all(&frame))
            .await
            .map_err(|_| "WS frame write timed out".to_owned())?
            .map_err(|e| format!("WS frame write failed: {e}"))
    }

    async fn send_text(&mut self, payload: &[u8]) -> Result<(), String> {
        self.send_frame(0x1, payload).await
    }

    async fn send_pong(&mut self, payload: &[u8]) -> Result<(), String> {
        self.send_frame(0xA, payload).await
    }

    async fn send_close(&mut self, code: u16) {
        let _ = self.send_frame(0x8, &code.to_be_bytes()).await;
    }

    async fn ensure_bytes(&mut self, need: usize) -> Result<bool, String> {
        if self.buf.len() - self.pos >= need {
            return Ok(true);
        }
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut tmp = [0u8; 8_192];
        while self.buf.len() < need {
            let n = self.stream.read(&mut tmp).await.map_err(|e| format!("WS read failed: {e}"))?;
            if n == 0 {
                return Ok(false);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(true)
    }

    async fn read_event(&mut self) -> Result<WsEvent, String> {
        let mut fragmented: Option<Vec<u8>> = None;
        loop {
            if !self.ensure_bytes(2).await? {
                return Ok(WsEvent::Eof);
            }
            let b0 = self.buf[self.pos];
            let b1 = self.buf[self.pos + 1];
            self.pos += 2;
            let fin = (b0 & 0x80) != 0;
            let opcode = b0 & 0x0f;
            let masked = (b1 & 0x80) != 0;
            let len7 = b1 & 0x7f;

            let payload_len: usize = match len7 {
                0..=125 => usize::from(len7),
                126 => {
                    if !self.ensure_bytes(2).await? {
                        return Ok(WsEvent::Eof);
                    }
                    let len = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
                    self.pos += 2;
                    usize::from(len)
                }
                127 => {
                    if !self.ensure_bytes(8).await? {
                        return Ok(WsEvent::Eof);
                    }
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
                    self.pos += 8;
                    usize::try_from(u64::from_be_bytes(raw)).map_err(|_| "WS frame length overflow".to_owned())?
                }
                _ => return Err("invalid WS length byte".to_owned()),
            };

            if payload_len > MAX_WS_PAYLOAD_BYTES {
                return Err(format!("WS frame exceeded safety cap ({payload_len} bytes)"));
            }

            let mask_key = if masked {
                if !self.ensure_bytes(4).await? {
                    return Ok(WsEvent::Eof);
                }
                let mut m = [0u8; 4];
                m.copy_from_slice(&self.buf[self.pos..self.pos + 4]);
                self.pos += 4;
                Some(m)
            } else {
                None
            };

            if !self.ensure_bytes(payload_len).await? {
                return Ok(WsEvent::Eof);
            }
            let mut payload = self.buf[self.pos..self.pos + payload_len].to_vec();
            self.pos += payload_len;
            if let Some(m) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }

            match opcode {
                0x9 => return Ok(WsEvent::Ping(payload)),
                0xA => return Ok(WsEvent::Pong),
                0x8 => return Ok(WsEvent::Close),
                0x1 => {
                    if fin {
                        return Ok(WsEvent::Text(payload));
                    }
                    fragmented = Some(payload);
                }
                0x0 => {
                    let Some(acc) = fragmented.as_mut() else {
                        return Err("unexpected WS continuation frame".to_owned());
                    };
                    if acc.len() + payload.len() > MAX_WS_PAYLOAD_BYTES {
                        return Err("fragmented WS message exceeded cap".to_owned());
                    }
                    acc.extend_from_slice(&payload);
                    if fin {
                        return Ok(WsEvent::Text(fragmented.take().unwrap_or_default()));
                    }
                }
                other => return Err(format!("unsupported WS opcode 0x{other:x}")),
            }
        }
    }
}

fn to_std_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(char::from(TABLE[usize::from(b0 >> 2)]));
        out.push(char::from(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[usize::from(b2 & 0x3f)]));
        } else {
            out.push('=');
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------
// Prometheus /metrics scraper
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
struct MetricsSample {
    up: f64,
    database_up: f64,
    pool_active: f64,
    pool_idle: f64,
    pool_max: f64,
    agent_connections_active: f64,
    agent_connections_max: f64,
    agent_connection_budget_ratio: f64,
    stage_full_agent: u64,
    stage_full_operator: u64,
    job_queue_depth: f64,
    job_queue_oldest_age_seconds: f64,
    alert_delivery_queue_depth: f64,
}

fn parse_prometheus_text(body: &str) -> MetricsSample {
    let mut sample = MetricsSample::default();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val_str)) = trimmed.split_once(' ') else {
            continue;
        };
        let Ok(val) = val_str.trim().parse::<f64>() else {
            continue;
        };
        if !val.is_finite() {
            continue;
        }
        match key {
            "ownrmm_up" => sample.up = val,
            "ownrmm_database_up" => sample.database_up = val,
            "ownrmm_database_pool_connections{state=\"active\"}" => sample.pool_active = val,
            "ownrmm_database_pool_connections{state=\"idle\"}" => sample.pool_idle = val,
            "ownrmm_database_pool_connections{state=\"max\"}" => sample.pool_max = val,
            "ownrmm_agent_connections_active" => sample.agent_connections_active = val,
            "ownrmm_agent_connections_max" => sample.agent_connections_max = val,
            "ownrmm_agent_connection_budget_ratio" => sample.agent_connection_budget_ratio = val,
            "ownrmm_stage_full_total{listener=\"agent\"}" => sample.stage_full_agent = val.max(0.0) as u64,
            "ownrmm_stage_full_total{listener=\"operator\"}" => sample.stage_full_operator = val.max(0.0) as u64,
            "ownrmm_job_queue_depth" => sample.job_queue_depth = val,
            "ownrmm_job_queue_oldest_age_seconds" => sample.job_queue_oldest_age_seconds = val,
            "ownrmm_alert_delivery_queue_depth" => sample.alert_delivery_queue_depth = val,
            _ => {}
        }
    }
    sample
}

async fn scrape_metrics(endpoint: &ParsedEndpoint) -> Result<MetricsSample, String> {
    let host_hdr = format!("{}:{}", endpoint.host, endpoint.port);
    let path = if endpoint.path.is_empty() || endpoint.path == "/" { "/metrics" } else { &endpoint.path };
    let resp = http_request(endpoint.addr, &host_hdr, "GET", path, &[], None).await?;
    if resp.status != 200 {
        return Err(format!("metrics scrape returned HTTP {}", resp.status));
    }
    let text = std::str::from_utf8(&resp.body).map_err(|_| "metrics body is not UTF-8")?;
    Ok(parse_prometheus_text(text))
}

#[derive(Debug, Clone, Default, Serialize)]
struct MetricsSummary {
    scrapes_ok: usize,
    scrapes_failed: usize,
    stage_full_agent_before: u64,
    stage_full_agent_after: u64,
    stage_full_agent_delta: u64,
    stage_full_operator_before: u64,
    stage_full_operator_after: u64,
    stage_full_operator_delta: u64,
    peak_pool_active: f64,
    pool_max: f64,
    peak_agent_connections_active: f64,
    agent_connections_max: f64,
    peak_agent_connection_budget_ratio: f64,
    peak_job_queue_depth: f64,
    peak_job_queue_oldest_age_seconds: f64,
    peak_alert_delivery_queue_depth: f64,
    min_database_up: f64,
}

// ---------------------------------------------------------------------------------------------------------
// Pure deterministic receipt reconciliation verifier (`P6.1a`, `P6.1`)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct IssuedJobRecord {
    device_id: Id,
    issued_at: Instant,
}

#[derive(Debug, Clone, Default)]
struct AgentReceiptRecord {
    grant_count: u32,
    execution_count: u32,
    receipt_count: u32,
    expected_output_bytes: u64,
    expected_output_sha256: Option<String>,
    dispatch_to_complete_ms: Option<f64>,
}

#[derive(Debug, Clone)]
struct ServerJobSnapshot {
    device_id: Id,
    state: JobState,
    exit_code: Option<i64>,
    output_kept_bytes: u64,
    output_sha256: Option<String>,
    output_mismatch: bool,
    granted_present: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
struct ReconciliationSummary {
    issued_jobs: usize,
    granted_jobs: usize,
    executed_once_jobs: usize,
    completed_server_jobs: usize,
    hash_matched_jobs: usize,
    omitted_receipt_job_ids: Vec<String>,
    duplicated_receipt_job_ids: Vec<String>,
    hash_mismatch_job_ids: Vec<String>,
    ungranted_job_ids: Vec<String>,
    unexpected_receipt_job_ids: Vec<String>,
    passed: bool,
}

fn reconcile_receipts(
    issued: &BTreeMap<Id, IssuedJobRecord>,
    agent_receipts: &BTreeMap<Id, AgentReceiptRecord>,
    server_jobs: &BTreeMap<Id, ServerJobSnapshot>,
) -> ReconciliationSummary {
    let mut granted_jobs = 0usize;
    let mut executed_once_jobs = 0usize;
    let mut completed_server_jobs = 0usize;
    let mut hash_matched_jobs = 0usize;

    let mut omitted = Vec::new();
    let mut duplicated = Vec::new();
    let mut hash_mismatches = Vec::new();
    let mut ungranted = Vec::new();
    let mut unexpected = Vec::new();

    for (job_id, issued_rec) in issued {
        let id_str = job_id.as_str().to_owned();
        let agent = agent_receipts.get(job_id);
        let server = server_jobs.get(job_id);

        let receipt_count = agent.map_or(0, |a| a.receipt_count);
        let execution_count = agent.map_or(0, |a| a.execution_count);
        let grant_count = agent.map_or(0, |a| a.grant_count);

        if grant_count >= 1 && server.and_then(|s| s.granted_present).unwrap_or(true) {
            granted_jobs += 1;
        } else {
            ungranted.push(id_str.clone());
        }

        if execution_count == 1 {
            executed_once_jobs += 1;
        }

        let server_finished = server.is_some_and(|s| {
            s.device_id == issued_rec.device_id && s.state == JobState::Finished && s.exit_code == Some(0)
        });
        if server_finished {
            completed_server_jobs += 1;
        }

        if receipt_count == 0 || execution_count == 0 || !server_finished {
            omitted.push(id_str.clone());
        }

        if receipt_count > 1 || execution_count > 1 || grant_count > 1 {
            duplicated.push(id_str.clone());
        }

        let expected_hash = agent.and_then(|a| a.expected_output_sha256.as_deref());
        let expected_bytes = agent.map(|a| a.expected_output_bytes);
        let hash_ok = match (server, expected_hash, expected_bytes) {
            (Some(s), Some(exp_h), Some(exp_b)) => {
                !s.output_mismatch && s.output_kept_bytes == exp_b && s.output_sha256.as_deref() == Some(exp_h)
            }
            _ => false,
        };
        if hash_ok {
            hash_matched_jobs += 1;
        } else if receipt_count > 0 && server_finished {
            hash_mismatches.push(id_str);
        }
    }

    for job_id in agent_receipts.keys() {
        if !issued.contains_key(job_id) {
            unexpected.push(job_id.as_str().to_owned());
        }
    }

    let passed = omitted.is_empty()
        && duplicated.is_empty()
        && hash_mismatches.is_empty()
        && ungranted.is_empty()
        && unexpected.is_empty();

    ReconciliationSummary {
        issued_jobs: issued.len(),
        granted_jobs,
        executed_once_jobs,
        completed_server_jobs,
        hash_matched_jobs,
        omitted_receipt_job_ids: omitted,
        duplicated_receipt_job_ids: duplicated,
        hash_mismatch_job_ids: hash_mismatches,
        ungranted_job_ids: ungranted,
        unexpected_receipt_job_ids: unexpected,
        passed,
    }
}

fn run_offline_self_test() -> Result<(), String> {
    let mut issued = BTreeMap::new();
    let mut receipts = BTreeMap::new();
    let mut server = BTreeMap::new();

    let mut ids = Vec::new();
    for idx in 1u8..=10 {
        let jid = Id::from_bytes([idx; 16]);
        let did = Id::from_bytes([0xa0 + idx; 16]);
        let body = format!("self-test-output-{idx}");
        let sha = Sha256Hex::of(body.as_bytes()).to_string();
        issued.insert(jid.clone(), IssuedJobRecord { device_id: did.clone(), issued_at: Instant::now() });
        receipts.insert(
            jid.clone(),
            AgentReceiptRecord {
                grant_count: 1,
                execution_count: 1,
                receipt_count: 1,
                expected_output_bytes: body.len() as u64,
                expected_output_sha256: Some(sha.clone()),
                dispatch_to_complete_ms: Some(12.5),
            },
        );
        server.insert(
            jid.clone(),
            ServerJobSnapshot {
                device_id: did,
                state: JobState::Finished,
                exit_code: Some(0),
                output_kept_bytes: body.len() as u64,
                output_sha256: Some(sha),
                output_mismatch: false,
                granted_present: Some(true),
            },
        );
        ids.push(jid);
    }

    // 1. Clean 10-job ledger must pass.
    let clean = reconcile_receipts(&issued, &receipts, &server);
    if !clean.passed || clean.hash_matched_jobs != 10 {
        return Err(format!("self-test clean case unexpectedly failed: {clean:?}"));
    }

    // 2. Deliberately omitted receipt must fail and identify exact job ID.
    let target_omit = ids[2].clone();
    let mut omitted_receipts = receipts.clone();
    omitted_receipts.remove(&target_omit);
    let omit_res = reconcile_receipts(&issued, &omitted_receipts, &server);
    if omit_res.passed || omit_res.omitted_receipt_job_ids != [target_omit.as_str()] {
        return Err(format!("self-test omitted-receipt check failed: {omit_res:?}"));
    }

    // 3. Deliberately duplicated receipt must fail and identify exact job ID.
    let target_dup = ids[4].clone();
    let mut dup_receipts = receipts.clone();
    if let Some(entry) = dup_receipts.get_mut(&target_dup) {
        entry.receipt_count = 2;
    }
    let dup_res = reconcile_receipts(&issued, &dup_receipts, &server);
    if dup_res.passed || dup_res.duplicated_receipt_job_ids != [target_dup.as_str()] {
        return Err(format!("self-test duplicated-receipt check failed: {dup_res:?}"));
    }

    // 4. Deliberately corrupted output hash must fail and identify exact job ID.
    let target_hash = ids[7].clone();
    let mut bad_server = server.clone();
    if let Some(entry) = bad_server.get_mut(&target_hash) {
        entry.output_sha256 = Some("0".repeat(64));
    }
    let hash_res = reconcile_receipts(&issued, &receipts, &bad_server);
    if hash_res.passed || hash_res.hash_mismatch_job_ids != [target_hash.as_str()] {
        return Err(format!("self-test corrupt-hash check failed: {hash_res:?}"));
    }

    println!(
        "self-test PASS: clean(10/10), omitted({}), duplicated({}), corrupt_hash({}) all verified",
        target_omit.as_str(),
        target_dup.as_str(),
        target_hash.as_str()
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// Percentiles & report serialization
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
struct LatencyStats {
    count: usize,
    min_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

fn summarize_latencies(samples: &[f64]) -> LatencyStats {
    if samples.is_empty() {
        return LatencyStats::default();
    }
    let mut sorted: Vec<f64> = samples.iter().copied().filter(|v| v.is_finite() && *v >= 0.0).collect();
    sorted.sort_by(f64::total_cmp);
    if sorted.is_empty() {
        return LatencyStats::default();
    }
    let pick = |pct: f64| -> f64 {
        #[expect(clippy::cast_precision_loss, reason = "sample counts fit cleanly in f64")]
        let rank = ((pct / 100.0) * (sorted.len().saturating_sub(1) as f64)).round() as usize;
        sorted[rank.min(sorted.len() - 1)]
    };
    LatencyStats {
        count: sorted.len(),
        min_ms: sorted[0],
        p50_ms: pick(50.0),
        p95_ms: pick(95.0),
        p99_ms: pick(99.0),
        max_ms: sorted[sorted.len() - 1],
    }
}

#[derive(Debug, Clone, Serialize)]
struct StormSummary {
    triggered_at_secs: u64,
    target_agents: usize,
    reconnected_agents: usize,
    elapsed_secs: f64,
    predicted_bound_secs: f64,
    within_bound: bool,
    http_429_during_run: usize,
    transport_retries: usize,
}

#[derive(Debug, Clone, Serialize)]
struct LoadReport {
    started_at_unix_ms: u64,
    finished_at_unix_ms: u64,
    elapsed_secs: f64,
    tenant_id: String,
    tenant_name: String,
    agents_configured: usize,
    oldest_peer_count: usize,
    no_feature_peer_count: usize,
    agents_enrolled: usize,
    agents_connected_ever: usize,
    client_ips: usize,
    enroll_client_ips: usize,
    duration_secs: u64,
    heartbeat_interval_secs: u64,
    inventory_interval_secs: u64,
    job_interval_secs: u64,
    job_output_bytes: usize,
    churn_rate: f64,
    churn_reconnects: usize,
    heartbeats_sent: usize,
    heartbeat_acks: usize,
    heartbeat_latency_ms: LatencyStats,
    inventory_chunks_sent: usize,
    inventory_acks: usize,
    job_dispatch_to_complete_ms: LatencyStats,
    protocol_error_frames: usize,
    http_429_total: usize,
    reconciliation: ReconciliationSummary,
    storm: Option<StormSummary>,
    metrics: Option<MetricsSummary>,
    injected_faults: Vec<String>,
    failure_reasons: Vec<String>,
    passed: bool,
}

fn render_markdown_report(r: &LoadReport) -> String {
    let mut md = String::new();
    md.push_str("# OwnRMM Load & Calibration Run Report\n\n");
    md.push_str(&format!("- **Verdict:** {}\n", if r.passed { "PASS" } else { "FAIL" }));
    md.push_str(&format!(
        "- **Elapsed:** `{:.2} s` (configured steady window `{} s`)\n",
        r.elapsed_secs, r.duration_secs
    ));
    md.push_str(&format!(
        "- **Agents:** `{}` configured (`{}` modern, `{}` oldest-job-peer, `{}` no-feature-peer), `{}` enrolled, `{}` connected\n",
        r.agents_configured,
        r.agents_configured.saturating_sub(r.oldest_peer_count + r.no_feature_peer_count),
        r.oldest_peer_count,
        r.no_feature_peer_count,
        r.agents_enrolled,
        r.agents_connected_ever
    ));
    md.push_str(&format!(
        "- **Client IP distribution:** `{}` channel IPs (`{}` enrollment IPs)\n",
        r.client_ips, r.enroll_client_ips
    ));
    md.push_str(&format!(
        "- **Workload:** heartbeat `{}` s, inventory `{}` s, jobs every `{}` s (`{}` B output), churn `{:.3}`/min\n",
        r.heartbeat_interval_secs, r.inventory_interval_secs, r.job_interval_secs, r.job_output_bytes, r.churn_rate
    ));
    if !r.injected_faults.is_empty() {
        md.push_str(&format!("- **Injected synthetic faults:** `{}`\n", r.injected_faults.join(", ")));
    }
    md.push('\n');

    md.push_str("## Latency & Protocol Metrics\n\n");
    md.push_str("| Metric | Count | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |\n");
    md.push_str("| --- | ---: | ---: | ---: | ---: | ---: |\n");
    md.push_str(&format!(
        "| Heartbeat RTT (`heartbeat` -> `heartbeat.ack`) | {} | {:.2} | {:.2} | {:.2} | {:.2} |\n",
        r.heartbeat_latency_ms.count,
        r.heartbeat_latency_ms.p50_ms,
        r.heartbeat_latency_ms.p95_ms,
        r.heartbeat_latency_ms.p99_ms,
        r.heartbeat_latency_ms.max_ms
    ));
    md.push_str(&format!(
        "| Job dispatch -> `job.result_ack` | {} | {:.2} | {:.2} | {:.2} | {:.2} |\n\n",
        r.job_dispatch_to_complete_ms.count,
        r.job_dispatch_to_complete_ms.p50_ms,
        r.job_dispatch_to_complete_ms.p95_ms,
        r.job_dispatch_to_complete_ms.p99_ms,
        r.job_dispatch_to_complete_ms.max_ms
    ));

    md.push_str("## Job Receipt Reconciliation\n\n");
    md.push_str("| Check | Value |\n| --- | ---: |\n");
    md.push_str(&format!("| Issued jobs | {} |\n", r.reconciliation.issued_jobs));
    md.push_str(&format!("| Granted jobs | {} |\n", r.reconciliation.granted_jobs));
    md.push_str(&format!("| Executed exactly once | {} |\n", r.reconciliation.executed_once_jobs));
    md.push_str(&format!(
        "| Completed on server (`finished`, exit `0`) | {} |\n",
        r.reconciliation.completed_server_jobs
    ));
    md.push_str(&format!("| SHA-256 output hash matched | {} |\n", r.reconciliation.hash_matched_jobs));
    md.push_str(&format!("| Omitted receipts | {} |\n", r.reconciliation.omitted_receipt_job_ids.len()));
    md.push_str(&format!("| Duplicated receipts | {} |\n", r.reconciliation.duplicated_receipt_job_ids.len()));
    md.push_str(&format!("| Hash mismatches | {} |\n", r.reconciliation.hash_mismatch_job_ids.len()));
    md.push_str(&format!("| Protocol error frames | {} |\n", r.protocol_error_frames));
    md.push_str(&format!("| HTTP 429 responses | {} |\n\n", r.http_429_total));

    if let Some(storm) = &r.storm {
        md.push_str("## Reconnect Storm\n\n");
        md.push_str(&format!(
            "- Triggered at `{} s`: `{}/{}` agents reconnected in **`{:.2} s`** (predicted bound `<= {:.2} s`, within bound: `{}`)\n\n",
            storm.triggered_at_secs,
            storm.reconnected_agents,
            storm.target_agents,
            storm.elapsed_secs,
            storm.predicted_bound_secs,
            storm.within_bound
        ));
    }

    if let Some(m) = &r.metrics {
        md.push_str("## Server `/metrics` Summary\n\n");
        md.push_str("| Metric | Value |\n| --- | ---: |\n");
        md.push_str(&format!(
            "| `ownrmm_stage_full_total{{listener=\"agent\"}}` delta | {} |\n",
            m.stage_full_agent_delta
        ));
        md.push_str(&format!(
            "| `ownrmm_stage_full_total{{listener=\"operator\"}}` delta | {} |\n",
            m.stage_full_operator_delta
        ));
        md.push_str(&format!(
            "| Peak `ownrmm_database_pool_connections{{state=\"active\"}}` | {:.0} / {:.0} |\n",
            m.peak_pool_active, m.pool_max
        ));
        md.push_str(&format!(
            "| Peak `ownrmm_agent_connections_active` | {:.0} / {:.0} ({:.2}%) |\n",
            m.peak_agent_connections_active,
            m.agent_connections_max,
            m.peak_agent_connection_budget_ratio * 100.0
        ));
        md.push_str(&format!("| Peak `ownrmm_job_queue_depth` | {:.0} |\n", m.peak_job_queue_depth));
        md.push_str(&format!(
            "| Peak `ownrmm_job_queue_oldest_age_seconds` | {:.2} s |\n\n",
            m.peak_job_queue_oldest_age_seconds
        ));
    }

    if !r.failure_reasons.is_empty() {
        md.push_str("## Failure Reasons\n\n");
        for reason in &r.failure_reasons {
            md.push_str(&format!("- {reason}\n"));
        }
    }
    md
}

// ---------------------------------------------------------------------------------------------------------
// Simulated agent runtime
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerProfile {
    Modern,
    OldestJobPeer,
    NoFeaturePeer,
}

impl PeerProfile {
    fn features(self) -> Vec<String> {
        match self {
            Self::Modern => vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()],
            Self::OldestJobPeer => vec![START_GRANT_FEATURE.to_owned()],
            Self::NoFeaturePeer => Vec::new(),
        }
    }
}

#[derive(Debug)]
struct EnrolledAgent {
    index: usize,
    device_id: Id,
    key: SigningKey,
    hostname: String,
    journal_id: Id,
    client_ip: String,
    profile: PeerProfile,
}

#[derive(Debug, Clone)]
struct StormSignal {
    generation: u64,
    target_endpoint: ParsedEndpoint,
    triggered_at: Option<Instant>,
}

#[derive(Debug)]
struct SharedTelemetry {
    connected_ever: Mutex<BTreeSet<Id>>,
    connected_now: AtomicUsize,
    storm_reconnected: Mutex<BTreeSet<Id>>,
    storm_last_reconnect_ms: AtomicU64,
    heartbeats_sent: AtomicUsize,
    heartbeat_acks: AtomicUsize,
    heartbeat_latencies_ms: Mutex<Vec<f64>>,
    inventory_chunks_sent: AtomicUsize,
    inventory_acks: AtomicUsize,
    protocol_errors: AtomicUsize,
    http_429_total: AtomicUsize,
    transport_retries: AtomicUsize,
    churn_reconnects: AtomicUsize,
    issued_jobs: Mutex<BTreeMap<Id, IssuedJobRecord>>,
    agent_receipts: Mutex<BTreeMap<Id, AgentReceiptRecord>>,
}

impl SharedTelemetry {
    fn new() -> Self {
        Self {
            connected_ever: Mutex::new(BTreeSet::new()),
            connected_now: AtomicUsize::new(0),
            storm_reconnected: Mutex::new(BTreeSet::new()),
            storm_last_reconnect_ms: AtomicU64::new(0),
            heartbeats_sent: AtomicUsize::new(0),
            heartbeat_acks: AtomicUsize::new(0),
            heartbeat_latencies_ms: Mutex::new(Vec::new()),
            inventory_chunks_sent: AtomicUsize::new(0),
            inventory_acks: AtomicUsize::new(0),
            protocol_errors: AtomicUsize::new(0),
            http_429_total: AtomicUsize::new(0),
            transport_retries: AtomicUsize::new(0),
            churn_reconnects: AtomicUsize::new(0),
            issued_jobs: Mutex::new(BTreeMap::new()),
            agent_receipts: Mutex::new(BTreeMap::new()),
        }
    }
}

#[derive(Debug, Clone)]
struct LocalJobEntry {
    nonce: StartNonce,
    granted: bool,
    executed: bool,
    started_ms: Option<u64>,
    finished_ms: Option<u64>,
    output_payload: Vec<u8>,
    output_sha256: Sha256Hex,
    output_sent_offset: u64,
    output_acked: u64,
    result_sent: bool,
    result_acked: bool,
}

#[derive(Debug, Clone)]
struct AgentRunParams {
    agent_origin: String,
    agent_proxy_secret: String,
    heartbeat_interval_secs: u64,
    inventory_interval_secs: u64,
    job_output_bytes: usize,
    churn_rate: f64,
    storm_jitter_max_secs: u64,
}

fn sample_os_inventory(hostname: &str) -> InventorySectionData {
    InventorySectionData::Os(Box::new(OsInventory {
        hostname: hostname.to_owned(),
        os: OsDetail {
            family: OsFamily::Windows,
            name: "Microsoft Windows 11 Pro".to_owned(),
            version: "10.0.26100".to_owned(),
            display_version: Some("24H2".to_owned()),
            build: "26100".to_owned(),
            ubr: Some(2605),
            edition: "Professional".to_owned(),
            arch: Arch::X86_64,
        },
        activation: Observed::ok(OsActivation {
            status: ActivationStatus::Licensed,
            license_channel: LicenseChannel::Oem,
            description: None,
        }),
        join: Observed::ok(DirectoryJoin {
            kind: JoinKind::Workgroup,
            domain_name: None,
            entra_tenant_id: None,
            workgroup_name: Some("WORKGROUP".to_owned()),
        }),
        boot_time_ms: Observed::ok(1_700_000_000_000),
        pending_reboot: Observed::ok(PendingReboot { required: false, reasons: Vec::new() }),
        timezone: Timezone { iana: Some("Etc/UTC".to_owned()), utc_offset_s: 0 },
        capabilities: BTreeMap::new(),
    }))
}

fn sample_hardware_inventory(index: usize) -> InventorySectionData {
    InventorySectionData::Hardware(Box::new(HardwareInventory {
        manufacturer: Observed::ok("OwnRMM Staging".to_owned()),
        model: Observed::ok("SimWorkstation".to_owned()),
        serial_number: Observed::ok(format!("SIM-LOAD-{index:05}")),
        bios: Observed::ok(BiosInfo {
            vendor: "OwnRMM".to_owned(),
            version: "1.0.0".to_owned(),
            release_date_ms: None,
        }),
        cpu: Observed::ok(CpuInfo {
            name: "Simulated x86_64 CPU".to_owned(),
            manufacturer: "AuthenticSim".to_owned(),
            arch: Arch::X86_64,
            physical_cores: 4,
            logical_cores: 8,
            max_clock_mhz: Some(3_600),
            family: None,
            model_id: None,
            stepping: None,
        }),
        memory: Observed::ok(MemoryInfo { total_kib: 16_777_216, slots_total: Some(2), slots_used: Some(2) }),
        disks: Observed::ok(vec![PhysicalDisk {
            disk_index: 0,
            device_id: r"\\.\PHYSICALDRIVE0".to_owned(),
            model: "SimNVMe 512G".to_owned(),
            serial_number: Some(format!("DISK-{index:05}")),
            interface_type: "NVMe".to_owned(),
            media_type: DiskMediaType::Nvme,
            size_kib: 500_000_000,
            smart_status: SmartStatus::Healthy,
            smart_detail: None,
            wear_percent: Some(1),
        }]),
        volumes: Observed::ok(vec![VolumeInfo {
            mount: r"C:\".to_owned(),
            filesystem: Some("NTFS".to_owned()),
            total_kib: 480_000_000,
            bitlocker: Observed::ok(BitLockerVolume {
                conversion_status: BitLockerConversionStatus::FullyEncrypted,
                protection_status: BitLockerProtectionStatus::On,
                encryption_method: Some("XtsAes256".to_owned()),
                encryption_percentage: Some(100),
                lock_status: BitLockerLockStatus::Unlocked,
            }),
        }]),
        tpm: Observed::ok(TpmInfo {
            present: true,
            enabled: TriState::Yes,
            activated: TriState::Yes,
            owned: TriState::Yes,
            spec_version: Some("2.0".to_owned()),
            manufacturer_id: None,
            firmware_version: None,
        }),
        firmware: Observed::ok(FirmwareInfo {
            kind: FirmwareKind::Uefi,
            secure_boot_capable: TriState::Yes,
            secure_boot_enabled: TriState::Yes,
        }),
    }))
}

fn build_deterministic_job_output(job_id: &Id, device_id: &Id, target_bytes: usize) -> Vec<u8> {
    let header = format!("ownrmm-load-receipt:{}:{}|", job_id.as_str(), device_id.as_str());
    let mut out = Vec::with_capacity(target_bytes);
    out.extend_from_slice(header.as_bytes());
    if out.len() > target_bytes {
        out.truncate(target_bytes);
        return out;
    }
    let fill = b"0123456789abcdef";
    while out.len() < target_bytes {
        let rem = target_bytes - out.len();
        out.extend_from_slice(&fill[..rem.min(fill.len())]);
    }
    out
}

fn build_hello_frame(agent: &EnrolledAgent) -> Hello {
    Hello {
        hostname: agent.hostname.clone(),
        os: OsInfo {
            family: OsFamily::Windows,
            name: "Microsoft Windows 11 Pro".to_owned(),
            version: "24H2".to_owned(),
            build: "26100.2605".to_owned(),
            edition: "Professional".to_owned(),
            arch: Arch::X86_64,
        },
        agent: AgentInfo {
            version: Version::parse("0.1.0").unwrap_or(Version { major: 0, minor: 1, patch: 0 }),
            target: "x86_64-pc-windows-msvc".to_owned(),
        },
        timezone: Timezone { iana: Some("Etc/UTC".to_owned()), utc_offset_s: 0 },
        boot_time_ms: 1_700_000_000_000,
        policy_sha256: None,
        policy_schemas: BTreeMap::new(),
        journal_id: agent.journal_id.clone(),
        capabilities: BTreeMap::new(),
        features: agent.profile.features(),
    }
}

fn build_heartbeat(jobs_running: u32) -> Heartbeat {
    Heartbeat {
        time_ms: unix_ms(),
        uptime_s: 86_400,
        cpu_permille: 120,
        mem_total_kib: 16_777_216,
        mem_used_kib: 6_291_456,
        disks: vec![Disk { mount: "C:".to_owned(), total_kib: 480_000_000, free_kib: 240_000_000 }],
        policy_sha256: None,
        pending_reboot: false,
        jobs_running,
    }
}

fn draw_uniform_ms(min_ms: u64, max_ms: u64) -> Duration {
    if max_ms <= min_ms {
        return Duration::from_millis(min_ms);
    }
    let span = max_ms - min_ms + 1;
    let r = random_u64().unwrap_or(0) % span;
    Duration::from_millis(min_ms + r)
}

async fn flush_job_output_window(
    ws: &mut AgentWs,
    seq: &mut u64,
    limits: &EffectiveLimits,
    job_id: &Id,
    entry: &mut LocalJobEntry,
) -> Result<(), String> {
    let total = entry.output_payload.len() as u64;
    while entry.output_sent_offset < total
        && entry.output_sent_offset.saturating_sub(entry.output_acked) < JOB_OUTPUT_WINDOW_BYTES
    {
        let start = usize::try_from(entry.output_sent_offset).unwrap_or(entry.output_payload.len());
        let window_left = usize::try_from(
            JOB_OUTPUT_WINDOW_BYTES.saturating_sub(entry.output_sent_offset.saturating_sub(entry.output_acked)),
        )
        .unwrap_or(JOB_OUTPUT_CHUNK_BYTES);
        let chunk_len = (entry.output_payload.len() - start).min(JOB_OUTPUT_CHUNK_BYTES).min(window_left);
        if chunk_len == 0 {
            break;
        }
        let frame = Framed {
            seq: *seq,
            re: None,
            frame: AgentFrame::JobOutput(JobOutput {
                job_id: job_id.clone(),
                stream: Stream::Stdout,
                offset: entry.output_sent_offset,
                data: Bytes(entry.output_payload[start..start + chunk_len].to_vec()),
            }),
        };
        *seq += 1;
        let bytes = frame.encode(limits).map_err(|e| format!("encode job.output: {e:?}"))?;
        ws.send_text(&bytes).await?;
        entry.output_sent_offset += chunk_len as u64;
    }

    if entry.output_sent_offset >= total && !entry.result_sent {
        let finished_ms = entry.finished_ms.unwrap_or_else(unix_ms);
        entry.finished_ms = Some(finished_ms);
        let result_frame = Framed {
            seq: *seq,
            re: None,
            frame: AgentFrame::JobResult(JobResult {
                job_id: job_id.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: entry.started_ms,
                finished_ms,
                output_bytes: total,
                output_kept_bytes: total,
                output_sha256: entry.output_sha256,
                check: None,
                updates: None,
                restart: None,
            }),
        };
        *seq += 1;
        let bytes = result_frame.encode(limits).map_err(|e| format!("encode job.result: {e:?}"))?;
        ws.send_text(&bytes).await?;
        entry.result_sent = true;
    }
    Ok(())
}

async fn run_agent_task(
    agent: EnrolledAgent,
    params: Arc<AgentRunParams>,
    telemetry: Arc<SharedTelemetry>,
    mut storm_rx: watch::Receiver<StormSignal>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut journal: BTreeMap<Id, LocalJobEntry> = BTreeMap::new();
    let mut seen_storm_gen = storm_rx.borrow().generation;
    let mut inv_generation: u64 = 1;
    let mut backoff_ceiling_s: u64 = 60;
    let mut first_attempt = true;

    // Gentle startup stagger so initial connect respects burst bounds cleanly without synthetic spikes.
    let initial_stagger = draw_uniform_ms(0, (agent.index as u64 % 500).saturating_mul(2).min(1_000));
    tokio::time::sleep(initial_stagger).await;

    while !stop_flag.load(Ordering::Relaxed) {
        let storm_snapshot = storm_rx.borrow().clone();
        let target_endpoint = storm_snapshot.target_endpoint.clone();

        let connect_result =
            AgentWs::connect(&target_endpoint, &params.agent_origin, &params.agent_proxy_secret, &agent.client_ip)
                .await;

        let mut ws = match connect_result {
            Ok(ws) => ws,
            Err(ConnectError::RateLimited { retry_after_s }) => {
                telemetry.http_429_total.fetch_add(1, Ordering::Relaxed);
                telemetry.transport_retries.fetch_add(1, Ordering::Relaxed);
                let jitter_max_ms = params.storm_jitter_max_secs.saturating_mul(1_000);
                let jitter = draw_uniform_ms(1_000.min(jitter_max_ms), jitter_max_ms);
                let wait = Duration::from_secs(retry_after_s) + jitter;
                sleep_or_stop(wait, &stop_flag).await;
                continue;
            }
            Err(ConnectError::Retryable) => {
                telemetry.transport_retries.fetch_add(1, Ordering::Relaxed);
                let has_running_job = journal.values().any(|j| j.granted && !j.result_acked);
                let wait = next_pr104_wait(
                    first_attempt,
                    has_running_job,
                    &mut backoff_ceiling_s,
                    params.storm_jitter_max_secs,
                );
                first_attempt = false;
                sleep_or_stop(wait, &stop_flag).await;
                continue;
            }
        };

        // Complete Ed25519 challenge-response handshake (`PR-44`..`PR-50`).
        let challenge_bytes = match tokio::time::timeout(Duration::from_secs(10), ws.read_event()).await {
            Ok(Ok(WsEvent::Text(bytes))) => bytes,
            _ => {
                telemetry.transport_retries.fetch_add(1, Ordering::Relaxed);
                sleep_or_stop(Duration::from_millis(500), &stop_flag).await;
                continue;
            }
        };
        let Ok(challenge) = Challenge::decode(&challenge_bytes) else {
            telemetry.protocol_errors.fetch_add(1, Ordering::Relaxed);
            sleep_or_stop(Duration::from_secs(1), &stop_flag).await;
            continue;
        };
        let version = Version::parse("0.1.0").unwrap_or(Version { major: 0, minor: 1, patch: 0 });
        let Ok(auth_bytes) =
            Auth::build(&agent.key, &agent.device_id, &challenge, &params.agent_origin, version, unix_ms())
        else {
            telemetry.protocol_errors.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if ws.send_text(&auth_bytes).await.is_err() {
            telemetry.transport_retries.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let welcome_bytes = match tokio::time::timeout(Duration::from_secs(10), ws.read_event()).await {
            Ok(Ok(WsEvent::Text(bytes))) => bytes,
            _ => {
                telemetry.transport_retries.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        let Ok(welcome) = Welcome::decode(&welcome_bytes) else {
            telemetry.protocol_errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };

        let limits = welcome.limits.effective();
        let server_has_inventory = welcome.features.iter().any(|f| f == INVENTORY_FEATURE);
        let send_inventory = agent.profile == PeerProfile::Modern && server_has_inventory;

        let mut seq: u64 = 1;
        let hello_frame = Framed { seq, re: None, frame: AgentFrame::Hello(Box::new(build_hello_frame(&agent))) };
        seq += 1;
        let Ok(hello_bytes) = hello_frame.encode(&limits) else {
            telemetry.protocol_errors.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if ws.send_text(&hello_bytes).await.is_err() {
            continue;
        }

        // Connection established!
        let connected_at = Instant::now();
        first_attempt = true;
        telemetry.connected_now.fetch_add(1, Ordering::Relaxed);
        telemetry.connected_ever.lock().await.insert(agent.device_id.clone());

        // If this connection completes a reconnect storm wave, record it immediately.
        let active_storm = storm_rx.borrow().clone();
        if active_storm.generation > 0
            && let Some(triggered_at) = active_storm.triggered_at
        {
            let inserted = telemetry.storm_reconnected.lock().await.insert(agent.device_id.clone());
            if inserted {
                let elapsed_ms = u64::try_from(triggered_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                telemetry.storm_last_reconnect_ms.fetch_max(elapsed_ms, Ordering::Relaxed);
            }
        }

        // Re-flush any unacknowledged completed jobs after reconnect (at-most-once preservation!).
        for (job_id, entry) in &mut journal {
            if entry.granted && !entry.result_acked {
                entry.output_sent_offset = entry.output_acked;
                entry.result_sent = false;
                if flush_job_output_window(&mut ws, &mut seq, &limits, job_id, entry).await.is_err() {
                    break;
                }
            }
        }

        // Heartbeat cadence respects PR-59 (`>= welcome.heartbeat_interval_s / 2 + 1`).
        let min_hb_secs = u64::from(welcome.heartbeat_interval_s / 2).saturating_add(1);
        let hb_secs = params.heartbeat_interval_secs.max(min_hb_secs);
        let mut pending_heartbeats: BTreeMap<u64, Instant> = BTreeMap::new();

        // Send initial heartbeat immediately (PR-59 accepts first heartbeat right after hello).
        let hb_seq = seq;
        seq += 1;
        let running_jobs =
            u32::try_from(journal.values().filter(|j| j.granted && !j.result_acked).count()).unwrap_or(0);
        if let Ok(hb_bytes) =
            (Framed { seq: hb_seq, re: None, frame: AgentFrame::Heartbeat(build_heartbeat(running_jobs)) })
                .encode(&limits)
            && ws.send_text(&hb_bytes).await.is_ok()
        {
            pending_heartbeats.insert(hb_seq, Instant::now());
            telemetry.heartbeats_sent.fetch_add(1, Ordering::Relaxed);
        }

        let mut hb_interval = tokio::time::interval(Duration::from_secs(hb_secs));
        hb_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        hb_interval.tick().await; // consume immediate tick

        let mut inv_next: Option<Instant> = if send_inventory && params.inventory_interval_secs > 0 {
            Some(Instant::now() + draw_uniform_ms(200, 1_500))
        } else {
            None
        };

        let mut churn_tick = tokio::time::interval(Duration::from_secs(10));
        churn_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        churn_tick.tick().await;

        let mut stop_poll = tokio::time::interval(Duration::from_millis(200));
        stop_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut storm_drop = false;

        loop {
            if stop_flag.load(Ordering::Relaxed) {
                ws.send_close(1000).await;
                break;
            }
            if connected_at.elapsed() >= Duration::from_secs(60) {
                backoff_ceiling_s = 60;
            }

            let inv_sleep = async {
                match inv_next {
                    Some(deadline) => tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                _ = stop_poll.tick() => {
                    if stop_flag.load(Ordering::Relaxed) {
                        ws.send_close(1000).await;
                        break;
                    }
                }
                changed = storm_rx.changed() => {
                    if changed.is_ok() {
                        let new_gen = storm_rx.borrow().generation;
                        if new_gen > seen_storm_gen {
                            seen_storm_gen = new_gen;
                            storm_drop = true;
                            break;
                        }
                    }
                }
                _ = hb_interval.tick() => {
                    let hb_seq = seq;
                    seq += 1;
                    let running = u32::try_from(journal.values().filter(|j| j.granted && !j.result_acked).count()).unwrap_or(0);
                    let frame = Framed { seq: hb_seq, re: None, frame: AgentFrame::Heartbeat(build_heartbeat(running)) };
                    if let Ok(bytes) = frame.encode(&limits) {
                        if ws.send_text(&bytes).await.is_err() {
                            break;
                        }
                        pending_heartbeats.insert(hb_seq, Instant::now());
                        telemetry.heartbeats_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ = inv_sleep => {
                    let now_ms = unix_ms();
                    let sections = [sample_os_inventory(&agent.hostname), sample_hardware_inventory(agent.index)];
                    let mut failed = false;
                    for section in &sections {
                        if let Ok(chunks) = split_section(section, inv_generation, now_ms, InventoryTimeSource::ServerEstimate, 32_768) {
                            for chunk in chunks {
                                let frame = Framed { seq, re: None, frame: AgentFrame::InventoryChunk(chunk) };
                                seq += 1;
                                if let Ok(bytes) = frame.encode(&limits) {
                                    if ws.send_text(&bytes).await.is_err() {
                                        failed = true;
                                        break;
                                    }
                                    telemetry.inventory_chunks_sent.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        if failed {
                            break;
                        }
                    }
                    if failed {
                        break;
                    }
                    inv_generation += 1;
                    inv_next = Some(Instant::now() + Duration::from_secs(params.inventory_interval_secs));
                }
                _ = churn_tick.tick(), if params.churn_rate > 0.0 => {
                    // Probability of voluntary disconnect in a 10 s slice = churn_rate / 6.0.
                    let threshold = (params.churn_rate / 6.0) * 1_000_000.0;
                    let draw = (random_u64().unwrap_or(0) % 1_000_000) as f64;
                    if draw < threshold {
                        telemetry.churn_reconnects.fetch_add(1, Ordering::Relaxed);
                        ws.send_close(1000).await;
                        break;
                    }
                }
                ev = ws.read_event() => {
                    match ev {
                        Ok(WsEvent::Ping(payload)) => {
                            if ws.send_pong(&payload).await.is_err() {
                                break;
                            }
                        }
                        Ok(WsEvent::Pong) => {}
                        Ok(WsEvent::Close | WsEvent::Eof) | Err(_) => {
                            break;
                        }
                        Ok(WsEvent::Text(raw)) => {
                            let Ok(framed) = decode_server_frame(&raw, &limits) else {
                                telemetry.protocol_errors.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            match framed.frame {
                                ServerFrame::HeartbeatAck(_) => {
                                    if let Some(re) = framed.re
                                        && let Some(sent_at) = pending_heartbeats.remove(&re)
                                    {
                                        let rtt_ms = sent_at.elapsed().as_secs_f64() * 1_000.0;
                                        telemetry.heartbeat_acks.fetch_add(1, Ordering::Relaxed);
                                        telemetry.heartbeat_latencies_ms.lock().await.push(rtt_ms);
                                    }
                                }
                                ServerFrame::InventoryAck(_) => {
                                    telemetry.inventory_acks.fetch_add(1, Ordering::Relaxed);
                                }
                                ServerFrame::Error(_) => {
                                    telemetry.protocol_errors.fetch_add(1, Ordering::Relaxed);
                                }
                                ServerFrame::Bye(bye) => {
                                    let wait = Duration::from_secs(u64::from(bye.retry_after_s));
                                    sleep_or_stop(wait, &stop_flag).await;
                                    break;
                                }
                                ServerFrame::JobOffer(offer) => {
                                    if handle_job_offer(
                                        &agent,
                                        &params,
                                        &telemetry,
                                        &mut journal,
                                        &mut ws,
                                        &mut seq,
                                        &limits,
                                        framed.seq,
                                        offer,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                                ServerFrame::JobStartGrant(grant) => {
                                    if let Some(entry) = journal.get_mut(&grant.job_id) {
                                        if !entry.executed {
                                            entry.granted = true;
                                            entry.executed = true;
                                            let now_ms = unix_ms();
                                            entry.started_ms = Some(now_ms);
                                            entry.finished_ms = Some(now_ms);
                                            {
                                                let mut ledger = telemetry.agent_receipts.lock().await;
                                                let rec = ledger.entry(grant.job_id.clone()).or_default();
                                                rec.grant_count += 1;
                                                rec.execution_count += 1;
                                                rec.expected_output_bytes = entry.output_payload.len() as u64;
                                                rec.expected_output_sha256 =
                                                    Some(entry.output_sha256.to_string());
                                            }
                                            let status_frame = Framed {
                                                seq,
                                                re: None,
                                                frame: AgentFrame::JobStatus(JobStatus {
                                                    job_id: grant.job_id.clone(),
                                                    state: AgentJobState::Running,
                                                    started_ms: now_ms,
                                                }),
                                            };
                                            seq += 1;
                                            if let Ok(bytes) = status_frame.encode(&limits)
                                                && ws.send_text(&bytes).await.is_err()
                                            {
                                                break;
                                            }
                                        }
                                        if flush_job_output_window(&mut ws, &mut seq, &limits, &grant.job_id, entry)
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                                ServerFrame::JobOutputAck(ack) => {
                                    if let Some(entry) = journal.get_mut(&ack.job_id) {
                                        entry.output_acked = entry.output_acked.max(ack.received);
                                        if flush_job_output_window(&mut ws, &mut seq, &limits, &ack.job_id, entry)
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                                ServerFrame::JobResultAck(ack) => {
                                    if let Some(entry) = journal.get_mut(&ack.job_id)
                                        && !entry.result_acked
                                    {
                                        entry.result_acked = true;
                                        let latency_ms = telemetry
                                            .issued_jobs
                                            .lock()
                                            .await
                                            .get(&ack.job_id)
                                            .map(|iss| iss.issued_at.elapsed().as_secs_f64() * 1_000.0);
                                        let mut ledger = telemetry.agent_receipts.lock().await;
                                        let rec = ledger.entry(ack.job_id.clone()).or_default();
                                        rec.receipt_count += 1;
                                        rec.dispatch_to_complete_ms = latency_ms;
                                    }
                                }
                                ServerFrame::JobStartRefusal(_)
                                | ServerFrame::JobCancel(_)
                                | ServerFrame::PolicySet(_)
                                | ServerFrame::PolicyReportAck(_)
                                | ServerFrame::EventLogReportAck(_)
                                | ServerFrame::RemoteAccessReportAck(_)
                                | ServerFrame::PatchReportAck(_)
                                | ServerFrame::BackupReportAck(_)
                                | ServerFrame::AgentUninstall(_)
                                | ServerFrame::UpdateOffer(_)
                                | ServerFrame::TrustKeys(_)
                                | ServerFrame::TrustChange(_)
                                | ServerFrame::TrustWithdraw(_)
                                | ServerFrame::TrustExceptions(_)
                                | ServerFrame::TerminalOpen(_)
                                | ServerFrame::TerminalInput(_)
                                | ServerFrame::TerminalResize(_)
                                | ServerFrame::TerminalLease(_)
                                | ServerFrame::TerminalClose(_) => {}
                                _ => {}
                            }
                        }
                    }
                }
            }
        }

        telemetry.connected_now.fetch_sub(1, Ordering::Relaxed);
        drop(ws);

        if stop_flag.load(Ordering::Relaxed) {
            break;
        }

        // PR-104 reconnect jitter (`1..=storm_jitter_max_secs` seconds on first drop).
        let jitter_max_ms = params.storm_jitter_max_secs.saturating_mul(1_000);
        let min_ms = if storm_drop { 1_000.min(jitter_max_ms) } else { 200.min(jitter_max_ms) };
        let wait = draw_uniform_ms(min_ms, jitter_max_ms);
        sleep_or_stop(wait, &stop_flag).await;
    }
}

#[expect(clippy::too_many_arguments, reason = "agent frame handler state")]
async fn handle_job_offer(
    agent: &EnrolledAgent,
    params: &AgentRunParams,
    _telemetry: &SharedTelemetry,
    journal: &mut BTreeMap<Id, LocalJobEntry>,
    ws: &mut AgentWs,
    seq: &mut u64,
    limits: &EffectiveLimits,
    offer_seq: u64,
    offer: JobOffer,
) -> Result<(), String> {
    match offer {
        JobOffer::Full(full) => {
            let job_id = full.job_id.clone();
            if let Some(existing) = journal.get_mut(&job_id) {
                let state = if existing.result_acked || existing.result_sent {
                    AgentJobState::Finished
                } else if existing.granted {
                    AgentJobState::Running
                } else {
                    AgentJobState::Accepted
                };
                let ack = Framed {
                    seq: *seq,
                    re: Some(offer_seq),
                    frame: AgentFrame::JobAck(JobAck::Duplicate { job_id: job_id.clone(), state }),
                };
                *seq += 1;
                ws.send_text(&ack.encode(limits).map_err(|e| format!("encode dup ack: {e:?}"))?).await?;
                if existing.granted && !existing.result_acked {
                    existing.output_sent_offset = existing.output_acked;
                    existing.result_sent = false;
                    flush_job_output_window(ws, seq, limits, &job_id, existing).await?;
                } else if !existing.granted {
                    let req = Framed {
                        seq: *seq,
                        re: None,
                        frame: AgentFrame::JobStartRequest(StartRequest {
                            job_id: job_id.clone(),
                            nonce: existing.nonce,
                        }),
                    };
                    *seq += 1;
                    ws.send_text(&req.encode(limits).map_err(|e| format!("encode start_req: {e:?}"))?).await?;
                }
                return Ok(());
            }

            let nonce = StartNonce(FixedBytes(random_bytes_exact::<32>()?));
            let cap = usize::try_from(full.output_cap_bytes).unwrap_or(params.job_output_bytes);
            let output_payload =
                build_deterministic_job_output(&job_id, &agent.device_id, params.job_output_bytes.min(cap).max(1));
            let output_sha256 = Sha256Hex::of(&output_payload);
            journal.insert(
                job_id.clone(),
                LocalJobEntry {
                    nonce,
                    granted: false,
                    executed: false,
                    started_ms: None,
                    finished_ms: None,
                    output_payload,
                    output_sha256,
                    output_sent_offset: 0,
                    output_acked: 0,
                    result_sent: false,
                    result_acked: false,
                },
            );

            let ack = Framed {
                seq: *seq,
                re: Some(offer_seq),
                frame: AgentFrame::JobAck(JobAck::Accepted { job_id: job_id.clone() }),
            };
            *seq += 1;
            ws.send_text(&ack.encode(limits).map_err(|e| format!("encode job.ack: {e:?}"))?).await?;

            let req =
                Framed { seq: *seq, re: None, frame: AgentFrame::JobStartRequest(StartRequest { job_id, nonce }) };
            *seq += 1;
            ws.send_text(&req.encode(limits).map_err(|e| format!("encode job.start_request: {e:?}"))?).await?;
        }
        JobOffer::Reminder(rem) => {
            let job_id = rem.job_id.clone();
            if let Some(existing) = journal.get_mut(&job_id) {
                let state = if existing.result_acked || existing.result_sent {
                    AgentJobState::Finished
                } else if existing.granted {
                    AgentJobState::Running
                } else {
                    AgentJobState::Accepted
                };
                let ack = Framed {
                    seq: *seq,
                    re: Some(offer_seq),
                    frame: AgentFrame::JobAck(JobAck::Duplicate { job_id: job_id.clone(), state }),
                };
                *seq += 1;
                ws.send_text(&ack.encode(limits).map_err(|e| format!("encode rem ack: {e:?}"))?).await?;
                if existing.granted && !existing.result_acked {
                    existing.output_sent_offset = existing.output_acked;
                    existing.result_sent = false;
                    flush_job_output_window(ws, seq, limits, &job_id, existing).await?;
                } else if !existing.granted {
                    let req = Framed {
                        seq: *seq,
                        re: None,
                        frame: AgentFrame::JobStartRequest(StartRequest { job_id, nonce: existing.nonce }),
                    };
                    *seq += 1;
                    ws.send_text(&req.encode(limits).map_err(|e| format!("encode rem start_req: {e:?}"))?).await?;
                }
            } else {
                let ack = Framed {
                    seq: *seq,
                    re: Some(offer_seq),
                    frame: AgentFrame::JobAck(JobAck::Refused { job_id, reason: AckReason::Unknown }),
                };
                *seq += 1;
                ws.send_text(&ack.encode(limits).map_err(|e| format!("encode unknown ack: {e:?}"))?).await?;
            }
        }
        JobOffer::Signed(_) | JobOffer::Install(_) | JobOffer::Restart(_) => {
            let ack = Framed {
                seq: *seq,
                re: Some(offer_seq),
                frame: AgentFrame::JobAck(JobAck::Refused {
                    job_id: offer.job_id().clone(),
                    reason: AckReason::Unsupported,
                }),
            };
            *seq += 1;
            ws.send_text(&ack.encode(limits).map_err(|e| format!("encode unsupported ack: {e:?}"))?).await?;
        }
    }
    Ok(())
}

fn next_pr104_wait(
    first_attempt: bool,
    has_running_job: bool,
    backoff_ceiling_s: &mut u64,
    jitter_max_secs: u64,
) -> Duration {
    if first_attempt {
        let max_ms = jitter_max_secs.saturating_mul(1_000);
        return draw_uniform_ms(1_000.min(max_ms), max_ms);
    }
    if has_running_job {
        // PR-195: waits while a job runs stay capped at [30 s, 60 s] and never move the ceiling.
        let cap_ms = (jitter_max_secs.saturating_mul(2)).min(60).saturating_mul(1_000);
        return draw_uniform_ms(cap_ms / 2, cap_ms);
    }
    let ceil = (*backoff_ceiling_s).min(900);
    *backoff_ceiling_s = ceil.saturating_mul(2).min(900);
    draw_uniform_ms((ceil / 2).saturating_mul(1_000), ceil.saturating_mul(1_000))
}

async fn sleep_or_stop(dur: Duration, stop_flag: &AtomicBool) {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        if stop_flag.load(Ordering::Relaxed) {
            return;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(rem.min(Duration::from_millis(200))).await;
    }
}

// ---------------------------------------------------------------------------------------------------------
// Enrollment & staging orchestration
// ---------------------------------------------------------------------------------------------------------

#[expect(clippy::too_many_arguments, reason = "explicit staging enrollment parameters")]
async fn enroll_all_agents(
    agent_endpoint: &ParsedEndpoint,
    agent_origin: &str,
    agent_proxy_secret: &str,
    token: &EnrollmentToken,
    agents_count: usize,
    oldest_peer_count: usize,
    no_feature_peer_count: usize,
    client_ips: usize,
    enroll_client_ips: usize,
    telemetry: &SharedTelemetry,
) -> Result<Vec<EnrolledAgent>, String> {
    let host_hdr = format!("{}:{}", agent_endpoint.host, agent_endpoint.port);
    let mut enrolled = Vec::with_capacity(agents_count);

    // Concurrency of 16 keeps enrollment fast while staying gentle on `agent_db_concurrency = 4`.
    let sem = Arc::new(tokio::sync::Semaphore::new(16));
    let mut handles = Vec::with_capacity(agents_count);

    for idx in 0..agents_count {
        let sem = sem.clone();
        let addr = agent_endpoint.addr;
        let host_hdr = host_hdr.clone();
        let agent_origin = agent_origin.to_owned();
        let proxy_secret = agent_proxy_secret.to_owned();
        let token = token.clone();
        let enroll_ip = simulated_client_ip(idx, enroll_client_ips);
        let channel_ip = simulated_client_ip(idx, client_ips);
        let profile = if idx < oldest_peer_count {
            PeerProfile::OldestJobPeer
        } else if idx < oldest_peer_count + no_feature_peer_count {
            PeerProfile::NoFeaturePeer
        } else {
            PeerProfile::Modern
        };

        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.map_err(|_| "enroll semaphore closed".to_owned())?;
            let seed = random_bytes_exact::<32>()?;
            let key = SigningKey::from_seed(KeyFamily::Device, &seed);
            let hostname = format!("load-sim-{idx:05}");
            let journal_id = new_random_id()?;

            let mut http_429s = 0usize;
            for attempt in 0..8 {
                let facts = EnrollFacts {
                    audience: agent_origin.clone(),
                    hostname: hostname.clone(),
                    os_family: OsFamily::Windows,
                    arch: Arch::X86_64,
                    agent_version: Version::parse("0.1.0").unwrap_or(Version { major: 0, minor: 1, patch: 0 }),
                    time_ms: unix_ms(),
                };
                let body = build_enroll_request(&key, &token, facts)
                    .map_err(|e| format!("build_enroll_request({idx}): {e:?}"))?;
                let resp = http_request(
                    addr,
                    &host_hdr,
                    "POST",
                    "/v1/agent/enroll",
                    &[
                        ("x-ownrmm-proxy", &proxy_secret),
                        ("x-ownrmm-client-address", &enroll_ip),
                        ("content-type", "application/json"),
                    ],
                    Some(&body),
                )
                .await?;
                if resp.status == 200 {
                    let parsed = EnrollResponse::decode(&resp.body)
                        .map_err(|e| format!("decode EnrollResponse({idx}): {e:?}"))?;
                    return Ok((
                        EnrolledAgent {
                            index: idx,
                            device_id: parsed.device_id,
                            key,
                            hostname,
                            journal_id,
                            client_ip: channel_ip,
                            profile,
                        },
                        http_429s,
                    ));
                }
                if resp.status == 429 && attempt < 7 {
                    http_429s += 1;
                    let wait_s = resp.retry_after_secs().unwrap_or(5).clamp(1, 300);
                    tokio::time::sleep(Duration::from_secs(wait_s)).await;
                    continue;
                }
                if resp.status == 503 && attempt < 7 {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
                return Err(format!("enroll agent {idx} failed with HTTP {}", resp.status));
            }
            Err(format!("enroll agent {idx} exhausted retries"))
        }));
    }

    for handle in handles {
        let (agent, http_429s) = handle.await.map_err(|e| format!("enroll task join failed: {e}"))??;
        telemetry.http_429_total.fetch_add(http_429s, Ordering::Relaxed);
        enrolled.push(agent);
    }
    enrolled.sort_by_key(|a| a.index);
    Ok(enrolled)
}

async fn fetch_server_jobs(
    op: &OperatorClient,
    tenant_id: &Id,
    issued_ids: &BTreeMap<Id, IssuedJobRecord>,
    verify_detail: bool,
) -> Result<BTreeMap<Id, ServerJobSnapshot>, String> {
    let mut found: BTreeMap<Id, ServerJobSnapshot> = BTreeMap::new();
    let mut cursor: Option<String> = None;

    loop {
        let path = match &cursor {
            Some(c) => format!("/api/v1/tenants/{tenant_id}/jobs?after={c}"),
            None => format!("/api/v1/tenants/{tenant_id}/jobs"),
        };
        let resp = op.call("GET", &path, None).await?;
        if resp.status != 200 {
            return Err(format!("GET {path} returned HTTP {}", resp.status));
        }
        let page: Page<JobSummary> = serde_json::from_slice(&resp.body).map_err(|e| format!("parse jobs page: {e}"))?;
        for item in page.items {
            if issued_ids.contains_key(&item.id) {
                found.insert(
                    item.id.clone(),
                    ServerJobSnapshot {
                        device_id: item.device_id,
                        state: item.state,
                        exit_code: item.exit_code,
                        output_kept_bytes: item.output_kept_bytes,
                        output_sha256: item.output_sha256,
                        output_mismatch: item.output_mismatch,
                        granted_present: None,
                    },
                );
            }
        }
        if found.len() >= issued_ids.len() {
            break;
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }

    if verify_detail || issued_ids.len() <= 400 {
        for job_id in issued_ids.keys() {
            let path = format!("/api/v1/tenants/{tenant_id}/jobs/{job_id}");
            let resp = op.call("GET", &path, None).await?;
            if resp.status != 200 {
                return Err(format!("GET {path} returned HTTP {}", resp.status));
            }
            let detail: JobInfo = serde_json::from_slice(&resp.body).map_err(|e| format!("parse JobInfo: {e}"))?;
            let hash_matches_agent =
                detail.summary.output_sha256.is_some() && detail.summary.output_sha256 == detail.agent_output_sha256;
            found.insert(
                job_id.clone(),
                ServerJobSnapshot {
                    device_id: detail.summary.device_id,
                    state: detail.summary.state,
                    exit_code: detail.summary.exit_code,
                    output_kept_bytes: detail.summary.output_kept_bytes,
                    output_sha256: detail.summary.output_sha256,
                    output_mismatch: detail.summary.output_mismatch || !hash_matches_agent,
                    granted_present: Some(detail.granted_ms.is_some()),
                },
            );
        }
    }

    Ok(found)
}

// ---------------------------------------------------------------------------------------------------------
// Main orchestration
// ---------------------------------------------------------------------------------------------------------

async fn run_load_test(cfg: CliConfig) -> Result<bool, String> {
    let agent_url_raw = cfg.agent_url.as_deref().ok_or_else(|| "missing --agent-url".to_owned())?;
    let operator_url_raw = cfg.operator_url.as_deref().ok_or_else(|| "missing --operator-url".to_owned())?;

    let agent_endpoint =
        parse_endpoint(agent_url_raw, &["ws", "http"], "/v1/agent/channel", cfg.allow_non_loopback_staging)?;
    let operator_endpoint = parse_endpoint(operator_url_raw, &["http"], "/", cfg.allow_non_loopback_staging)?;
    let metrics_endpoint = match &cfg.metrics_url {
        Some(raw) => Some(parse_endpoint(raw, &["http"], "/metrics", cfg.allow_non_loopback_staging)?),
        None => None,
    };
    let storm_endpoint = match &cfg.storm_agent_url {
        Some(raw) => Some(parse_endpoint(raw, &["ws", "http"], "/v1/agent/channel", cfg.allow_non_loopback_staging)?),
        None => None,
    };

    let agent_proxy_secret =
        read_secret(cfg.agent_proxy_secret_file.as_deref(), "OWNRMM_AGENT_PROXY_SECRET", "agent proxy secret")?;
    let operator_proxy_secret = read_secret(
        cfg.operator_proxy_secret_file.as_deref(),
        "OWNRMM_OPERATOR_PROXY_SECRET",
        "operator proxy secret",
    )?;

    let op = if let Some(cookie) =
        read_optional_secret(cfg.operator_cookie_file.as_deref(), "OWNRMM_LOAD_OPERATOR_COOKIE", "operator cookie")?
    {
        OperatorClient::from_cookie(operator_endpoint, operator_proxy_secret, cfg.operator_origin.clone(), cookie)
    } else {
        let email = cfg
            .operator_email
            .clone()
            .or_else(|| env::var("OWNRMM_LOAD_OPERATOR_EMAIL").ok().filter(|s| !s.is_empty()))
            .ok_or_else(|| {
                "missing operator auth (--operator-cookie-file or --operator-email + password + totp)".to_owned()
            })?;
        let password =
            read_secret(cfg.operator_password_file.as_deref(), "OWNRMM_LOAD_OPERATOR_PASSWORD", "operator password")?;
        let totp_secret = read_secret(
            cfg.operator_totp_secret_file.as_deref(),
            "OWNRMM_LOAD_OPERATOR_TOTP_SECRET",
            "operator TOTP secret",
        )?;
        OperatorClient::sign_in(
            operator_endpoint,
            operator_proxy_secret,
            cfg.operator_origin.clone(),
            &email,
            &password,
            &totp_secret,
        )
        .await?
    };

    // Resolve or create isolated staging tenant (`signed_script_mode = false` for isolated load staging).
    let (tenant_id, tenant_name) = if let Some(tid) = cfg.tenant_id.clone() {
        let resp = op.call("GET", &format!("/api/v1/tenants/{tid}"), None).await?;
        if resp.status != 200 {
            return Err(format!("staging tenant {tid} lookup failed with HTTP {}", resp.status));
        }
        let info: TenantInfo = serde_json::from_slice(&resp.body).map_err(|e| format!("parse TenantInfo: {e}"))?;
        if !cfg.allow_any_tenant_name
            && !info.name.to_ascii_lowercase().contains("staging")
            && !info.name.to_ascii_lowercase().contains("load")
        {
            return Err(format!(
                "refusing tenant `{}` (name does not contain `staging` or `load`; pass --allow-any-tenant-name to override)",
                info.name
            ));
        }
        (info.id, info.name)
    } else {
        let name = cfg.tenant_name.clone().unwrap_or_else(|| format!("load-staging-{}", unix_ms() / 1_000));
        if !cfg.allow_any_tenant_name && !name.starts_with("load-staging-") {
            return Err(format!(
                "refusing staging tenant name `{name}` (must start with `load-staging-` or pass --allow-any-tenant-name)"
            ));
        }
        let payload = json!({ "name": name, "signed_script_mode": false }).to_string();
        let resp = op.call("POST", "/api/v1/tenants", Some(payload.as_bytes())).await?;
        if resp.status != 201 {
            return Err(format!("create staging tenant failed with HTTP {}", resp.status));
        }
        let info: TenantInfo = serde_json::from_slice(&resp.body).map_err(|e| format!("parse TenantInfo: {e}"))?;
        (info.id, info.name)
    };

    // Create site, enrollment token, and reusable library script inside the isolated staging tenant.
    let site_payload = json!({ "name": format!("staging-site-{}", unix_ms() / 1_000) }).to_string();
    let site_resp =
        op.call("POST", &format!("/api/v1/tenants/{tenant_id}/sites"), Some(site_payload.as_bytes())).await?;
    if site_resp.status != 201 {
        return Err(format!("create staging site failed with HTTP {}", site_resp.status));
    }
    let site: SiteInfo = serde_json::from_slice(&site_resp.body).map_err(|e| format!("parse SiteInfo: {e}"))?;

    let token_payload = json!({
        "site_id": site.id.as_str(),
        "lifetime_s": 3600,
        "max_uses": u32::try_from(cfg.agents).unwrap_or(10_000).clamp(1, 10_000),
    })
    .to_string();
    let token_resp = op
        .call("POST", &format!("/api/v1/tenants/{tenant_id}/enrollment-tokens"), Some(token_payload.as_bytes()))
        .await?;
    if token_resp.status != 201 {
        return Err(format!("create enrollment token failed with HTTP {}", token_resp.status));
    }
    let created_token: CreatedEnrollmentToken =
        serde_json::from_slice(&token_resp.body).map_err(|e| format!("parse CreatedEnrollmentToken: {e}"))?;
    let enrollment_token =
        EnrollmentToken::parse(&created_token.token).map_err(|_| "server returned invalid enrollment token")?;

    let script_payload = json!({
        "name": format!("load-probe-{}", unix_ms() / 1_000),
        "description": "Isolated staging load probe",
        "interpreter": "powershell",
        "body": "Write-Output 'ownrmm-load-probe'",
        "parameters": [],
        "os_families": ["windows"],
        "timeout_s": 60,
        "output_cap_bytes": u32::try_from(cfg.job_output_bytes.max(1_024)).unwrap_or(262_144).min(262_144),
    })
    .to_string();
    let script_resp =
        op.call("POST", &format!("/api/v1/tenants/{tenant_id}/scripts"), Some(script_payload.as_bytes())).await?;
    if script_resp.status != 201 {
        return Err(format!("create staging script failed with HTTP {}", script_resp.status));
    }
    let created_script: CreatedScript =
        serde_json::from_slice(&script_resp.body).map_err(|e| format!("parse CreatedScript: {e}"))?;

    // Approve the staging library script version so batches beyond the 5-minute step-up window
    // (`MT-71`, `MT-99`) run as an approved library script rather than an unapproved draft.
    let approve_payload = json!({ "approved_for_technicians": true }).to_string();
    let approve_path = format!(
        "/api/v1/tenants/{tenant_id}/scripts/{}/versions/{}/approval",
        created_script.script.id, created_script.version.id
    );
    let approve_resp = op.call("PUT", &approve_path, Some(approve_payload.as_bytes())).await?;
    if approve_resp.status != 200 {
        return Err(format!("approve staging script version failed with HTTP {}", approve_resp.status));
    }

    // Baseline /metrics scrape before enrollment/load begins.
    let metrics_summary = Arc::new(Mutex::new(MetricsSummary { min_database_up: 1.0, ..MetricsSummary::default() }));
    if let Some(m_ep) = &metrics_endpoint {
        let initial = scrape_metrics(m_ep).await?;
        let mut ms = metrics_summary.lock().await;
        ms.scrapes_ok += 1;
        ms.stage_full_agent_before = initial.stage_full_agent;
        ms.stage_full_agent_after = initial.stage_full_agent;
        ms.stage_full_operator_before = initial.stage_full_operator;
        ms.stage_full_operator_after = initial.stage_full_operator;
        ms.pool_max = initial.pool_max;
        ms.agent_connections_max = initial.agent_connections_max;
        ms.peak_pool_active = initial.pool_active;
        ms.peak_agent_connections_active = initial.agent_connections_active;
        ms.peak_agent_connection_budget_ratio = initial.agent_connection_budget_ratio;
        ms.peak_job_queue_depth = initial.job_queue_depth;
        ms.peak_job_queue_oldest_age_seconds = initial.job_queue_oldest_age_seconds;
        ms.peak_alert_delivery_queue_depth = initial.alert_delivery_queue_depth;
        ms.min_database_up = initial.database_up;
    }

    let enroll_client_ips = cfg.enroll_client_ips.unwrap_or_else(|| cfg.client_ips.max(cfg.agents.div_ceil(25)));
    let telemetry = Arc::new(SharedTelemetry::new());
    let started_at_unix_ms = unix_ms();
    let run_started = Instant::now();

    let enrolled = enroll_all_agents(
        &agent_endpoint,
        &cfg.agent_origin,
        &agent_proxy_secret,
        &enrollment_token,
        cfg.agents,
        cfg.oldest_peer_count,
        cfg.no_feature_peer_count,
        cfg.client_ips,
        enroll_client_ips,
        &telemetry,
    )
    .await?;

    let job_capable_devices: Vec<Id> =
        enrolled.iter().filter(|a| a.profile != PeerProfile::NoFeaturePeer).map(|a| a.device_id.clone()).collect();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (storm_tx, storm_rx) =
        watch::channel(StormSignal { generation: 0, target_endpoint: agent_endpoint.clone(), triggered_at: None });

    let agent_params = Arc::new(AgentRunParams {
        agent_origin: cfg.agent_origin.clone(),
        agent_proxy_secret: agent_proxy_secret.clone(),
        heartbeat_interval_secs: cfg.heartbeat_interval_secs,
        inventory_interval_secs: cfg.inventory_interval_secs,
        job_output_bytes: cfg.job_output_bytes,
        churn_rate: cfg.churn_rate,
        storm_jitter_max_secs: cfg.storm_jitter_max_secs,
    });

    let mut agent_handles = Vec::with_capacity(enrolled.len());
    for agent in enrolled {
        let params = agent_params.clone();
        let tele = telemetry.clone();
        let srx = storm_rx.clone();
        let sf = stop_flag.clone();
        agent_handles.push(tokio::spawn(async move {
            run_agent_task(agent, params, tele, srx, sf).await;
        }));
    }

    // Background /metrics poller during the run.
    let metrics_stop = stop_flag.clone();
    let metrics_task = metrics_endpoint.clone().map(|m_ep| {
        let summary = metrics_summary.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            while !metrics_stop.load(Ordering::Relaxed) {
                ticker.tick().await;
                match scrape_metrics(&m_ep).await {
                    Ok(s) => {
                        let mut ms = summary.lock().await;
                        ms.scrapes_ok += 1;
                        ms.stage_full_agent_after = s.stage_full_agent;
                        ms.stage_full_operator_after = s.stage_full_operator;
                        ms.pool_max = ms.pool_max.max(s.pool_max);
                        ms.agent_connections_max = ms.agent_connections_max.max(s.agent_connections_max);
                        ms.peak_pool_active = ms.peak_pool_active.max(s.pool_active);
                        ms.peak_agent_connections_active =
                            ms.peak_agent_connections_active.max(s.agent_connections_active);
                        ms.peak_agent_connection_budget_ratio =
                            ms.peak_agent_connection_budget_ratio.max(s.agent_connection_budget_ratio);
                        ms.peak_job_queue_depth = ms.peak_job_queue_depth.max(s.job_queue_depth);
                        ms.peak_job_queue_oldest_age_seconds =
                            ms.peak_job_queue_oldest_age_seconds.max(s.job_queue_oldest_age_seconds);
                        ms.peak_alert_delivery_queue_depth =
                            ms.peak_alert_delivery_queue_depth.max(s.alert_delivery_queue_depth);
                        ms.min_database_up = ms.min_database_up.min(s.database_up);
                    }
                    Err(_) => {
                        summary.lock().await.scrapes_failed += 1;
                    }
                }
            }
        })
    });

    // Wait briefly until agents have connected before dispatching the first job batch.
    let connect_deadline = Instant::now() + Duration::from_secs(15);
    while telemetry.connected_ever.lock().await.len() < cfg.agents && Instant::now() < connect_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Active steady-load loop: dispatch job batches and optionally trigger the reconnect storm.
    let steady_started = Instant::now();
    let steady_end = steady_started + Duration::from_secs(cfg.duration_secs);
    let jobs_per_batch = if cfg.jobs_per_batch > 0 {
        cfg.jobs_per_batch.min(job_capable_devices.len())
    } else {
        (job_capable_devices.len() / 20).clamp(1, 100).min(job_capable_devices.len())
    };
    let mut next_job_at = (cfg.job_interval_secs > 0 && !job_capable_devices.is_empty()).then(Instant::now);
    let mut job_cursor = 0usize;
    let mut storm_triggered = false;

    while Instant::now() < steady_end {
        if let Some(storm_at) = cfg.storm_at_secs
            && !storm_triggered
            && steady_started.elapsed() >= Duration::from_secs(storm_at)
        {
            storm_triggered = true;
            let next_target = storm_endpoint.clone().unwrap_or_else(|| agent_endpoint.clone());
            let _ = storm_tx.send(StormSignal {
                generation: 1,
                target_endpoint: next_target,
                triggered_at: Some(Instant::now()),
            });
        }

        if let Some(due) = next_job_at
            && Instant::now() >= due
            && jobs_per_batch > 0
        {
            let mut batch_ids = Vec::with_capacity(jobs_per_batch);
            for _ in 0..jobs_per_batch {
                batch_ids.push(job_capable_devices[job_cursor % job_capable_devices.len()].as_str().to_owned());
                job_cursor += 1;
            }
            let req_id = new_random_id()?;
            let payload = json!({
                "request_id": req_id.as_str(),
                "library": "tenant",
                "script_version_id": created_script.version.id.as_str(),
                "device_ids": batch_ids,
                "parameters": {},
                "timeout_s": 60,
                "output_cap_bytes": u32::try_from(cfg.job_output_bytes.max(1_024)).unwrap_or(262_144).min(262_144),
                "expires_in_s": 3600,
            })
            .to_string();
            let issued_at = Instant::now();
            let resp = op.call("POST", &format!("/api/v1/tenants/{tenant_id}/jobs"), Some(payload.as_bytes())).await?;
            if resp.status != 201 {
                return Err(format!("dispatch job batch failed with HTTP {}", resp.status));
            }
            let created: CreatedJobs =
                serde_json::from_slice(&resp.body).map_err(|e| format!("parse CreatedJobs: {e}"))?;
            let mut issued_map = telemetry.issued_jobs.lock().await;
            for j in created.jobs {
                issued_map.insert(j.id, IssuedJobRecord { device_id: j.device_id, issued_at });
            }
            next_job_at = Some(Instant::now() + Duration::from_secs(cfg.job_interval_secs));
        }

        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Reconcile grace window: wait until all issued jobs have agent receipts (and storm agents reconnected).
    let grace_deadline = Instant::now() + Duration::from_secs(cfg.reconcile_timeout_secs);
    while Instant::now() < grace_deadline {
        let issued_count = telemetry.issued_jobs.lock().await.len();
        let acked_count = telemetry.agent_receipts.lock().await.values().filter(|r| r.receipt_count >= 1).count();
        let storm_ok = !storm_triggered || telemetry.storm_reconnected.lock().await.len() >= cfg.agents;
        if acked_count >= issued_count && storm_ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Final /metrics scrape BEFORE tearing down agent connections so peak/final counts stay intact.
    let final_metrics = if let Some(m_ep) = &metrics_endpoint {
        let s = scrape_metrics(m_ep).await?;
        let mut ms = metrics_summary.lock().await;
        ms.scrapes_ok += 1;
        ms.stage_full_agent_after = s.stage_full_agent;
        ms.stage_full_operator_after = s.stage_full_operator;
        ms.stage_full_agent_delta = ms.stage_full_agent_after.saturating_sub(ms.stage_full_agent_before);
        ms.stage_full_operator_delta = ms.stage_full_operator_after.saturating_sub(ms.stage_full_operator_before);
        ms.peak_pool_active = ms.peak_pool_active.max(s.pool_active);
        ms.peak_agent_connections_active = ms.peak_agent_connections_active.max(s.agent_connections_active);
        ms.peak_agent_connection_budget_ratio =
            ms.peak_agent_connection_budget_ratio.max(s.agent_connection_budget_ratio);
        ms.peak_job_queue_depth = ms.peak_job_queue_depth.max(s.job_queue_depth);
        ms.peak_job_queue_oldest_age_seconds = ms.peak_job_queue_oldest_age_seconds.max(s.job_queue_oldest_age_seconds);
        ms.peak_alert_delivery_queue_depth = ms.peak_alert_delivery_queue_depth.max(s.alert_delivery_queue_depth);
        ms.min_database_up = ms.min_database_up.min(s.database_up);
        Some(ms.clone())
    } else {
        None
    };

    // Stop simulated agents and background metrics poller cleanly.
    stop_flag.store(true, Ordering::Relaxed);
    for h in agent_handles {
        let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
    }
    if let Some(mt) = metrics_task {
        let _ = tokio::time::timeout(Duration::from_secs(2), mt).await;
    }

    // Fetch server-persisted job records for every issued job ID.
    let issued_snapshot = telemetry.issued_jobs.lock().await.clone();
    let mut receipts_snapshot = telemetry.agent_receipts.lock().await.clone();
    let server_jobs = fetch_server_jobs(&op, &tenant_id, &issued_snapshot, cfg.verify_job_detail).await?;

    // Optional synthetic fault injection for P6.1a failure-detection proof!
    let mut injected_faults = Vec::new();
    if let Some(first_job_id) = issued_snapshot.keys().next().cloned() {
        if cfg.inject_omit_receipt {
            injected_faults.push(format!("omit_receipt:{first_job_id}"));
            receipts_snapshot.remove(&first_job_id);
        }
        if cfg.inject_duplicate_receipt {
            injected_faults.push(format!("duplicate_receipt:{first_job_id}"));
            receipts_snapshot.entry(first_job_id.clone()).or_default().receipt_count += 1;
        }
        if cfg.inject_corrupt_hash {
            injected_faults.push(format!("corrupt_hash:{first_job_id}"));
            if let Some(rec) = receipts_snapshot.get_mut(&first_job_id) {
                rec.expected_output_sha256 = Some("f".repeat(64));
            }
        }
    } else if cfg.inject_omit_receipt || cfg.inject_duplicate_receipt || cfg.inject_corrupt_hash {
        return Err("synthetic fault injection requested, but zero jobs were issued during the run".to_owned());
    }

    let reconciliation = reconcile_receipts(&issued_snapshot, &receipts_snapshot, &server_jobs);

    let hb_latencies = telemetry.heartbeat_latencies_ms.lock().await.clone();
    let job_latencies: Vec<f64> = receipts_snapshot.values().filter_map(|r| r.dispatch_to_complete_ms).collect();
    let connected_ever = telemetry.connected_ever.lock().await.len();
    let protocol_errors = telemetry.protocol_errors.load(Ordering::Relaxed);
    let http_429_total = telemetry.http_429_total.load(Ordering::Relaxed);

    let storm_summary = if let Some(storm_at) = cfg.storm_at_secs {
        let reconnected = telemetry.storm_reconnected.lock().await.len();
        #[expect(clippy::cast_precision_loss, reason = "elapsed ms fits cleanly in f64")]
        let elapsed_secs = telemetry.storm_last_reconnect_ms.load(Ordering::Relaxed) as f64 / 1_000.0;
        let within_bound = reconnected == cfg.agents && elapsed_secs <= cfg.predicted_reconnect_bound_secs;
        Some(StormSummary {
            triggered_at_secs: storm_at,
            target_agents: cfg.agents,
            reconnected_agents: reconnected,
            elapsed_secs,
            predicted_bound_secs: cfg.predicted_reconnect_bound_secs,
            within_bound,
            http_429_during_run: http_429_total,
            transport_retries: telemetry.transport_retries.load(Ordering::Relaxed),
        })
    } else {
        None
    };

    let mut failure_reasons = Vec::new();
    if connected_ever < cfg.agents {
        failure_reasons.push(format!("only {connected_ever}/{} agents connected", cfg.agents));
    }
    if protocol_errors > 0 {
        failure_reasons.push(format!("observed {protocol_errors} protocol error frames"));
    }
    if !reconciliation.omitted_receipt_job_ids.is_empty() {
        failure_reasons.push(format!(
            "omitted job receipts ({}): {}",
            reconciliation.omitted_receipt_job_ids.len(),
            reconciliation.omitted_receipt_job_ids.join(", ")
        ));
    }
    if !reconciliation.duplicated_receipt_job_ids.is_empty() {
        failure_reasons.push(format!(
            "duplicated job receipts ({}): {}",
            reconciliation.duplicated_receipt_job_ids.len(),
            reconciliation.duplicated_receipt_job_ids.join(", ")
        ));
    }
    if !reconciliation.hash_mismatch_job_ids.is_empty() {
        failure_reasons.push(format!(
            "job output hash mismatches ({}): {}",
            reconciliation.hash_mismatch_job_ids.len(),
            reconciliation.hash_mismatch_job_ids.join(", ")
        ));
    }
    if !reconciliation.ungranted_job_ids.is_empty() {
        failure_reasons.push(format!(
            "ungranted jobs ({}): {}",
            reconciliation.ungranted_job_ids.len(),
            reconciliation.ungranted_job_ids.join(", ")
        ));
    }
    if !reconciliation.unexpected_receipt_job_ids.is_empty() {
        failure_reasons.push(format!(
            "unexpected job receipts ({}): {}",
            reconciliation.unexpected_receipt_job_ids.len(),
            reconciliation.unexpected_receipt_job_ids.join(", ")
        ));
    }
    if let Some(storm) = &storm_summary
        && !storm.within_bound
    {
        failure_reasons.push(format!(
            "reconnect storm failed bound: {}/{} reconnected in {:.2}s (bound <= {:.2}s)",
            storm.reconnected_agents, storm.target_agents, storm.elapsed_secs, storm.predicted_bound_secs
        ));
    }
    if let Some(m) = &final_metrics
        && m.stage_full_agent_delta > 0
    {
        failure_reasons.push(format!(
            "agent listener stage_full increased by {} during run (Q-62/Q-63)",
            m.stage_full_agent_delta
        ));
    }

    if cfg.archive_tenant_on_exit {
        let _ = op.call("POST", &format!("/api/v1/tenants/{tenant_id}/archive"), Some(b"{}")).await;
    }

    let report = LoadReport {
        started_at_unix_ms,
        finished_at_unix_ms: unix_ms(),
        elapsed_secs: run_started.elapsed().as_secs_f64(),
        tenant_id: tenant_id.as_str().to_owned(),
        tenant_name,
        agents_configured: cfg.agents,
        oldest_peer_count: cfg.oldest_peer_count,
        no_feature_peer_count: cfg.no_feature_peer_count,
        agents_enrolled: cfg.agents,
        agents_connected_ever: connected_ever,
        client_ips: cfg.client_ips,
        enroll_client_ips,
        duration_secs: cfg.duration_secs,
        heartbeat_interval_secs: cfg.heartbeat_interval_secs,
        inventory_interval_secs: cfg.inventory_interval_secs,
        job_interval_secs: cfg.job_interval_secs,
        job_output_bytes: cfg.job_output_bytes,
        churn_rate: cfg.churn_rate,
        churn_reconnects: telemetry.churn_reconnects.load(Ordering::Relaxed),
        heartbeats_sent: telemetry.heartbeats_sent.load(Ordering::Relaxed),
        heartbeat_acks: telemetry.heartbeat_acks.load(Ordering::Relaxed),
        heartbeat_latency_ms: summarize_latencies(&hb_latencies),
        inventory_chunks_sent: telemetry.inventory_chunks_sent.load(Ordering::Relaxed),
        inventory_acks: telemetry.inventory_acks.load(Ordering::Relaxed),
        job_dispatch_to_complete_ms: summarize_latencies(&job_latencies),
        protocol_error_frames: protocol_errors,
        http_429_total,
        reconciliation,
        storm: storm_summary,
        metrics: final_metrics,
        injected_faults,
        passed: failure_reasons.is_empty(),
        failure_reasons,
    };

    if let Some(json_path) = &cfg.report_json {
        if let Some(parent) = json_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("create report-json dir: {e}"))?;
        }
        let encoded = serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report JSON: {e}"))?;
        fs::write(json_path, encoded).map_err(|e| format!("write report-json: {e}"))?;
    }
    if let Some(md_path) = &cfg.report_md {
        if let Some(parent) = md_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("create report-md dir: {e}"))?;
        }
        fs::write(md_path, render_markdown_report(&report)).map_err(|e| format!("write report-md: {e}"))?;
    }

    println!(
        "load_generator {}: agents={}/{} heartbeats={}/{} (p99={:.2}ms) jobs={}/{} hash_matched={} omitted={} duplicated={} mismatches={} 429s={}",
        if report.passed { "PASS" } else { "FAIL" },
        report.agents_connected_ever,
        report.agents_configured,
        report.heartbeat_acks,
        report.heartbeats_sent,
        report.heartbeat_latency_ms.p99_ms,
        report.reconciliation.completed_server_jobs,
        report.reconciliation.issued_jobs,
        report.reconciliation.hash_matched_jobs,
        report.reconciliation.omitted_receipt_job_ids.len(),
        report.reconciliation.duplicated_receipt_job_ids.len(),
        report.reconciliation.hash_mismatch_job_ids.len(),
        report.http_429_total
    );
    for reason in &report.failure_reasons {
        eprintln!("FAIL: {reason}");
    }

    Ok(report.passed)
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    let cfg = match parse_cli(env::args().skip(1)) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            println!("{}", usage());
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("ERROR: {err}\n\n{}", usage());
            return ExitCode::from(2);
        }
    };

    if cfg.self_test {
        return match run_offline_self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::from(1)
            }
        };
    }

    match run_load_test(cfg).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::from(1)
        }
    }
}
