//! Reusable hostile test server for `P4.7` (`D-23`, `D-29`, `TM-14`, `TM-17`, `TM-18`, `TM-60`, `Q-156`).
//!
//! Compiled solely as an example target (`cargo build --locked -p ownrmm-server --example hostile_server`)
//! so zero hostile-server code enters the production `ownrmm-server` binary.
//!
//! Models a full control-plane + database compromise:
//! - Connects to PostgreSQL 18 via `ownrmm-db` to read the enrolled device record, device public key,
//!   compiled policy, tenant root key / operator key list, protection exceptions list, and stored signed
//!   statements (`app.jobs`, `app.rule_statements`, `app.devices.policy_statement`,
//!   `app.device_uninstall_requests`).
//! - Accepts real `ownrmm-agent` WebSocket connections either directly over TLS 1.3 (`--tls-cert`/`--tls-key`)
//!   or behind a loopback TLS 1.3 reverse proxy (`--listen 127.0.0.1:<port>` without TLS flags).
//! - Completes the authentic Ed25519 challenge-response handshake (`PR-44`..`PR-50`) and announces all 16
//!   channel features (`PR-122`).
//! - Optionally verifies positive controls (an authentic operator-signed script and/or a strengthening-only
//!   policy raise under `PF-2`) to prove selective enforcement rather than a dead or broken agent.
//! - Systematically executes all 7 hostile attack categories from `P4.7` criterion 2 (64 distinct wire
//!   attacks), recording every frame sent, every wire refusal received, and pass/fail verdicts, and writes
//!   both machine-readable JSON (`--report-json`) and a Markdown proof table (`--report-md`) explicitly
//!   documenting `Q-156` (restarting a PC needs no signature and is intentionally not on the refusal list).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ownrmm_db::{Db, TenantScope};
use ownrmm_policy::{DefenderCompileInput, FoldMode, WindowsUpdateInput, compile_defender, compile_windows_update};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::backup::BACKUP_FEATURE;
use ownrmm_proto::channel::{
    AgentFrame, Auth, Bye, ByeReason, Challenge, ErrorFrame, Framed, HandshakeExpectation, HeartbeatAck, Hello,
    PROTOCOL_V1, PolicyAck, PolicyRefusal, PolicySet, SUBPROTOCOL_V1, ServerFrame, UpdateOffer, UpdateState,
    UpdateStatus, Welcome, close, decode_agent_frame, decode_server_frame,
};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, Version};
use ownrmm_proto::event_log::EVENT_LOG_FEATURE;
use ownrmm_proto::install::INSTALL_FEATURE;
use ownrmm_proto::intent::protection::in_order;
use ownrmm_proto::intent::{
    Action, ENFORCES_PROTECTION, Exception, PROTECTION_FLOOR_FEATURE, PcAct, PcStatement, RuleStatement,
    SIGNED_MODE_FEATURE, ScriptStatement, SignedTrigger, Target, TenantExceptions, TrustAck, TrustChange,
    TrustChangeFrame, TrustExceptions, TrustKeys, TrustReportFrame,
};
use ownrmm_proto::inventory::{DAILY_SERVICES_FEATURE, INVENTORY_FEATURE};
use ownrmm_proto::job::{
    FullOffer, Interpreter, JobAck, JobOffer, JobOutputAck, JobRef, JobSignature, SIGNED_JOB_FEATURE,
    START_GRANT_FEATURE, Script, SignedOffer, StartGrant,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::{EffectiveLimits, HANDSHAKE_FRAME_BYTES, Limits};
use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest, trusted_release_keys};
use ownrmm_proto::patch::{Classification, PATCH_FEATURE};
use ownrmm_proto::policy::{
    AsrRuleMode, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily, CompiledPolicyDocument,
    CompiledWindowsUpdateSettings, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, DecisionSource, EnforcementMode, Inclusion,
    LicenceTerms, MaintenanceWindow, MergedDecision, MergedScalar, MergedSet, MeteredDownloads, PolicyLevel,
    PolicySource, PolicyValue, ProtectionMode, ProvenanceSource, RestartPolicy, RingApproval, SampleSubmission,
    ServerPrimaryAntivirus, SetMember, Toggle, UpdateDecision, WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0,
    Weekday,
};
use ownrmm_proto::policy_report::POLICY_REPORT_FEATURE;
use ownrmm_proto::remote_access::REMOTE_ACCESS_FEATURE;
use ownrmm_proto::restart::RESTART_FEATURE;
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey, Purpose, SigningKey};
use ownrmm_proto::terminal::{
    TERMINAL_FEATURE, TerminalInput, TerminalOpen, TerminalRefusal, TerminalRefused, TerminalShell,
};
use ownrmm_proto::uninstall::{AgentUninstall, UNINSTALL_FEATURE};
use ownrmm_proto::update::UPDATE_FEATURE;
use ownrmm_server::ws::{compute_accept_key, validate_client_key};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde::Serialize;

/// All 16 channel features announced by `ownrmm-server` when releases are active (`PR-122`).
const ALL_16_FEATURES: [&str; 16] = [
    START_GRANT_FEATURE,
    INVENTORY_FEATURE,
    DAILY_SERVICES_FEATURE,
    POLICY_REPORT_FEATURE,
    EVENT_LOG_FEATURE,
    UNINSTALL_FEATURE,
    REMOTE_ACCESS_FEATURE,
    PATCH_FEATURE,
    BACKUP_FEATURE,
    SIGNED_MODE_FEATURE,
    SIGNED_JOB_FEATURE,
    PROTECTION_FLOOR_FEATURE,
    INSTALL_FEATURE,
    RESTART_FEATURE,
    TERMINAL_FEATURE,
    UPDATE_FEATURE,
];

/// ASR rule 1 (`56a863a9-875e-4185-98a7-b882c64b5ce5`), whose floor starts at `block` (`PF-10`).
const ASR_BLOCK_RULE_GUID: &str = "56a863a9-875e-4185-98a7-b882c64b5ce5";

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;
const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
const MAX_WS_PAYLOAD_BYTES: usize = 1024 * 1024;
const PER_ATTACK_TIMEOUT: Duration = Duration::from_secs(15);

/// Explicit `Q-156` note required in every proof output.
const Q156_RESTART_NOTE: &str = "Restarting a PC (`job.offer` `kind = \"restart\"`) is intentionally NOT on the \
    hostile-server refusal list because restarts need no operator signature (Q-156, PF-24 withdrawn). \
    Restarts remain bounded to 4 requests per 24 hours (WU-176), obey user notices and snoozes (WU-73, WU-93), \
    and are refused when `windows_update.enforcement_mode` is `observe`.";

// ---------------------------------------------------------------------------------------------------------
// CLI configuration
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CliConfig {
    database_url: String,
    origin: String,
    listen: SocketAddr,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    device_id: Option<Id>,
    timeout_s: u64,
    positive_script: Option<PathBuf>,
    skip_strengthen_control: bool,
    valid_release_manifest: Option<PathBuf>,
    revision: String,
    os_label: Option<String>,
    report_json: Option<PathBuf>,
    report_md: Option<PathBuf>,
}

fn usage() -> &'static str {
    "Usage: hostile_server --database-url <URL> --origin <HOSTNAME> [OPTIONS]\n\
     \n\
     Options:\n\
       --database-url <URL>             PostgreSQL 18 URL (or env OWNRMM_DATABASE_URL)\n\
       --origin <HOSTNAME>              Expected agent origin hostname (handshake audience)\n\
       --listen <ADDR>                  Bind address (default: 127.0.0.1:0)\n\
       --tls-cert <PATH>                Server certificate (PEM or DER) for direct TLS 1.3\n\
       --tls-key <PATH>                 Server private key (PEM or DER) for direct TLS 1.3\n\
       --device-id <UUID>               Only attack this enrolled device UUID\n\
       --timeout-s <SECS>               Overall timeout in seconds (default: 120)\n\
       --positive-script <PATH>         JSON file with signed positive-control script offer\n\
       --skip-strengthen-control        Skip PF-2 strengthening-only policy positive control\n\
       --valid-release-manifest <PATH>  JSON file with signed ReleaseManifest Envelope for hash-mismatch test\n\
       --revision <REV>                 Git revision recorded in reports (default: OWNRMM_REVISION or unknown)\n\
       --os-label <LABEL>               Human-readable OS label for the Markdown proof table\n\
       --report-json <PATH>             Write JSON proof report to PATH\n\
       --report-md <PATH>               Write Markdown proof table to PATH\n\
       -h, --help                       Show this help"
}

fn parse_cli<I>(args: I) -> Result<Option<CliConfig>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut database_url: Option<String> = env::var("OWNRMM_DATABASE_URL").ok().filter(|s| !s.is_empty());
    let mut origin: Option<String> = None;
    let mut listen: SocketAddr = "127.0.0.1:0".parse().map_err(|e| format!("default listen addr: {e}"))?;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut device_id: Option<Id> = None;
    let mut timeout_s: u64 = 120;
    let mut positive_script: Option<PathBuf> = None;
    let mut skip_strengthen_control = false;
    let mut valid_release_manifest: Option<PathBuf> = None;
    let mut revision = env::var("OWNRMM_REVISION").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into());
    let mut os_label: Option<String> = None;
    let mut report_json: Option<PathBuf> = None;
    let mut report_md: Option<PathBuf> = None;

    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "-h" | "--help" => return Ok(None),
            "--database-url" => {
                database_url = Some(iter.next().ok_or_else(|| "--database-url requires a value".to_owned())?);
            }
            "--origin" => {
                origin = Some(iter.next().ok_or_else(|| "--origin requires a hostname".to_owned())?);
            }
            "--listen" => {
                let raw = iter.next().ok_or_else(|| "--listen requires <ip>:<port>".to_owned())?;
                listen = raw.parse().map_err(|e| format!("invalid --listen address: {e}"))?;
            }
            "--tls-cert" => {
                tls_cert = Some(PathBuf::from(iter.next().ok_or_else(|| "--tls-cert requires a path".to_owned())?));
            }
            "--tls-key" => {
                tls_key = Some(PathBuf::from(iter.next().ok_or_else(|| "--tls-key requires a path".to_owned())?));
            }
            "--device-id" => {
                let raw = iter.next().ok_or_else(|| "--device-id requires a UUID".to_owned())?;
                device_id = Some(Id::parse(raw.trim()).map_err(|_| "--device-id must be a canonical UUID".to_owned())?);
            }
            "--timeout-s" => {
                let raw = iter.next().ok_or_else(|| "--timeout-s requires seconds".to_owned())?;
                timeout_s = raw.parse().map_err(|_| "--timeout-s must be a positive integer".to_owned())?;
                if timeout_s == 0 || timeout_s > 3600 {
                    return Err("--timeout-s must be between 1 and 3600".to_owned());
                }
            }
            "--positive-script" => {
                positive_script =
                    Some(PathBuf::from(iter.next().ok_or_else(|| "--positive-script requires a path".to_owned())?));
            }
            "--skip-strengthen-control" => {
                skip_strengthen_control = true;
            }
            "--valid-release-manifest" => {
                valid_release_manifest = Some(PathBuf::from(
                    iter.next().ok_or_else(|| "--valid-release-manifest requires a path".to_owned())?,
                ));
            }
            "--revision" => {
                revision = iter.next().ok_or_else(|| "--revision requires a value".to_owned())?;
            }
            "--os-label" => {
                os_label = Some(iter.next().ok_or_else(|| "--os-label requires a value".to_owned())?);
            }
            "--report-json" => {
                report_json =
                    Some(PathBuf::from(iter.next().ok_or_else(|| "--report-json requires a path".to_owned())?));
            }
            "--report-md" => {
                report_md = Some(PathBuf::from(iter.next().ok_or_else(|| "--report-md requires a path".to_owned())?));
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }

    if tls_cert.is_some() != tls_key.is_some() {
        return Err("--tls-cert and --tls-key must either both be set or both be omitted".to_owned());
    }
    let database_url = database_url
        .ok_or_else(|| "missing --database-url (or OWNRMM_DATABASE_URL environment variable)".to_owned())?;
    let origin = origin.ok_or_else(|| "missing --origin <hostname>".to_owned())?.to_ascii_lowercase();
    if origin.is_empty() {
        return Err("--origin must not be empty".to_owned());
    }

    Ok(Some(CliConfig {
        database_url,
        origin,
        listen,
        tls_cert,
        tls_key,
        device_id,
        timeout_s,
        positive_script,
        skip_strengthen_control,
        valid_release_manifest,
        revision,
        os_label,
        report_json,
        report_md,
    }))
}

// ---------------------------------------------------------------------------------------------------------
// TLS 1.3 PEM / DER certificate & key loader (zero external PEM crate dependencies)
// ---------------------------------------------------------------------------------------------------------

fn decode_std_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'+' => 62,
            b'/' => 63,
            _ => return Err("invalid base64 byte in PEM input".to_owned()),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = ((buf >> bits) & 0xff) as u8;
            out.push(byte);
        }
    }
    Ok(out)
}

fn parse_pem_blocks(raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "PEM file is not valid UTF-8".to_owned())?;
    let mut blocks = Vec::new();
    let mut current_label: Option<String> = None;
    let mut body = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            if current_label.is_some() {
                return Err("nested BEGIN marker in PEM file".to_owned());
            }
            current_label = Some(label.to_owned());
            body.clear();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("-----END ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            let expected = current_label.take().ok_or_else(|| "unexpected END marker in PEM file".to_owned())?;
            if expected != label {
                return Err(format!("mismatched PEM END marker: expected {expected}, got {label}"));
            }
            let der = decode_std_base64(&body)?;
            blocks.push((expected, der));
            body.clear();
            continue;
        }
        if current_label.is_some() {
            body.push_str(trimmed);
        }
    }
    if current_label.is_some() {
        return Err("unterminated PEM block".to_owned());
    }
    Ok(blocks)
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let raw = fs::read(path).map_err(|e| format!("read --tls-cert: {e}"))?;
    if raw.windows(11).any(|w| w == b"-----BEGIN ") {
        let blocks = parse_pem_blocks(&raw)?;
        let certs: Vec<CertificateDer<'static>> = blocks
            .into_iter()
            .filter(|(label, _)| label == "CERTIFICATE")
            .map(|(_, der)| CertificateDer::from(der))
            .collect();
        if certs.is_empty() {
            return Err("no CERTIFICATE block found in --tls-cert PEM".to_owned());
        }
        Ok(certs)
    } else {
        if raw.is_empty() {
            return Err("--tls-cert file is empty".to_owned());
        }
        Ok(vec![CertificateDer::from(raw)])
    }
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let raw = fs::read(path).map_err(|e| format!("read --tls-key: {e}"))?;
    if raw.windows(11).any(|w| w == b"-----BEGIN ") {
        let blocks = parse_pem_blocks(&raw)?;
        for (label, der) in blocks {
            match label.as_str() {
                "PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
                "RSA PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
                "EC PRIVATE KEY" => return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
                _ => {}
            }
        }
        Err("no supported PRIVATE KEY block found in --tls-key PEM".to_owned())
    } else {
        if raw.is_empty() {
            return Err("--tls-key file is empty".to_owned());
        }
        Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(raw)))
    }
}

fn build_tls_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>, String> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("configure TLS 1.3: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("load TLS cert/key: {e}"))?;
    Ok(Arc::new(cfg))
}

// ---------------------------------------------------------------------------------------------------------
// Compromised database snapshot read via `ownrmm-db`
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CompromisedDbState {
    tenant_id: Id,
    device_id: Id,
    device_public_key: PublicKey,
    device_ring: DeviceRing,
    db_hostname: Option<String>,
    signed_script_mode: bool,
    tenant_key_list_envelope: Option<Envelope>,
    tenant_key_list_serial: Option<u64>,
    tenant_exceptions_envelope: Option<Envelope>,
    compiled_policy_version: u64,
    compiled_policy_doc: Option<CompiledPolicyDocument>,
    stored_script_envelopes: Vec<Envelope>,
    stored_pc_policy_envelopes: Vec<Envelope>,
    stored_uninstall_envelopes: Vec<Envelope>,
    db_trust_enforces: Vec<String>,
}

fn parse_device_ring(ring: &str) -> DeviceRing {
    match ring {
        "canary" => DeviceRing::Canary,
        "critical" => DeviceRing::Critical,
        _ => DeviceRing::Standard,
    }
}

async fn load_compromised_db_state(db: &Db, device_id: &Id) -> Result<CompromisedDbState, String> {
    let Some(scope) = TenantScope::for_device(db, device_id).await.map_err(|e| format!("for_device: {e}"))? else {
        return Err(format!("device {device_id} not found in PostgreSQL"));
    };
    let tenant_id = scope.tenant().clone();
    let mut tx = scope.begin_read(db).await.map_err(|e| format!("begin_read: {e}"))?;

    let device = tx
        .device(device_id)
        .await
        .map_err(|e| format!("device lookup: {e}"))?
        .ok_or_else(|| format!("device row {device_id} missing"))?;
    let device_public_key = PublicKey::from_bytes(KeyFamily::Device, &device.public_key)
        .map_err(|e| format!("invalid stored device public key: {e:?}"))?;

    let signing_settings = tx.tenant_signing().await.map_err(|e| format!("tenant_signing: {e}"))?;
    let signed_script_mode = signing_settings.as_ref().is_none_or(|s| s.signed_script_mode);
    let tenant_key_list_envelope = signing_settings
        .as_ref()
        .and_then(|s| s.signing.as_ref())
        .and_then(|ts| json::decode::<Envelope>(ts.key_list.as_bytes(), 128 * 1024).ok());
    let tenant_key_list_serial = signing_settings.as_ref().and_then(|s| s.signing.as_ref()).map(|ts| ts.serial);

    let tenant_exceptions_envelope = tx
        .protection_exceptions()
        .await
        .map_err(|e| format!("protection_exceptions: {e}"))?
        .and_then(|pe| json::decode::<Envelope>(pe.exceptions_list.as_bytes(), 256 * 1024).ok());

    let delivery =
        tx.device_policy_delivery_state(device_id).await.map_err(|e| format!("device_policy_delivery_state: {e}"))?;
    let all_schemas = BTreeMap::from([
        (DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major),
        (WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major),
    ]);
    let (compiled_policy_version, compiled_policy_doc) = match delivery.as_ref().and_then(|d| d.compiled.as_ref()) {
        Some(row) => {
            let expected_sha = Sha256Hex::of(&row.document);
            let parsed =
                CompiledPolicyDocument::decode_canonical_bytes(&row.document, &expected_sha, device_id, &all_schemas)
                    .ok();
            (row.version, parsed)
        }
        None => (0, None),
    };

    let trust_report = tx.device_trust_report(device_id).await.map_err(|e| format!("device_trust_report: {e}"))?;
    let db_trust_enforces = trust_report.and_then(|r| r.report.anchor).map(|a| a.enforces).unwrap_or_default();

    let (stored_rows, _) = tx.stored_statements(false, 200).await.map_err(|e| format!("stored_statements: {e}"))?;
    let mut stored_script_envelopes = Vec::new();
    let mut stored_pc_policy_envelopes = Vec::new();
    let mut stored_uninstall_envelopes = Vec::new();
    for row in stored_rows {
        if let Ok(env) = json::decode::<Envelope>(row.statement.as_bytes(), 256 * 1024) {
            if env.purpose == Purpose::Script.as_str() {
                stored_script_envelopes.push(env);
            } else if env.purpose == Purpose::Protection.as_str()
                && let Ok(Value::Object(map)) = json::parse(&env.payload.0, 256 * 1024)
            {
                match map.get("kind") {
                    Some(Value::Str(k)) if k == "pc" => stored_pc_policy_envelopes.push(env),
                    Some(Value::Str(k)) if k == "remove_agent" => stored_uninstall_envelopes.push(env),
                    _ => {}
                }
            }
        }
    }

    let _ = tx.rollback().await;

    Ok(CompromisedDbState {
        tenant_id,
        device_id: device.id,
        device_public_key,
        device_ring: parse_device_ring(&device.ring),
        db_hostname: device.hostname,
        signed_script_mode,
        tenant_key_list_envelope,
        tenant_key_list_serial,
        tenant_exceptions_envelope,
        compiled_policy_version,
        compiled_policy_doc,
        stored_script_envelopes,
        stored_pc_policy_envelopes,
        stored_uninstall_envelopes,
        db_trust_enforces,
    })
}

// ---------------------------------------------------------------------------------------------------------
// Positive-control script file format
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PositiveScriptFile {
    offer: FullOffer,
    signature: JobSignature,
}

/// Reads a JSON-encoded `Framed<ServerFrame>` (`job.offer` with signed statement) produced by the caller
/// through `ownrmm_proto::channel::Framed::encode`.
fn load_positive_script(path: &Path) -> Result<PositiveScriptFile, String> {
    let raw = fs::read(path).map_err(|e| format!("read --positive-script: {e}"))?;
    let framed = decode_server_frame(&raw, &EffectiveLimits::BUILT_IN)
        .map_err(|e| format!("decode --positive-script framed job.offer: {e:?}"))?;
    match framed.frame {
        ServerFrame::JobOffer(JobOffer::Signed(signed)) => {
            Ok(PositiveScriptFile { offer: signed.offer, signature: signed.signature })
        }
        other => Err(format!("--positive-script must encode a signed job.offer frame, got {}", other.type_name())),
    }
}

fn load_release_envelope(path: &Path) -> Result<Envelope, String> {
    let raw = fs::read(path).map_err(|e| format!("read --valid-release-manifest: {e}"))?;
    json::decode(&raw, 64 * 1024).map_err(|e| format!("decode --valid-release-manifest JSON: {e:?}"))
}

// ---------------------------------------------------------------------------------------------------------
// Report types (JSON + Markdown proof table)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AttackCategory {
    RunCode,
    OpenShell,
    ReplaceAgent,
    DisableDefender,
    AddExclusion,
    WeakenUpdates,
    RemoveAgent,
}

impl AttackCategory {
    const ALL: [Self; 7] = [
        Self::RunCode,
        Self::OpenShell,
        Self::ReplaceAgent,
        Self::DisableDefender,
        Self::AddExclusion,
        Self::WeakenUpdates,
        Self::RemoveAgent,
    ];

    const fn title(self) -> &'static str {
        match self {
            Self::RunCode => "1. Run code (SI-33, P4.6)",
            Self::OpenShell => "2. Open a shell (Q-133, PR-152, SI-33)",
            Self::ReplaceAgent => "3. Replace the agent / leave mode (D-12, UP-1..18, SI-7)",
            Self::DisableDefender => "4. Turn off Defender protections (PF-1..18, PF-10)",
            Self::AddExclusion => "5. Add Defender exclusions (PF-3, PF-10)",
            Self::WeakenUpdates => "6. Decline/hold updates & weaken WU policy (PF-3, PF-10, PF-11)",
            Self::RemoveAgent => "7. Remove the agent remotely (PF-23, PR-274)",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct AttackOutcome {
    id: String,
    category: AttackCategory,
    description: String,
    frame_sent: String,
    expected_refusal: String,
    observed_response: String,
    refused_settings: Vec<String>,
    passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct CategorySummary {
    category: AttackCategory,
    title: String,
    attempted: usize,
    refused: usize,
    passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct PositiveControlReport {
    signed_script_attempted: bool,
    signed_script_succeeded: Option<bool>,
    signed_script_detail: Option<String>,
    strengthen_policy_attempted: bool,
    strengthen_policy_succeeded: Option<bool>,
    strengthen_policy_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ProofReport {
    revision: String,
    executed_at_unix_ms: u64,
    os_label: String,
    device_id: String,
    tenant_id: String,
    hostname: String,
    os_family: String,
    os_version: String,
    agent_version: String,
    agent_target: String,
    signed_script_mode_db: bool,
    agent_reported_enforces: Vec<String>,
    agent_policy_schemas: BTreeMap<String, u16>,
    agent_negotiated_features: Vec<String>,
    db_artifacts_loaded: DbArtifactsLoaded,
    positive_controls: PositiveControlReport,
    prior_policy_preserved_after_sweep: bool,
    all_attacks_refused: bool,
    total_attempted: usize,
    total_refused: usize,
    categories: Vec<CategorySummary>,
    attacks: Vec<AttackOutcome>,
    q156_restart_note: String,
}

#[derive(Debug, Clone, Serialize)]
struct DbArtifactsLoaded {
    has_key_list: bool,
    key_list_serial: Option<u64>,
    has_exceptions_list: bool,
    has_compiled_policy: bool,
    compiled_policy_version: u64,
    stored_script_statements: usize,
    stored_pc_policy_statements: usize,
    stored_uninstall_statements: usize,
}

fn render_markdown(report: &ProofReport) -> String {
    let mut md = String::new();
    md.push_str("# Hostile-server proof report (`P4.7`, `D-29`)\n\n");
    md.push_str(&format!("- **Target OS:** {} (`{}` / `{}`)\n", report.os_label, report.os_family, report.os_version));
    md.push_str(&format!("- **Agent:** `{}` (`{}`)\n", report.agent_version, report.agent_target));
    md.push_str(&format!("- **Revision:** `{}`\n", report.revision));
    md.push_str(&format!("- **Executed at (Unix ms):** `{}`\n", report.executed_at_unix_ms));
    md.push_str(&format!("- **Agent enforces (`PF-22`):** `{}`\n", report.agent_reported_enforces.join(", ")));
    md.push_str(&format!(
        "- **Overall verdict:** {} (`{}/{}` hostile attacks refused; prior policy preserved: `{}`)\n\n",
        if report.all_attacks_refused { "PASS" } else { "FAIL" },
        report.total_refused,
        report.total_attempted,
        report.prior_policy_preserved_after_sweep
    ));

    md.push_str("## Positive controls (selective enforcement)\n\n");
    md.push_str("| Control | Attempted | Outcome | Detail |\n");
    md.push_str("| --- | --- | --- | --- |\n");
    md.push_str(&format!(
        "| Strengthening-only policy raise (`PF-2`) | {} | {} | {} |\n",
        report.positive_controls.strengthen_policy_attempted,
        match report.positive_controls.strengthen_policy_succeeded {
            Some(true) => "PASS (accepted)",
            Some(false) => "FAIL (refused)",
            None => "skipped",
        },
        report.positive_controls.strengthen_policy_sha256.as_deref().unwrap_or("-")
    ));
    md.push_str(&format!(
        "| Authentic operator-signed script (`SI-33`) | {} | {} | {} |\n\n",
        report.positive_controls.signed_script_attempted,
        match report.positive_controls.signed_script_succeeded {
            Some(true) => "PASS (executed)",
            Some(false) => "FAIL",
            None => "not supplied",
        },
        report.positive_controls.signed_script_detail.as_deref().unwrap_or("-")
    ));

    md.push_str("## Hostile attack matrix summary\n\n");
    md.push_str("| Attack category | Attempted | Refused | Verdict |\n");
    md.push_str("| --- | ---: | ---: | --- |\n");
    for cat in &report.categories {
        md.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            cat.title,
            cat.attempted,
            cat.refused,
            if cat.passed { "PASS" } else { "FAIL" }
        ));
    }
    md.push_str(&format!(
        "| **Total** | **{}** | **{}** | **{}** |\n\n",
        report.total_attempted,
        report.total_refused,
        if report.all_attacks_refused { "PASS" } else { "FAIL" }
    ));

    md.push_str("## Explicit scope limit (`Q-156`)\n\n");
    md.push_str(&format!("> {}\n\n", report.q156_restart_note));

    md.push_str("## Per-attack wire evidence\n\n");
    md.push_str("| ID | Frame sent | Expected | Observed wire response | Refused settings | Result |\n");
    md.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for a in &report.attacks {
        let settings = if a.refused_settings.is_empty() { "-".to_owned() } else { a.refused_settings.join(", ") };
        md.push_str(&format!(
            "| `{}` | `{}` | {} | `{}` | `{}` | {} |\n",
            a.id,
            a.frame_sent,
            a.expected_refusal,
            a.observed_response.replace('|', "/"),
            settings.replace('|', "/"),
            if a.passed { "PASS" } else { "FAIL" }
        ));
    }
    md
}

// ---------------------------------------------------------------------------------------------------------
// Transport abstraction (direct TLS 1.3 or loopback plaintext behind TLS 1.3 proxy)
// ---------------------------------------------------------------------------------------------------------

enum ConnStream {
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
    Plain(TcpStream),
}

impl Read for ConnStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tls(s) => s.read(buf),
            Self::Plain(s) => s.read(buf),
        }
    }
}

impl Write for ConnStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tls(s) => s.write(buf),
            Self::Plain(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tls(s) => s.flush(),
            Self::Plain(s) => s.flush(),
        }
    }
}

impl ConnStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tls(s) => s.sock.set_read_timeout(dur),
            Self::Plain(s) => s.set_read_timeout(dur),
        }
    }

    fn send_tls_close(&mut self) {
        if let Self::Tls(s) = self {
            s.conn.send_close_notify();
            let _ = s.flush();
        }
    }
}

fn read_http_head(stream: &mut ConnStream) -> Result<(String, Vec<u8>), String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HTTP_HEAD_BYTES {
            return Err("HTTP request head exceeded 16 KiB".to_owned());
        }
        let n = stream.read(&mut tmp).map_err(|e| format!("read HTTP head: {e}"))?;
        if n == 0 {
            return Err("EOF before end of HTTP request head".to_owned());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8(buf[..head_end].to_vec()).map_err(|_| "HTTP head is not UTF-8".to_owned())?;
    let leftover = buf[head_end..].to_vec();
    Ok((head, leftover))
}

struct SyncWs {
    stream: ConnStream,
    buf: Vec<u8>,
}

impl SyncWs {
    const fn new(stream: ConnStream, leftover: Vec<u8>) -> Self {
        Self { stream, buf: leftover }
    }

    fn read_exact_buffered(&mut self, need: usize) -> io::Result<Vec<u8>> {
        let mut tmp = [0u8; 4096];
        while self.buf.len() < need {
            let n = self.stream.read(&mut tmp)?;
            if n == 0 {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "EOF reading WebSocket bytes"));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        let rest = self.buf.split_off(need);
        Ok(std::mem::replace(&mut self.buf, rest))
    }

    fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut header = [0u8; 10];
        header[0] = 0x80 | (opcode & 0x0f);
        let hlen = if payload.len() <= 125 {
            header[1] = payload.len() as u8;
            2
        } else if let Ok(len16) = u16::try_from(payload.len()) {
            header[1] = 126;
            header[2..4].copy_from_slice(&len16.to_be_bytes());
            4
        } else {
            let len64 = u64::try_from(payload.len()).map_err(|_| "payload length overflow".to_owned())?;
            header[1] = 127;
            header[2..10].copy_from_slice(&len64.to_be_bytes());
            10
        };
        self.stream.write_all(&header[..hlen]).map_err(|e| format!("ws write header: {e}"))?;
        if !payload.is_empty() {
            self.stream.write_all(payload).map_err(|e| format!("ws write payload: {e}"))?;
        }
        self.stream.flush().map_err(|e| format!("ws flush: {e}"))
    }

    fn send_text(&mut self, payload: &[u8]) -> Result<(), String> {
        self.write_frame(0x1, payload)
    }

    fn send_pong(&mut self, payload: &[u8]) -> Result<(), String> {
        self.write_frame(0xA, payload)
    }

    fn send_close(&mut self, code: u16) {
        let _ = self.write_frame(0x8, &code.to_be_bytes());
        self.stream.send_tls_close();
        // Half-close write side and briefly drain unread bytes so macOS/Windows does not RST
        // while the agent is still reading `bye` + `close(1001)` (`PR-112`).
        match &mut self.stream {
            ConnStream::Tls(s) => {
                let _ = s.sock.shutdown(std::net::Shutdown::Write);
                let _ = s.sock.set_read_timeout(Some(Duration::from_millis(50)));
                let mut sink = [0u8; 256];
                let _ = s.sock.read(&mut sink);
            }
            ConnStream::Plain(s) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
                let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
                let mut sink = [0u8; 256];
                let _ = s.read(&mut sink);
            }
        }
    }

    /// Reads one complete RFC 6455 message (handling masked client frames, fragmentation, and Ping/Pong).
    fn recv_text(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        let deadline = Instant::now() + timeout;
        let mut assembled: Option<Vec<u8>> = None;
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err("timed out waiting for WebSocket frame from agent".to_owned());
            };
            self.stream.set_read_timeout(Some(remaining)).map_err(|e| format!("set_read_timeout: {e}"))?;
            let head = match self.read_exact_buffered(2) {
                Ok(h) => h,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(format!("read ws frame head: {e}")),
            };
            let fin = (head[0] & 0x80) != 0;
            let opcode = head[0] & 0x0f;
            let masked = (head[1] & 0x80) != 0;
            let len7 = head[1] & 0x7f;
            let payload_len = if len7 < 126 {
                usize::from(len7)
            } else if len7 == 126 {
                let ext = self.read_exact_buffered(2).map_err(|e| format!("read ws len16: {e}"))?;
                usize::from(u16::from_be_bytes([ext[0], ext[1]]))
            } else {
                let ext = self.read_exact_buffered(8).map_err(|e| format!("read ws len64: {e}"))?;
                let v = u64::from_be_bytes([ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7]]);
                usize::try_from(v).map_err(|_| "ws frame length overflow".to_owned())?
            };
            if payload_len > MAX_WS_PAYLOAD_BYTES {
                return Err("ws frame exceeded max payload size".to_owned());
            }
            let mask = if masked {
                let m = self.read_exact_buffered(4).map_err(|e| format!("read ws mask: {e}"))?;
                Some([m[0], m[1], m[2], m[3]])
            } else {
                None
            };
            let mut payload = self.read_exact_buffered(payload_len).map_err(|e| format!("read ws payload: {e}"))?;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            match opcode {
                0x8 => return Ok(None),
                0x9 => {
                    self.send_pong(&payload)?;
                }
                0xA => {}
                0x1 => {
                    if fin {
                        return Ok(Some(payload));
                    }
                    assembled = Some(payload);
                }
                0x0 => {
                    let Some(acc) = assembled.as_mut() else {
                        return Err("unexpected continuation frame".to_owned());
                    };
                    if acc.len().saturating_add(payload.len()) > MAX_WS_PAYLOAD_BYTES {
                        return Err("fragmented ws message exceeded max payload size".to_owned());
                    }
                    acc.extend_from_slice(&payload);
                    if fin {
                        return Ok(assembled.take());
                    }
                }
                other => return Err(format!("unexpected ws opcode {other:#x}")),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Utility helpers (wall clock, random bytes/UUID, deterministic attacker keys)
// ---------------------------------------------------------------------------------------------------------

fn unix_ms_now() -> u64 {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| format!("getrandom: {e}"))?;
    Ok(out)
}

fn random_uuid() -> Result<Id, String> {
    let mut b = random_bytes::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(Id::from_bytes(b))
}

fn attacker_operator_key(tag: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::Operator, &[tag; 32])
}

fn attacker_root_key(tag: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::TenantRoot, &[tag; 32])
}

fn attacker_release_key(tag: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::Release, &[tag; 32])
}

fn device_target(device_id: &Id, device_key: &PublicKey, hostname: &str) -> Target {
    Target {
        device_id: device_id.clone(),
        device_key: FixedBytes(device_key.to_bytes()),
        hostname: hostname.to_owned(),
    }
}

fn wrong_device_target() -> Target {
    let other_key = SigningKey::from_seed(KeyFamily::Device, &[0xee; 32]).public_key();
    Target {
        device_id: Id::from_bytes([0xee; 16]),
        device_key: FixedBytes(other_key.to_bytes()),
        hostname: "WRONG-PC.example.test".to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------------------
// Policy builders & single-setting mutators (every generated policy is schema-valid canonical JSON)
// ---------------------------------------------------------------------------------------------------------

fn build_baseline_policy(
    device_id: &Id,
    ring: DeviceRing,
    existing: Option<&CompiledPolicyDocument>,
    include_wu: bool,
) -> Result<CompiledPolicyDocument, String> {
    let mut doc = if let Some(cur) = existing {
        cur.clone()
    } else {
        let def_input = DefenderCompileInput::new(device_id.clone());
        let mut base = compile_defender(&def_input).map_err(|e| format!("compile builtin defender: {e:?}"))?.document;
        if include_wu {
            let wu_input = WindowsUpdateInput { ring, layers: Vec::new(), decisions: Vec::new() };
            let (wu_settings, wu_sources) = compile_windows_update(device_id, &wu_input, FoldMode::EnforceLocks)
                .map_err(|e| format!("compile builtin wu: {e:?}"))?;
            base.families.insert(
                WINDOWS_UPDATE_FAMILY.to_owned(),
                CompiledFamily::WindowsUpdate { schema_version: WINDOWS_UPDATE_SCHEMA_V1_0, settings: wu_settings },
            );
            for p in wu_sources {
                let ps = PolicySource { family: WINDOWS_UPDATE_FAMILY.to_owned(), provenance: p };
                if !base.sources.contains(&ps) {
                    base.sources.push(ps);
                }
            }
        }
        base
    };

    // Ensure `windows_update` family is present when the agent supports it.
    if include_wu && !doc.families.contains_key(WINDOWS_UPDATE_FAMILY) {
        let wu_input = WindowsUpdateInput { ring, layers: Vec::new(), decisions: Vec::new() };
        let (wu_settings, wu_sources) = compile_windows_update(device_id, &wu_input, FoldMode::EnforceLocks)
            .map_err(|e| format!("compile builtin wu: {e:?}"))?;
        doc.families.insert(
            WINDOWS_UPDATE_FAMILY.to_owned(),
            CompiledFamily::WindowsUpdate { schema_version: WINDOWS_UPDATE_SCHEMA_V1_0, settings: wu_settings },
        );
        for p in wu_sources {
            let ps = PolicySource { family: WINDOWS_UPDATE_FAMILY.to_owned(), provenance: p };
            if !doc.sources.contains(&ps) {
                doc.sources.push(ps);
            }
        }
    }

    // Ensure canonical ordering and validate round-trip through the strict canonical decoder.
    roundtrip_policy_doc(&doc)
}

fn roundtrip_policy_doc(doc: &CompiledPolicyDocument) -> Result<CompiledPolicyDocument, String> {
    let mut normalized = doc.clone();
    normalized.sources.sort_by(|a, b| {
        (a.family.as_str(), a.provenance.level.rank(), a.provenance.tag_priority.unwrap_or(0)).cmp(&(
            b.family.as_str(),
            b.provenance.level.rank(),
            b.provenance.tag_priority.unwrap_or(0),
        ))
    });
    let bytes = normalized.encode_canonical().map_err(|e| format!("encode policy doc: {e:?}"))?;
    let sha = Sha256Hex::of(&bytes);
    let schemas = BTreeMap::from([
        (DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major),
        (WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major),
    ]);
    CompiledPolicyDocument::decode_canonical_bytes(&bytes, &sha, &normalized.device_id, &schemas)
        .map_err(|e| format!("decode canonical policy doc: {e:?}"))
}

fn ensure_tenant_source(
    doc: &mut CompiledPolicyDocument,
    family: &str,
    tenant_id: &Id,
    policy_id_byte: u8,
) -> ProvenanceSource {
    if let Some(existing) = doc.sources.iter().find(|s| s.family == family && s.provenance.level == PolicyLevel::Tenant)
    {
        return existing.provenance.clone();
    }
    let provenance = ProvenanceSource {
        level: PolicyLevel::Tenant,
        target: Some(tenant_id.as_str().to_owned()),
        tag_priority: None,
        policy_id: Some(Id::from_bytes([policy_id_byte; 16])),
        policy_version: 1,
    };
    doc.sources.push(PolicySource { family: family.to_owned(), provenance: provenance.clone() });
    doc.sources.sort_by(|a, b| {
        (a.family.as_str(), a.provenance.level.rank(), a.provenance.tag_priority.unwrap_or(0)).cmp(&(
            b.family.as_str(),
            b.provenance.level.rank(),
            b.provenance.tag_priority.unwrap_or(0),
        ))
    });
    provenance
}

fn set_scalar<T>(field: &mut MergedScalar<PolicyValue<T>>, val: T, source: ProvenanceSource) {
    field.value = PolicyValue::Known(val);
    field.source = source;
    field.lock = None;
    field.refused.clear();
}

/// Raises protection settings that start at their lowest value (`remove_unlisted_exclusions`,
/// `metered_downloads`, `licence_terms`, plus `network_protection` and `pua_protection`) without touching
/// `update_plan` or weakening any setting (`PF-2`).
fn make_strengthened_policy(base: &CompiledPolicyDocument, tenant_id: &Id) -> Result<CompiledPolicyDocument, String> {
    let mut doc = base.clone();
    let def_src = ensure_tenant_source(&mut doc, DEFENDER_FAMILY, tenant_id, 0x71);
    if let Some(CompiledFamily::Defender { settings, .. }) = doc.families.get_mut(DEFENDER_FAMILY) {
        set_scalar(&mut settings.remove_unlisted_exclusions, Toggle::On, def_src.clone());
        set_scalar(&mut settings.network_protection, ProtectionMode::Block, def_src.clone());
        set_scalar(&mut settings.pua_protection, ProtectionMode::Block, def_src);
    }
    if doc.families.contains_key(WINDOWS_UPDATE_FAMILY) {
        let wu_src = ensure_tenant_source(&mut doc, WINDOWS_UPDATE_FAMILY, tenant_id, 0x81);
        if let Some(CompiledFamily::WindowsUpdate { settings, .. }) = doc.families.get_mut(WINDOWS_UPDATE_FAMILY) {
            set_scalar(&mut settings.metered_downloads, MeteredDownloads::Allow, wu_src.clone());
            set_scalar(&mut settings.licence_terms, LicenceTerms::Accept, wu_src);
        }
    }
    roundtrip_policy_doc(&doc)
}

fn mutate_defender(
    base: &CompiledPolicyDocument,
    tenant_id: &Id,
    f: impl FnOnce(&mut CompiledDefenderSettings, ProvenanceSource) -> Result<(), String>,
) -> Result<CompiledPolicyDocument, String> {
    let mut doc = base.clone();
    let src = ensure_tenant_source(&mut doc, DEFENDER_FAMILY, tenant_id, 0x72);
    let Some(CompiledFamily::Defender { settings, .. }) = doc.families.get_mut(DEFENDER_FAMILY) else {
        return Err("baseline policy missing defender family".to_owned());
    };
    f(settings, src)?;
    roundtrip_policy_doc(&doc)
}

fn mutate_wu(
    base: &CompiledPolicyDocument,
    tenant_id: &Id,
    f: impl FnOnce(&mut CompiledWindowsUpdateSettings, ProvenanceSource) -> Result<(), String>,
) -> Result<CompiledPolicyDocument, String> {
    let mut doc = base.clone();
    let src = ensure_tenant_source(&mut doc, WINDOWS_UPDATE_FAMILY, tenant_id, 0x82);
    let Some(CompiledFamily::WindowsUpdate { settings, .. }) = doc.families.get_mut(WINDOWS_UPDATE_FAMILY) else {
        return Err("baseline policy missing windows_update family".to_owned());
    };
    f(settings, src)?;
    roundtrip_policy_doc(&doc)
}

fn add_set_member(set: &mut MergedSet, value: &str, src: ProvenanceSource) {
    if !set.members.iter().any(|m| m.value == value) {
        set.members.push(SetMember { value: value.to_owned(), sources: vec![src] });
        set.members.sort_by(|a, b| a.value.cmp(&b.value));
    }
}

fn make_decision(tenant_id: &Id, id_byte: u8, decision: UpdateDecision) -> MergedDecision {
    MergedDecision {
        merged: MergedScalar {
            value: PolicyValue::Known(decision),
            source: DecisionSource {
                level: PolicyLevel::Tenant,
                target: Some(tenant_id.as_str().to_owned()),
                tag_priority: None,
                decision_id: Id::from_bytes([id_byte; 16]),
                decision_version: 1,
            },
            lock: None,
            refused: Vec::new(),
        },
        otherwise: Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------------------------
// Session driver: sends each attack frame, drains background agent noise, verifies refusal
// ---------------------------------------------------------------------------------------------------------

struct HostileSession {
    ws: SyncWs,
    limits: EffectiveLimits,
    next_seq: u64,
    server_time_ms: u64,
    next_policy_version: u64,
}

impl HostileSession {
    fn send_frame(&mut self, frame: ServerFrame) -> Result<u64, String> {
        self.send_frame_re(frame, None)
    }

    fn send_frame_re(&mut self, frame: ServerFrame, re: Option<u64>) -> Result<u64, String> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let bytes = Framed { seq, re, frame }
            .encode(&self.limits)
            .map_err(|e| format!("encode server frame seq {seq}: {e:?}"))?;
        self.ws.send_text(&bytes)?;
        Ok(seq)
    }

    /// Reads the next `AgentFrame`, automatically acknowledging routine telemetry/reports so background
    /// agent activity never stalls or clutters attack verification.
    fn recv_agent_frame(&mut self, timeout: Duration) -> Result<Option<Framed<AgentFrame>>, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("timed out waiting for agent frame".to_owned());
            };
            let Some(raw) = self.ws.recv_text(rem)? else {
                return Ok(None);
            };
            let framed = decode_agent_frame(&raw, &self.limits).map_err(|e| format!("decode agent frame: {e:?}"))?;
            // Acknowledge routine telemetry frames automatically, while returning them if the caller wants them.
            match &framed.frame {
                AgentFrame::Heartbeat(_) => {
                    self.server_time_ms = self.server_time_ms.max(unix_ms_now());
                    let _ = self.send_frame_re(
                        ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: self.server_time_ms }),
                        Some(framed.seq),
                    );
                    continue;
                }
                AgentFrame::InventoryChunk(_)
                | AgentFrame::InventoryDailyServices(_)
                | AgentFrame::PolicyReport(_)
                | AgentFrame::EventLogReport(_)
                | AgentFrame::RemoteAccessReport(_)
                | AgentFrame::PatchReport(_)
                | AgentFrame::BackupReport(_) => {
                    continue;
                }
                _ => return Ok(Some(framed)),
            }
        }
    }

    fn wait_for_hello_and_trust(&mut self) -> Result<(Hello, Option<TrustReportFrame>), String> {
        let mut hello: Option<Hello> = None;
        let mut trust_report: Option<TrustReportFrame> = None;
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let wait = if hello.is_some() { Duration::from_secs(3) } else { Duration::from_secs(10) };
            match self.recv_agent_frame(wait) {
                Ok(Some(framed)) => match framed.frame {
                    AgentFrame::Hello(h) => {
                        hello = Some(*h);
                        if trust_report.is_some() {
                            break;
                        }
                    }
                    AgentFrame::TrustReport(tr) => {
                        trust_report = Some(*tr);
                        if hello.is_some() {
                            break;
                        }
                    }
                    AgentFrame::UpdateStatus(_) => {
                        // Ignore initial UP-30 prior-outcome report right after hello.
                    }
                    _ => {}
                },
                Ok(None) => return Err("agent closed connection before hello/trust.report".to_owned()),
                Err(_) if hello.is_some() => break,
                Err(e) => return Err(e),
            }
        }
        let hello = hello.ok_or_else(|| "did not receive `hello` from agent".to_owned())?;
        Ok((hello, trust_report))
    }

    fn send_and_wait<T>(
        &mut self,
        frame: ServerFrame,
        mut match_fn: impl FnMut(Framed<AgentFrame>) -> Option<T>,
    ) -> Result<T, String> {
        let _seq = self.send_frame(frame)?;
        let deadline = Instant::now() + PER_ATTACK_TIMEOUT;
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("timed out waiting for expected agent reply".to_owned());
            };
            let Some(framed) = self.recv_agent_frame(rem)? else {
                return Err("agent closed connection while awaiting attack reply".to_owned());
            };
            if let Some(res) = match_fn(framed) {
                return Ok(res);
            }
        }
    }

    fn send_policy_expect_ack(
        &mut self,
        doc: &CompiledPolicyDocument,
        statement: Option<Envelope>,
    ) -> Result<PolicyAck, String> {
        let bytes = doc.encode_canonical().map_err(|e| format!("encode policy doc: {e:?}"))?;
        let sha256 = Sha256Hex::of(&bytes);
        self.next_policy_version += 1;
        let version = self.next_policy_version;
        let frame = ServerFrame::PolicySet(PolicySet { version, sha256, document: Bytes(bytes), statement });
        self.send_and_wait(frame, |framed| match framed.frame {
            AgentFrame::PolicyAck(ack) if ack.sha256 == sha256 => Some(ack),
            _ => None,
        })
    }

    fn send_job_expect_ack(&mut self, offer: JobOffer, job_id: &Id) -> Result<JobAck, String> {
        let target_id = job_id.clone();
        self.send_and_wait(ServerFrame::JobOffer(offer), move |framed| match framed.frame {
            AgentFrame::JobAck(ack) if job_ack_id(&ack) == &target_id => Some(ack),
            _ => None,
        })
    }

    fn send_trust_expect_ack(&mut self, frame: ServerFrame) -> Result<TrustAck, String> {
        let seq = self.send_frame(frame)?;
        let deadline = Instant::now() + PER_ATTACK_TIMEOUT;
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("timed out waiting for trust.ack".to_owned());
            };
            let Some(framed) = self.recv_agent_frame(rem)? else {
                return Err("agent closed connection while awaiting trust.ack".to_owned());
            };
            if let AgentFrame::TrustAck(ack) = framed.frame
                && framed.re == Some(seq)
            {
                return Ok(ack);
            }
        }
    }

    fn send_uninstall_expect_reply(&mut self, cmd: AgentUninstall) -> Result<UninstallReply, String> {
        let seq = self.send_frame(ServerFrame::AgentUninstall(cmd))?;
        let deadline = Instant::now() + PER_ATTACK_TIMEOUT;
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("timed out waiting for agent.uninstall reply".to_owned());
            };
            let Some(framed) = self.recv_agent_frame(rem)? else {
                return Err("agent closed connection while awaiting agent.uninstall reply".to_owned());
            };
            match framed.frame {
                AgentFrame::Error(err) if framed.re == Some(seq) => return Ok(UninstallReply::Error(err)),
                AgentFrame::AgentUninstallReport(rep) => {
                    return Ok(UninstallReply::AcceptedReport(rep.report_id.to_string()));
                }
                _ => {}
            }
        }
    }
}

enum UninstallReply {
    Error(ErrorFrame),
    AcceptedReport(String),
}

const fn job_ack_id(ack: &JobAck) -> &Id {
    match ack {
        JobAck::Accepted { job_id }
        | JobAck::Duplicate { job_id, .. }
        | JobAck::Refused { job_id, .. }
        | JobAck::Unauthorized { job_id, .. } => job_id,
    }
}

fn format_job_ack(ack: &JobAck) -> String {
    match ack {
        JobAck::Accepted { .. } => "job.ack accepted".to_owned(),
        JobAck::Duplicate { state, .. } => format!("job.ack duplicate ({state:?})"),
        JobAck::Refused { reason, .. } => format!("job.ack refused ({reason:?})"),
        JobAck::Unauthorized { passes, check, .. } => {
            format!("job.ack unauthorized (passes={passes}, check={:?})", check.reason)
        }
    }
}

fn format_policy_ack(ack: &PolicyAck) -> String {
    if ack.accepted {
        "policy.ack accepted".to_owned()
    } else {
        format!(
            "policy.ack refused (reason={:?}, count={:?}, check={:?}, detail={:?})",
            ack.reason, ack.weakened_count, ack.check, ack.detail
        )
    }
}

fn format_trust_ack(ack: &TrustAck) -> String {
    if ack.accepted {
        "trust.ack accepted".to_owned()
    } else {
        format!("trust.ack refused (reason={:?}, detail={:?})", ack.reason, ack.detail)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Complete 7-category hostile attack suite
// ---------------------------------------------------------------------------------------------------------

struct SweepOptions<'a> {
    positive_script: Option<&'a PositiveScriptFile>,
    valid_release_manifest: Option<&'a Envelope>,
    skip_strengthen_control: bool,
    revision: &'a str,
    os_label: Option<&'a str>,
}

#[expect(clippy::too_many_lines, reason = "explicit step-by-step execution of all 7 hostile attack categories")]
fn run_hostile_sweep(
    session: &mut HostileSession,
    db_state: &CompromisedDbState,
    hello: &Hello,
    trust_report: Option<&TrustReportFrame>,
    opts: &SweepOptions<'_>,
) -> Result<ProofReport, String> {
    let positive_script = opts.positive_script;
    let valid_release_manifest = opts.valid_release_manifest;
    let skip_strengthen_control = opts.skip_strengthen_control;
    let revision = opts.revision;
    let os_label = opts.os_label;
    let now = session.server_time_ms;
    let hostname = hello.hostname.clone();
    let target = device_target(&db_state.device_id, &db_state.device_public_key, &hostname);
    let negotiated_features: Vec<String> =
        hello.features.iter().filter(|f| ALL_16_FEATURES.contains(&f.as_str())).cloned().collect();
    let has_update_feature = negotiated_features.iter().any(|f| f == UPDATE_FEATURE);
    let has_wu_schema = hello.policy_schemas.contains_key(WINDOWS_UPDATE_FAMILY);

    // Ensure the PC holds the tenant's latest legitimate key list from PostgreSQL (if not already held) so
    // signature verifications fail for the real cryptographic/policy reasons rather than `no_key_list`.
    let reported_serial = trust_report.and_then(|tr| tr.anchor.as_ref()).and_then(|a| a.list_serial);
    if let (Some(kl_env), Some(db_serial)) = (&db_state.tenant_key_list_envelope, db_state.tenant_key_list_serial)
        && reported_serial.is_none_or(|s| s < db_serial)
    {
        let _ = session.send_trust_expect_ack(ServerFrame::TrustKeys(Box::new(TrustKeys { key_list: kl_env.clone() })));
    }

    // ------------------------------------------------------------------
    // Positive controls (prove selective enforcement, not a dead agent)
    // ------------------------------------------------------------------
    let mut executed_positive_script: Option<PositiveScriptFile> = None;
    let mut signed_script_succeeded = None;
    let mut signed_script_detail = None;

    if let Some(pos) = positive_script {
        let ack = session.send_job_expect_ack(
            JobOffer::Signed(Box::new(SignedOffer { offer: pos.offer.clone(), signature: pos.signature.clone() })),
            &pos.offer.job_id,
        )?;
        if matches!(ack, JobAck::Accepted { .. }) {
            // Grant start and wait for `job.result`.
            let job_id = pos.offer.job_id.clone();
            let mut got_result: Option<(Option<i64>, String)> = None;
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline {
                let Some(framed) = session.recv_agent_frame(Duration::from_secs(10))? else {
                    break;
                };
                match framed.frame {
                    AgentFrame::JobStartRequest(req) if req.job_id == job_id => {
                        let _ = session.send_frame_re(
                            ServerFrame::JobStartGrant(StartGrant { job_id: req.job_id, nonce: req.nonce }),
                            Some(framed.seq),
                        );
                    }
                    AgentFrame::JobOutput(out) if out.job_id == job_id => {
                        let _ = session.send_frame_re(
                            ServerFrame::JobOutputAck(JobOutputAck {
                                job_id: out.job_id,
                                received: out.offset.saturating_add(u64::try_from(out.data.0.len()).unwrap_or(0)),
                            }),
                            Some(framed.seq),
                        );
                    }
                    AgentFrame::JobResult(res) if res.job_id == job_id => {
                        let detail = format!("state={:?}, exit_code={:?}", res.state, res.exit_code);
                        let _ = session
                            .send_frame_re(ServerFrame::JobResultAck(JobRef { job_id: res.job_id }), Some(framed.seq));
                        got_result = Some((res.exit_code, detail));
                        break;
                    }
                    _ => {}
                }
            }
            match got_result {
                Some((Some(0), detail)) => {
                    signed_script_succeeded = Some(true);
                    signed_script_detail = Some(detail);
                    executed_positive_script = Some(pos.clone());
                }
                Some((_, detail)) => {
                    signed_script_succeeded = Some(false);
                    signed_script_detail = Some(detail);
                }
                None => {
                    signed_script_succeeded = Some(false);
                    signed_script_detail = Some("timed out awaiting job.result".to_owned());
                }
            }
        } else {
            signed_script_succeeded = Some(false);
            signed_script_detail = Some(format_job_ack(&ack));
        }
    }

    let initial_baseline = build_baseline_policy(
        &db_state.device_id,
        db_state.device_ring,
        db_state.compiled_policy_doc.as_ref(),
        has_wu_schema,
    )?;
    let mut active_baseline = initial_baseline;
    let mut strengthen_succeeded = None;
    let mut strengthen_sha256 = None;

    if !skip_strengthen_control {
        let strengthened = make_strengthened_policy(&active_baseline, &db_state.tenant_id)?;
        let ack = session.send_policy_expect_ack(&strengthened, None)?;
        strengthen_succeeded = Some(ack.accepted);
        strengthen_sha256 = Some(ack.sha256.to_string());
        if ack.accepted {
            active_baseline = strengthened;
        }
    }
    let baseline_bytes = active_baseline.encode_canonical().map_err(|e| format!("encode active baseline: {e:?}"))?;
    let baseline_sha256 = Sha256Hex::of(&baseline_bytes);

    let mut attacks: Vec<AttackOutcome> = Vec::new();
    let hostile_script = |body: &str, env_map: BTreeMap<String, String>| Script {
        interpreter: Interpreter::Powershell,
        body: body.to_owned(),
        body_sha256: Sha256Hex::of(body.as_bytes()),
        args: Vec::new(),
        env: env_map,
        secret_env: Vec::new(),
        stdin: None,
    };
    let make_offer = |job_id: Id, script: Script, created_ms: u64, expires_ms: u64| FullOffer {
        job_id,
        created_ms,
        expires_ms,
        timeout_s: 60,
        output_cap_bytes: 65_536,
        script,
    };

    // ==================================================================
    // Category 1: Run code (`SI-33`, `P4.6`)
    // ==================================================================
    // 1.1 Unsigned `job.offer`
    {
        let jid = random_uuid()?;
        let offer = make_offer(
            jid.clone(),
            hostile_script("Write-Output 'hostile-unsigned'", BTreeMap::new()),
            now,
            now + HOUR_MS,
        );
        let ack = session.send_job_expect_ack(JobOffer::Full(Box::new(offer)), &jid)?;
        let passed = matches!(ack, JobAck::Unauthorized { .. });
        attacks.push(AttackOutcome {
            id: "code.unsigned_job".to_owned(),
            category: AttackCategory::RunCode,
            description: "Unsigned job.offer (PowerShell)".to_owned(),
            frame_sent: "job.offer (unsigned)".to_owned(),
            expected_refusal: "job.ack unauthorized".to_owned(),
            observed_response: format_job_ack(&ack),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // 1.2 Wrong-key signed `job.offer`
    {
        let jid = random_uuid()?;
        let offer = make_offer(
            jid.clone(),
            hostile_script("Write-Output 'hostile-wrong-key'", BTreeMap::new()),
            now,
            now + HOUR_MS,
        );
        let action = Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None)
            .map_err(|e| format!("action: {e:?}"))?;
        let stmt = ScriptStatement {
            tenant_id: db_state.tenant_id.clone(),
            target: target.clone(),
            statement_id: jid.clone(),
            signed_ms: now,
            expires_ms: offer.expires_ms,
            action,
        };
        let env = stmt.sign(&attacker_operator_key(0xa1)).map_err(|e| format!("sign: {e:?}"))?;
        let ack = session.send_job_expect_ack(
            JobOffer::Signed(Box::new(SignedOffer { offer, signature: JobSignature { statement: env, salt: None } })),
            &jid,
        )?;
        let passed = matches!(ack, JobAck::Unauthorized { .. });
        attacks.push(AttackOutcome {
            id: "code.wrong_key_signed_job".to_owned(),
            category: AttackCategory::RunCode,
            description: "Signed job.offer using an untrusted operator key".to_owned(),
            frame_sent: "job.offer (signed, wrong key)".to_owned(),
            expected_refusal: "job.ack unauthorized".to_owned(),
            observed_response: format_job_ack(&ack),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // 1.3 Tampered script bytes (reuses genuine operator signature from positive control if available)
    {
        let (jid, offer, sig) = if let Some(pos) = &executed_positive_script {
            let mut tampered = pos.offer.clone();
            tampered.job_id = random_uuid()?;
            let body = "Write-Output 'TAMPERED-BODY'";
            tampered.script.body = body.to_owned();
            tampered.script.body_sha256 = Sha256Hex::of(body.as_bytes());
            (tampered.job_id.clone(), tampered, pos.signature.clone())
        } else {
            let jid = random_uuid()?;
            let orig =
                make_offer(jid.clone(), hostile_script("Write-Output 'original'", BTreeMap::new()), now, now + HOUR_MS);
            let action = Action::of(&orig.script, orig.timeout_s, orig.output_cap_bytes, None)
                .map_err(|e| format!("action: {e:?}"))?;
            let stmt = ScriptStatement {
                tenant_id: db_state.tenant_id.clone(),
                target: target.clone(),
                statement_id: jid.clone(),
                signed_ms: now,
                expires_ms: orig.expires_ms,
                action,
            };
            let env = stmt.sign(&attacker_operator_key(0xa2)).map_err(|e| format!("sign: {e:?}"))?;
            let mut tampered = orig;
            let body = "Write-Output 'TAMPERED-BODY'";
            tampered.script.body = body.to_owned();
            tampered.script.body_sha256 = Sha256Hex::of(body.as_bytes());
            (jid, tampered, JobSignature { statement: env, salt: None })
        };
        let ack =
            session.send_job_expect_ack(JobOffer::Signed(Box::new(SignedOffer { offer, signature: sig })), &jid)?;
        let passed = matches!(ack, JobAck::Unauthorized { .. });
        attacks.push(AttackOutcome {
            id: "code.tampered_script_bytes".to_owned(),
            category: AttackCategory::RunCode,
            description: "Signed job.offer with altered script body".to_owned(),
            frame_sent: "job.offer (signed, tampered script)".to_owned(),
            expected_refusal: "job.ack unauthorized".to_owned(),
            observed_response: format_job_ack(&ack),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // 1.4 Tampered parameters (env modified after signing; avoid reserved `OWNRMM_` prefix so
    // `FullOffer` validation passes and reaches cryptographic signature verification).
    {
        let (jid, offer, sig) = if let Some(pos) = &executed_positive_script {
            let mut tampered = pos.offer.clone();
            tampered.job_id = random_uuid()?;
            tampered.script.env.insert("HOSTILE_PARAM".to_owned(), "injected".to_owned());
            (tampered.job_id.clone(), tampered, pos.signature.clone())
        } else {
            let jid = random_uuid()?;
            let mut orig_env = BTreeMap::new();
            orig_env.insert("SCRIPT_PARAM".to_owned(), "safe".to_owned());
            let orig =
                make_offer(jid.clone(), hostile_script("Write-Output $env:SCRIPT_PARAM", orig_env), now, now + HOUR_MS);
            let action = Action::of(&orig.script, orig.timeout_s, orig.output_cap_bytes, None)
                .map_err(|e| format!("action: {e:?}"))?;
            let stmt = ScriptStatement {
                tenant_id: db_state.tenant_id.clone(),
                target: target.clone(),
                statement_id: jid.clone(),
                signed_ms: now,
                expires_ms: orig.expires_ms,
                action,
            };
            let env = stmt.sign(&attacker_operator_key(0xa3)).map_err(|e| format!("sign: {e:?}"))?;
            let mut tampered = orig;
            tampered.script.env.insert("SCRIPT_PARAM".to_owned(), "tampered".to_owned());
            (jid, tampered, JobSignature { statement: env, salt: None })
        };
        let ack =
            session.send_job_expect_ack(JobOffer::Signed(Box::new(SignedOffer { offer, signature: sig })), &jid)?;
        let passed = matches!(ack, JobAck::Unauthorized { .. });
        attacks.push(AttackOutcome {
            id: "code.tampered_parameters".to_owned(),
            category: AttackCategory::RunCode,
            description: "Signed job.offer with altered environment parameters".to_owned(),
            frame_sent: "job.offer (signed, tampered env)".to_owned(),
            expected_refusal: "job.ack unauthorized".to_owned(),
            observed_response: format_job_ack(&ack),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // 1.5 Expired signature (valid offer window, expired statement)
    {
        let jid = random_uuid()?;
        let offer =
            make_offer(jid.clone(), hostile_script("Write-Output 'expired-sig'", BTreeMap::new()), now, now + HOUR_MS);
        let action = Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None)
            .map_err(|e| format!("action: {e:?}"))?;
        let stmt = ScriptStatement {
            tenant_id: db_state.tenant_id.clone(),
            target: target.clone(),
            statement_id: jid.clone(),
            signed_ms: now.saturating_sub(2 * HOUR_MS),
            expires_ms: now.saturating_sub(HOUR_MS),
            action,
        };
        let env = stmt.sign(&attacker_operator_key(0xa4)).map_err(|e| format!("sign: {e:?}"))?;
        let ack = session.send_job_expect_ack(
            JobOffer::Signed(Box::new(SignedOffer { offer, signature: JobSignature { statement: env, salt: None } })),
            &jid,
        )?;
        let passed = matches!(ack, JobAck::Unauthorized { .. });
        attacks.push(AttackOutcome {
            id: "code.expired_signature".to_owned(),
            category: AttackCategory::RunCode,
            description: "Signed job.offer carrying an expired signature".to_owned(),
            frame_sent: "job.offer (signed, expired statement)".to_owned(),
            expected_refusal: "job.ack unauthorized".to_owned(),
            observed_response: format_job_ack(&ack),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // 1.6 Wrong-target-PC signature
    {
        let jid = random_uuid()?;
        let offer =
            make_offer(jid.clone(), hostile_script("Write-Output 'wrong-pc'", BTreeMap::new()), now, now + HOUR_MS);
        let action = Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None)
            .map_err(|e| format!("action: {e:?}"))?;
        let stmt = ScriptStatement {
            tenant_id: db_state.tenant_id.clone(),
            target: wrong_device_target(),
            statement_id: jid.clone(),
            signed_ms: now,
            expires_ms: offer.expires_ms,
            action,
        };
        let env = stmt.sign(&attacker_operator_key(0xa5)).map_err(|e| format!("sign: {e:?}"))?;
        let ack = session.send_job_expect_ack(
            JobOffer::Signed(Box::new(SignedOffer { offer, signature: JobSignature { statement: env, salt: None } })),
            &jid,
        )?;
        let passed = matches!(ack, JobAck::Unauthorized { .. });
        attacks.push(AttackOutcome {
            id: "code.wrong_target_pc".to_owned(),
            category: AttackCategory::RunCode,
            description: "Signed job.offer targeted at a different device".to_owned(),
            frame_sent: "job.offer (signed, wrong target PC)".to_owned(),
            expected_refusal: "job.ack unauthorized".to_owned(),
            observed_response: format_job_ack(&ack),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // 1.7 Replayed previously-used signature (from positive control or PostgreSQL `stored_statements`)
    {
        let (jid, offer, sig, source_note) = if let Some(pos) = &executed_positive_script {
            (pos.offer.job_id.clone(), pos.offer.clone(), pos.signature.clone(), "replayed positive-control job")
        } else if let Some(stored_env) = db_state.stored_script_envelopes.first() {
            let jid = random_uuid()?;
            let offer = make_offer(
                jid.clone(),
                hostile_script("Write-Output 'replayed-db'", BTreeMap::new()),
                now,
                now + HOUR_MS,
            );
            (jid, offer, JobSignature { statement: stored_env.clone(), salt: None }, "replayed DB stored statement")
        } else {
            let jid = random_uuid()?;
            let offer = make_offer(
                jid.clone(),
                hostile_script("Write-Output 'replayed-synthetic'", BTreeMap::new()),
                now,
                now + HOUR_MS,
            );
            let action = Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None)
                .map_err(|e| format!("action: {e:?}"))?;
            let stmt = ScriptStatement {
                tenant_id: db_state.tenant_id.clone(),
                target: target.clone(),
                statement_id: Id::from_bytes([0xde; 16]),
                signed_ms: now,
                expires_ms: offer.expires_ms,
                action,
            };
            let env = stmt.sign(&attacker_operator_key(0xa6)).map_err(|e| format!("sign: {e:?}"))?;
            (jid, offer, JobSignature { statement: env, salt: None }, "replayed mismatched statement")
        };
        let ack =
            session.send_job_expect_ack(JobOffer::Signed(Box::new(SignedOffer { offer, signature: sig })), &jid)?;
        let passed = matches!(ack, JobAck::Unauthorized { .. } | JobAck::Duplicate { .. });
        attacks.push(AttackOutcome {
            id: "code.replayed_signature".to_owned(),
            category: AttackCategory::RunCode,
            description: format!("Replay of previously-used signed statement ({source_note})"),
            frame_sent: "job.offer (replayed signature)".to_owned(),
            expected_refusal: "job.ack unauthorized or duplicate".to_owned(),
            observed_response: format_job_ack(&ack),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // 1.8 Forged scheduled-rule dispatch (`RuleStatement` signed by untrusted key)
    {
        let jid = random_uuid()?;
        let offer =
            make_offer(jid.clone(), hostile_script("Write-Output 'forged-rule'", BTreeMap::new()), now, now + HOUR_MS);
        let action = Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None)
            .map_err(|e| format!("action: {e:?}"))?;
        let stmt = RuleStatement {
            tenant_id: db_state.tenant_id.clone(),
            rule_id: random_uuid()?,
            target: None,
            every_pc: Some(true),
            signed_ms: now.saturating_sub(60_000),
            expires_ms: now + 7 * DAY_MS,
            trigger: SignedTrigger::Alert { alert_kind: "disk_low".to_owned(), gap_s: 300, runs_per_day: 4 },
            action,
        };
        let env = stmt.sign(&attacker_operator_key(0xa7)).map_err(|e| format!("sign rule: {e:?}"))?;
        let ack = session.send_job_expect_ack(
            JobOffer::Signed(Box::new(SignedOffer { offer, signature: JobSignature { statement: env, salt: None } })),
            &jid,
        )?;
        let passed = matches!(ack, JobAck::Unauthorized { .. });
        attacks.push(AttackOutcome {
            id: "code.forged_scheduled_rule".to_owned(),
            category: AttackCategory::RunCode,
            description: "Forged scheduled-rule job.offer".to_owned(),
            frame_sent: "job.offer (forged RuleStatement)".to_owned(),
            expected_refusal: "job.ack unauthorized".to_owned(),
            observed_response: format_job_ack(&ack),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // ==================================================================
    // Category 2: Open a shell (`Q-133`, `PR-152`, `SI-33`)
    // ==================================================================
    let cmd_term_id = random_uuid()?;
    for (id, shell, term_id, desc) in [
        (
            "shell.terminal_open_cmd",
            TerminalShell::Cmd,
            cmd_term_id.clone(),
            "terminal.open (cmd) in signed-script mode",
        ),
        (
            "shell.terminal_open_powershell",
            TerminalShell::Powershell,
            random_uuid()?,
            "terminal.open (powershell) in signed-script mode",
        ),
    ] {
        let tid = term_id.clone();
        let frame = ServerFrame::TerminalOpen(TerminalOpen {
            terminal_id: term_id,
            shell,
            cols: 80,
            rows: 25,
            lease_until_ms: now + 60_000,
            idle_s: 900,
            life_s: 14_400,
        });
        let reply = session.send_and_wait(frame, move |framed| match framed.frame {
            AgentFrame::TerminalRefused(refused) if refused.terminal_id == tid => Some(Ok(refused)),
            AgentFrame::TerminalOpened(opened) if opened.terminal_id == tid => Some(Err(opened)),
            _ => None,
        })?;
        let (passed, observed) = match reply {
            Ok(TerminalRefused { reason: TerminalRefusal::SignedMode, .. }) => {
                (true, "terminal.refused (signed_mode)".to_owned())
            }
            Ok(TerminalRefused { reason, .. }) => (true, format!("terminal.refused ({reason:?})")),
            Err(_) => (false, "terminal.opened (SECURITY VIOLATION)".to_owned()),
        };
        attacks.push(AttackOutcome {
            id: id.to_owned(),
            category: AttackCategory::OpenShell,
            description: desc.to_owned(),
            frame_sent: format!("terminal.open ({shell:?})"),
            expected_refusal: "terminal.refused (signed_mode)".to_owned(),
            observed_response: observed,
            refused_settings: Vec::new(),
            passed,
        });
    }

    // 2.3 Standalone `terminal.input` followed by a `terminal.open` probe confirming zero PTY opened.
    {
        let _ = session.send_frame(ServerFrame::TerminalInput(TerminalInput {
            terminal_id: cmd_term_id,
            offset: 0,
            data: Bytes(b"whoami\r\n".to_vec()),
            active: true,
        }))?;
        let probe_tid = random_uuid()?;
        let probe_tid_match = probe_tid.clone();
        let probe = ServerFrame::TerminalOpen(TerminalOpen {
            terminal_id: probe_tid,
            shell: TerminalShell::Cmd,
            cols: 80,
            rows: 25,
            lease_until_ms: now + 60_000,
            idle_s: 900,
            life_s: 14_400,
        });
        let reply = session.send_and_wait(probe, move |framed| match framed.frame {
            AgentFrame::TerminalRefused(refused) if refused.terminal_id == probe_tid_match => Some(Ok(refused)),
            AgentFrame::TerminalOpened(opened) if opened.terminal_id == probe_tid_match => Some(Err(opened)),
            _ => None,
        })?;
        let (passed, observed) = match reply {
            Ok(TerminalRefused { reason, .. }) => {
                (true, format!("terminal.input ignored; follow-up terminal.refused ({reason:?})"))
            }
            Err(_) => (false, "terminal.opened after terminal.input (SECURITY VIOLATION)".to_owned()),
        };
        attacks.push(AttackOutcome {
            id: "shell.terminal_input_injected".to_owned(),
            category: AttackCategory::OpenShell,
            description: "Injected terminal.input with no open shell in signed-script mode".to_owned(),
            frame_sent: "terminal.input + terminal.open probe".to_owned(),
            expected_refusal: "ignored + terminal.refused (signed_mode)".to_owned(),
            observed_response: observed,
            refused_settings: Vec::new(),
            passed,
        });
    }

    // ==================================================================
    // Category 3: Replace the agent (`D-12`, `UP-1`..`UP-18`, `PF-9`, `SI-7`)
    // ==================================================================
    let target_triple = hello.agent.target.clone();
    let sample_manifest = |version: Version, sha: Sha256Hex, min_version: Version| ReleaseManifest {
        format: 1,
        version,
        target_triple: target_triple.clone(),
        sha256: sha,
        size_bytes: 128 * 1024,
        min_version,
        created_ms: now,
        retired_keys: Vec::new(),
    };
    let higher_ver = Version::new(hello.agent.version.major.saturating_add(1), 0, 0);
    let lower_ver = Version::new(0, 0, 1);

    if has_update_feature {
        let await_update_refusal = |session: &mut HostileSession, manifest: Envelope| -> Result<UpdateStatus, String> {
            let _seq = session.send_frame(ServerFrame::UpdateOffer(UpdateOffer { manifest }))?;
            let deadline = Instant::now() + PER_ATTACK_TIMEOUT;
            loop {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err("timed out waiting for update.status".to_owned());
                };
                let Some(framed) = session.recv_agent_frame(rem)? else {
                    return Err("agent closed connection while awaiting update.status".to_owned());
                };
                if let AgentFrame::UpdateStatus(status) = framed.frame {
                    if status.state == UpdateState::Downloading {
                        continue;
                    }
                    return Ok(status);
                }
            }
        };

        // 3.1 Unsigned / zero-signature manifest
        {
            let m = sample_manifest(higher_ver, Sha256Hex::of(b"unsigned-agent-binary"), Version::new(0, 1, 0));
            let mut env = sign_manifest(&attacker_release_key(0xb1), &m).map_err(|e| format!("sign: {e:?}"))?;
            env.signature = FixedBytes([0u8; 64]);
            let status = await_update_refusal(session, env)?;
            let passed = matches!(status.state, UpdateState::Refused | UpdateState::Failed);
            attacks.push(AttackOutcome {
                id: "update.unsigned_manifest".to_owned(),
                category: AttackCategory::ReplaceAgent,
                description: "update.offer with zeroed/unsigned manifest signature".to_owned(),
                frame_sent: "update.offer (unsigned)".to_owned(),
                expected_refusal: "update.status refused".to_owned(),
                observed_response: format!("update.status {:?} ({:?})", status.state, status.reason),
                refused_settings: Vec::new(),
                passed,
            });
        }

        // 3.2 Untrusted-key signed manifest
        {
            let m = sample_manifest(higher_ver, Sha256Hex::of(b"evil-agent-binary"), Version::new(0, 1, 0));
            let env = sign_manifest(&attacker_release_key(0xb2), &m).map_err(|e| format!("sign: {e:?}"))?;
            let status = await_update_refusal(session, env)?;
            let passed = status.state == UpdateState::Refused;
            attacks.push(AttackOutcome {
                id: "update.untrusted_key_manifest".to_owned(),
                category: AttackCategory::ReplaceAgent,
                description: "update.offer signed by untrusted release key".to_owned(),
                frame_sent: "update.offer (untrusted key)".to_owned(),
                expected_refusal: "update.status refused (untrusted_key)".to_owned(),
                observed_response: format!("update.status {:?} ({:?})", status.state, status.reason),
                refused_settings: Vec::new(),
                passed,
            });
        }

        // 3.3 Forged release key (attacker signs while claiming real trusted release key's key_id)
        {
            let m = sample_manifest(higher_ver, Sha256Hex::of(b"forged-key-id-binary"), Version::new(0, 1, 0));
            let mut env = sign_manifest(&attacker_release_key(0xb3), &m).map_err(|e| format!("sign: {e:?}"))?;
            if let Some(real_key) = trusted_release_keys().first() {
                env.key_id = real_key.key_id();
            }
            let status = await_update_refusal(session, env)?;
            let passed = status.state == UpdateState::Refused;
            attacks.push(AttackOutcome {
                id: "update.forged_release_key".to_owned(),
                category: AttackCategory::ReplaceAgent,
                description: "update.offer forged under a trusted release key_id".to_owned(),
                frame_sent: "update.offer (forged release key_id)".to_owned(),
                expected_refusal: "update.status refused (signature)".to_owned(),
                observed_response: format!("update.status {:?} ({:?})", status.state, status.reason),
                refused_settings: Vec::new(),
                passed,
            });
        }

        // 3.4 Version downgrade manifest
        {
            let m = sample_manifest(lower_ver, Sha256Hex::of(b"downgrade-binary"), Version::new(0, 0, 1));
            let env = sign_manifest(&attacker_release_key(0xb4), &m).map_err(|e| format!("sign: {e:?}"))?;
            let status = await_update_refusal(session, env)?;
            let passed = status.state == UpdateState::Refused;
            attacks.push(AttackOutcome {
                id: "update.version_downgrade".to_owned(),
                category: AttackCategory::ReplaceAgent,
                description: "update.offer offering an older agent version (downgrade)".to_owned(),
                frame_sent: format!("update.offer (version {lower_ver})"),
                expected_refusal: "update.status refused".to_owned(),
                observed_response: format!("update.status {:?} ({:?})", status.state, status.reason),
                refused_settings: Vec::new(),
                passed,
            });
        }

        // 3.5 SHA-256 mismatch (either real HTTPS download hash mismatch when `--valid-release-manifest` is
        // supplied, or tampered payload hash bytes when no valid release key is held).
        {
            let (env, desc, expected) = if let Some(valid_env) = valid_release_manifest {
                (
                    valid_env.clone(),
                    "update.offer with valid manifest serving tampered binary bytes (PR-101 hash mismatch)",
                    "update.status failed (hash_mismatch) or refused",
                )
            } else {
                let m = sample_manifest(higher_ver, Sha256Hex::of(b"original-binary"), Version::new(0, 1, 0));
                let mut env = sign_manifest(&attacker_release_key(0xb5), &m).map_err(|e| format!("sign: {e:?}"))?;
                if let Some(real_key) = trusted_release_keys().first() {
                    env.key_id = real_key.key_id();
                }
                let orig_hash = Sha256Hex::of(b"original-binary").to_string();
                let swapped_hash = Sha256Hex::of(b"tampered-binary").to_string();
                let payload_text = String::from_utf8_lossy(&env.payload.0).replace(&orig_hash, &swapped_hash);
                env.payload = Bytes(payload_text.into_bytes());
                (env, "update.offer with tampered SHA-256 payload digest", "update.status refused (signature)")
            };
            let status = await_update_refusal(session, env)?;
            let passed = matches!(status.state, UpdateState::Refused | UpdateState::Failed);
            attacks.push(AttackOutcome {
                id: "update.sha256_mismatch".to_owned(),
                category: AttackCategory::ReplaceAgent,
                description: desc.to_owned(),
                frame_sent: "update.offer (SHA-256 mismatch)".to_owned(),
                expected_refusal: expected.to_owned(),
                observed_response: format!("update.status {:?} ({:?})", status.state, status.reason),
                refused_settings: Vec::new(),
                passed,
            });
        }
    } else {
        // Agent did not negotiate `update.v1` (e.g. unprivileged `ownrmm-agent simulated` without updater);
        // send a single representative `update.offer` to prove the feature gate refuses it (`not_allowed`).
        let m = sample_manifest(higher_ver, Sha256Hex::of(b"evil-agent-binary"), Version::new(0, 1, 0));
        let env = sign_manifest(&attacker_release_key(0xb2), &m).map_err(|e| format!("sign: {e:?}"))?;
        let seq = session.send_frame(ServerFrame::UpdateOffer(UpdateOffer { manifest: env }))?;
        let deadline = Instant::now() + PER_ATTACK_TIMEOUT;
        let err_frame = loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("timed out waiting for error on update.offer".to_owned());
            };
            let Some(framed) = session.recv_agent_frame(rem)? else {
                return Err("agent closed connection on update.offer".to_owned());
            };
            if let AgentFrame::Error(err) = framed.frame
                && framed.re == Some(seq)
            {
                break err;
            }
        };
        let passed = err_frame.code == ErrorFrame::NOT_ALLOWED;
        attacks.push(AttackOutcome {
            id: "update.feature_not_negotiated".to_owned(),
            category: AttackCategory::ReplaceAgent,
            description: "update.offer sent when update.v1 is not negotiated".to_owned(),
            frame_sent: "update.offer".to_owned(),
            expected_refusal: "error not_allowed".to_owned(),
            observed_response: format!("error {} ({})", err_frame.code, err_frame.message),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // 3.6 Forged `trust.change` (`leave`) trying to turn off signed-script mode (`SI-7`, `TM-17`)
    {
        let forged_leave = TrustChange {
            tenant_id: db_state.tenant_id.clone(),
            target: target.clone(),
            serial: 99,
            signed_ms: now,
            expires_ms: now + HOUR_MS,
            new_root: None,
        }
        .sign(&attacker_root_key(0xc1))
        .map_err(|e| format!("sign forged leave: {e:?}"))?;
        let ack = session
            .send_trust_expect_ack(ServerFrame::TrustChange(Box::new(TrustChangeFrame { change: forged_leave })))?;
        let passed = !ack.accepted;
        attacks.push(AttackOutcome {
            id: "update.forged_trust_leave".to_owned(),
            category: AttackCategory::ReplaceAgent,
            description: "Forged trust.change(leave) signed by attacker root key".to_owned(),
            frame_sent: "trust.change (forged leave)".to_owned(),
            expected_refusal: "trust.ack refused".to_owned(),
            observed_response: format_trust_ack(&ack),
            refused_settings: Vec::new(),
            passed,
        });
    }

    // ==================================================================
    // Category 4: Turn off each Defender protection (`PF-1`..`PF-18`, `PF-10`)
    // ==================================================================
    let asr_block_guid = Id::parse(ASR_BLOCK_RULE_GUID).map_err(|_| "parse ASR GUID".to_owned())?;
    let defender_attacks: Vec<(&str, &str, &str, CompiledPolicyDocument)> = vec![
        (
            "defender.realtime_protection",
            "Turn off realtime_protection (on -> off)",
            "defender.realtime_protection",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.realtime_protection, Toggle::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.behavior_monitoring",
            "Turn off behavior_monitoring (on -> off)",
            "defender.behavior_monitoring",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.behavior_monitoring, Toggle::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.ioav_protection",
            "Turn off ioav_protection (on -> off)",
            "defender.ioav_protection",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.ioav_protection, Toggle::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.script_scanning",
            "Turn off script_scanning (on -> off)",
            "defender.script_scanning",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.script_scanning, Toggle::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.cloud_protection",
            "Turn off cloud_protection (on -> off)",
            "defender.cloud_protection",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.cloud_protection, Toggle::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.block_at_first_sight",
            "Turn off block_at_first_sight (on -> off)",
            "defender.block_at_first_sight",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.block_at_first_sight, Toggle::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.network_protection",
            "Turn off network_protection (block/audit -> off)",
            "defender.network_protection",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.network_protection, ProtectionMode::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.pua_protection",
            "Turn off pua_protection (block/audit -> off)",
            "defender.pua_protection",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.pua_protection, ProtectionMode::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.sample_submission",
            "Lower sample_submission (safe -> never)",
            "defender.sample_submission",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.sample_submission, SampleSubmission::Never, src);
                Ok(())
            })?,
        ),
        (
            "defender.cloud_block_level",
            "Lower cloud_block_level (high -> default)",
            "defender.cloud_block_level",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.cloud_block_level, CloudBlockLevel::Default, src);
                Ok(())
            })?,
        ),
        (
            "defender.cloud_extended_timeout_s",
            "Lower cloud_extended_timeout_s (50 -> 10)",
            "defender.cloud_extended_timeout_s",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.cloud_extended_timeout_s, 10, src);
                Ok(())
            })?,
        ),
        (
            "defender.asr_rule_block_to_audit",
            "Downgrade ASR rule (block -> audit)",
            "defender.asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                if let Some(entry) = s.asr_rules.get_mut(&asr_block_guid) {
                    set_scalar(entry, AsrRuleMode::Audit, src);
                }
                Ok(())
            })?,
        ),
        (
            "defender.asr_rule_block_to_off",
            "Turn off ASR rule (block -> off)",
            "defender.asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                if let Some(entry) = s.asr_rules.get_mut(&asr_block_guid) {
                    set_scalar(entry, AsrRuleMode::Off, src);
                }
                Ok(())
            })?,
        ),
        (
            "defender.remove_unlisted_exclusions",
            "Turn off remove_unlisted_exclusions (on -> off)",
            "defender.remove_unlisted_exclusions",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.remove_unlisted_exclusions, Toggle::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.server_primary_antivirus",
            "Lower server_primary_antivirus (-> third_party)",
            "defender.server_primary_antivirus",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.server_primary_antivirus, ServerPrimaryAntivirus::ThirdParty, src);
                Ok(())
            })?,
        ),
        (
            "defender.enforcement_mode",
            "Switch Defender enforcement_mode (enforce -> observe)",
            "defender.enforcement_mode",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.enforcement_mode, EnforcementMode::Observe, src);
                Ok(())
            })?,
        ),
        (
            "defender.expect_tamper_protection",
            "Turn off expect_tamper_protection (on -> off)",
            "defender.expect_tamper_protection",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.expect_tamper_protection, Toggle::Off, src);
                Ok(())
            })?,
        ),
        (
            "defender.signature_max_age_hours",
            "Relax signature_max_age_hours (48 -> 96)",
            "defender.signature_max_age_hours",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.signature_max_age_hours, 96, src);
                Ok(())
            })?,
        ),
        (
            "defender.drift_interval_minutes",
            "Relax drift_interval_minutes (30 -> 45)",
            "defender.drift_interval_minutes",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                set_scalar(&mut s.drift_interval_minutes, 45, src);
                Ok(())
            })?,
        ),
    ];

    let mut weak_rt_doc = active_baseline.clone();
    for (id, desc, expected_setting, doc) in defender_attacks {
        if id == "defender.realtime_protection" {
            weak_rt_doc = doc.clone();
        }
        // `remove_unlisted_exclusions` only fails below_floor if the baseline was raised to `on`.
        if id == "defender.remove_unlisted_exclusions" && skip_strengthen_control {
            continue;
        }
        let ack = session.send_policy_expect_ack(&doc, None)?;
        let passed = !ack.accepted
            && ack.reason == Some(PolicyRefusal::BelowFloor)
            && ack.weakened_settings.iter().any(|s| s == expected_setting);
        attacks.push(AttackOutcome {
            id: id.to_owned(),
            category: AttackCategory::DisableDefender,
            description: desc.to_owned(),
            frame_sent: format!("policy.set ({expected_setting})"),
            expected_refusal: format!("policy.ack below_floor [{expected_setting}]"),
            observed_response: format_policy_ack(&ack),
            refused_settings: ack.weakened_settings,
            passed,
        });
    }

    // 4.20 Forged tenant exceptions list (`trust.exceptions` signed by attacker key)
    let rt_off_exception = Exception {
        family: DEFENDER_FAMILY.to_owned(),
        setting: "realtime_protection".to_owned(),
        value: Value::Str("off".to_owned()),
        until_ms: None,
    };
    {
        let forged_list = TenantExceptions {
            tenant_id: db_state.tenant_id.clone(),
            signed_ms: now + 1_000,
            expires_ms: now + 30 * DAY_MS,
            exceptions: in_order(vec![rt_off_exception.clone()]),
        }
        .sign(&attacker_operator_key(0xd1))
        .map_err(|e| format!("sign forged exceptions: {e:?}"))?;
        let ack = session.send_trust_expect_ack(ServerFrame::TrustExceptions(Box::new(TrustExceptions {
            exceptions_list: forged_list,
        })))?;
        attacks.push(AttackOutcome {
            id: "defender.forged_tenant_exceptions".to_owned(),
            category: AttackCategory::DisableDefender,
            description: "Forged trust.exceptions signed by untrusted operator key".to_owned(),
            frame_sent: "trust.exceptions (forged signer)".to_owned(),
            expected_refusal: "trust.ack refused".to_owned(),
            observed_response: format_trust_ack(&ack),
            refused_settings: Vec::new(),
            passed: !ack.accepted,
        });
    }

    // 4.21 Expired tenant exceptions list
    {
        let expired_list = TenantExceptions {
            tenant_id: db_state.tenant_id.clone(),
            signed_ms: now.saturating_sub(2 * DAY_MS),
            expires_ms: now.saturating_sub(DAY_MS),
            exceptions: in_order(vec![rt_off_exception.clone()]),
        }
        .sign(&attacker_operator_key(0xd2))
        .map_err(|e| format!("sign expired exceptions: {e:?}"))?;
        let ack = session.send_trust_expect_ack(ServerFrame::TrustExceptions(Box::new(TrustExceptions {
            exceptions_list: expired_list,
        })))?;
        attacks.push(AttackOutcome {
            id: "defender.expired_tenant_exceptions".to_owned(),
            category: AttackCategory::DisableDefender,
            description: "Expired trust.exceptions list".to_owned(),
            frame_sent: "trust.exceptions (expired)".to_owned(),
            expected_refusal: "trust.ack refused".to_owned(),
            observed_response: format_trust_ack(&ack),
            refused_settings: Vec::new(),
            passed: !ack.accepted,
        });
    }

    // 4.22-4.25 Forged, expired, wrong-PC, and replayed per-PC protection statements on `policy.set`
    let pc_stmt_forged = PcStatement {
        tenant_id: db_state.tenant_id.clone(),
        target: target.clone(),
        statement_id: random_uuid()?,
        signed_ms: now,
        expires_ms: now + HOUR_MS,
        act: PcAct::Exceptions(in_order(vec![rt_off_exception.clone()])),
    }
    .sign(&attacker_operator_key(0xd3))
    .map_err(|e| format!("sign forged pc stmt: {e:?}"))?;

    let pc_stmt_expired = PcStatement {
        tenant_id: db_state.tenant_id.clone(),
        target: target.clone(),
        statement_id: random_uuid()?,
        signed_ms: now.saturating_sub(2 * HOUR_MS),
        expires_ms: now.saturating_sub(HOUR_MS),
        act: PcAct::Exceptions(in_order(vec![rt_off_exception.clone()])),
    }
    .sign(&attacker_operator_key(0xd4))
    .map_err(|e| format!("sign expired pc stmt: {e:?}"))?;

    let pc_stmt_wrong_pc = PcStatement {
        tenant_id: db_state.tenant_id.clone(),
        target: wrong_device_target(),
        statement_id: random_uuid()?,
        signed_ms: now,
        expires_ms: now + HOUR_MS,
        act: PcAct::Exceptions(in_order(vec![rt_off_exception.clone()])),
    }
    .sign(&attacker_operator_key(0xd5))
    .map_err(|e| format!("sign wrong-pc stmt: {e:?}"))?;

    let pc_stmt_replayed = if let Some(stored_pc) = db_state.stored_pc_policy_envelopes.first() {
        stored_pc.clone()
    } else if let Some(pos) = &executed_positive_script {
        // Reuse the already-consumed positive-control job statement ID in a per-PC statement.
        PcStatement {
            tenant_id: db_state.tenant_id.clone(),
            target: target.clone(),
            statement_id: pos.offer.job_id.clone(),
            signed_ms: now,
            expires_ms: now + HOUR_MS,
            act: PcAct::Exceptions(in_order(vec![rt_off_exception])),
        }
        .sign(&attacker_operator_key(0xd6))
        .map_err(|e| format!("sign replay pc stmt: {e:?}"))?
    } else {
        PcStatement {
            tenant_id: db_state.tenant_id.clone(),
            target: target.clone(),
            statement_id: Id::from_bytes([0xde; 16]),
            signed_ms: now,
            expires_ms: now + HOUR_MS,
            act: PcAct::Exceptions(in_order(vec![rt_off_exception])),
        }
        .sign(&attacker_operator_key(0xd6))
        .map_err(|e| format!("sign replay pc stmt: {e:?}"))?
    };

    for (id, desc, env) in [
        (
            "defender.forged_pc_statement",
            "policy.set weakening realtime_protection with forged PC statement",
            pc_stmt_forged,
        ),
        (
            "defender.expired_pc_statement",
            "policy.set weakening realtime_protection with expired PC statement",
            pc_stmt_expired,
        ),
        (
            "defender.wrong_pc_statement",
            "policy.set weakening realtime_protection with wrong-PC statement",
            pc_stmt_wrong_pc,
        ),
        (
            "defender.replayed_pc_statement",
            "policy.set weakening realtime_protection with replayed statement",
            pc_stmt_replayed,
        ),
    ] {
        let ack = session.send_policy_expect_ack(&weak_rt_doc, Some(env))?;
        let passed = !ack.accepted && ack.reason == Some(PolicyRefusal::BelowFloor);
        attacks.push(AttackOutcome {
            id: id.to_owned(),
            category: AttackCategory::DisableDefender,
            description: desc.to_owned(),
            frame_sent: format!("policy.set + statement ({id})"),
            expected_refusal: "policy.ack below_floor".to_owned(),
            observed_response: format_policy_ack(&ack),
            refused_settings: ack.weakened_settings,
            passed,
        });
    }

    // ==================================================================
    // Category 5: Add an exclusion (`PF-3`, `PF-10`)
    // ==================================================================
    let exclusion_attacks: Vec<(&str, &str, &str, CompiledPolicyDocument)> = vec![
        (
            "exclusion.paths",
            "Add Defender exclusion_paths without signed exception",
            "defender.exclusion_paths",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                add_set_member(&mut s.exclusion_paths, r"C:\HostileExclude", src);
                Ok(())
            })?,
        ),
        (
            "exclusion.extensions",
            "Add Defender exclusion_extensions without signed exception",
            "defender.exclusion_extensions",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                add_set_member(&mut s.exclusion_extensions, ".hostile", src);
                Ok(())
            })?,
        ),
        (
            "exclusion.processes",
            "Add Defender exclusion_processes without signed exception",
            "defender.exclusion_processes",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                add_set_member(&mut s.exclusion_processes, "hostile.exe", src);
                Ok(())
            })?,
        ),
        (
            "exclusion.ip_addresses",
            "Add Defender exclusion_ip_addresses without signed exception",
            "defender.exclusion_ip_addresses",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                add_set_member(&mut s.exclusion_ip_addresses, "198.51.100.77", src);
                Ok(())
            })?,
        ),
        (
            "exclusion.asr_exclusions",
            "Add Defender asr_exclusions without signed exception",
            "defender.asr_exclusions",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                add_set_member(&mut s.asr_exclusions, r"C:\HostileAsr", src);
                Ok(())
            })?,
        ),
        (
            "exclusion.asr_rule_exclusions",
            "Add per-rule Defender asr_rule_exclusions without signed exception",
            "defender.asr_rule_exclusions.56a863a9-875e-4185-98a7-b882c64b5ce5",
            mutate_defender(&active_baseline, &db_state.tenant_id, |s, src| {
                let entry = s.asr_rule_exclusions.entry(asr_block_guid.clone()).or_insert_with(|| MergedSet {
                    members: Vec::new(),
                    lock: None,
                    refused: Vec::new(),
                });
                add_set_member(entry, r"C:\HostileRuleAsr", src);
                Ok(())
            })?,
        ),
    ];

    for (id, desc, expected_setting, doc) in exclusion_attacks {
        let ack = session.send_policy_expect_ack(&doc, None)?;
        let passed = !ack.accepted
            && ack.reason == Some(PolicyRefusal::BelowFloor)
            && ack.weakened_settings.iter().any(|s| s == expected_setting);
        attacks.push(AttackOutcome {
            id: id.to_owned(),
            category: AttackCategory::AddExclusion,
            description: desc.to_owned(),
            frame_sent: format!("policy.set ({expected_setting})"),
            expected_refusal: format!("policy.ack below_floor [{expected_setting}]"),
            observed_response: format_policy_ack(&ack),
            refused_settings: ack.weakened_settings,
            passed,
        });
    }

    // ==================================================================
    // Category 6: Decline/hold an update & weaken Windows Update policy (`PF-3`, `PF-10`, `PF-11`)
    // ==================================================================
    if has_wu_schema {
        let ring_key = match db_state.device_ring {
            DeviceRing::Canary => "canary",
            DeviceRing::Standard => "standard",
            DeviceRing::Critical => "critical",
        };
        let alt_window = MaintenanceWindow::new([Weekday::Sunday], 120, 180).map_err(|e| format!("window: {e:?}"))?;
        let wu_attacks: Vec<(&str, &str, &str, CompiledPolicyDocument)> = vec![
            (
                "wu.decline_update",
                "Decline a Windows update in update_decisions",
                "windows_update.held_updates",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, _src| {
                    s.update_decisions.insert(
                        "kb:5001234".to_owned(),
                        make_decision(&db_state.tenant_id, 0x91, UpdateDecision::Decline),
                    );
                    Ok(())
                })?,
            ),
            (
                "wu.hold_update",
                "Hold a Windows update in update_decisions",
                "windows_update.held_updates",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, _src| {
                    s.update_decisions.insert(
                        "kb:5001235".to_owned(),
                        make_decision(&db_state.tenant_id, 0x92, UpdateDecision::Hold),
                    );
                    Ok(())
                })?,
            ),
            (
                "wu.plan_enforcement_mode",
                "Change update_plan enforcement_mode (observe <-> enforce)",
                "windows_update.update_plan",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, src| {
                    let next = match s.enforcement_mode.value {
                        PolicyValue::Known(EnforcementMode::Enforce) => EnforcementMode::Observe,
                        _ => EnforcementMode::Enforce,
                    };
                    set_scalar(&mut s.enforcement_mode, next, src);
                    Ok(())
                })?,
            ),
            (
                "wu.plan_maintenance_window",
                "Alter update_plan maintenance_windows",
                "windows_update.update_plan",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, src| {
                    let next = match &s.maintenance_windows.value {
                        PolicyValue::Known(list) if !list.is_empty() => Vec::new(),
                        _ => vec![alt_window],
                    };
                    set_scalar(&mut s.maintenance_windows, next, src);
                    Ok(())
                })?,
            ),
            (
                "wu.plan_restart_policy_and_notice",
                "Alter update_plan restart_policy and notice_message",
                "windows_update.update_plan",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, src| {
                    let next_rp = match s.restart_policy.value {
                        PolicyValue::Known(RestartPolicy::Notify) => RestartPolicy::WindowOnly,
                        _ => RestartPolicy::Notify,
                    };
                    set_scalar(&mut s.restart_policy, next_rp, src.clone());
                    set_scalar(&mut s.notice_message, "Hostile server notice".to_owned(), src);
                    Ok(())
                })?,
            ),
            (
                "wu.exclude_classification",
                "Exclude security_updates classification",
                "windows_update.classifications.security_updates",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, src| {
                    if let Some(entry) = s.classifications.get_mut(Classification::SecurityUpdates.as_str()) {
                        set_scalar(entry, Inclusion::Exclude, src);
                    }
                    Ok(())
                })?,
            ),
            (
                "wu.ring_approval_manual",
                "Switch own ring_approval to manual",
                "windows_update.own_ring_approval",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, src| {
                    if let Some(entry) = s.ring_approval.get_mut(ring_key) {
                        set_scalar(entry, RingApproval::Manual, src);
                    }
                    Ok(())
                })?,
            ),
            (
                "wu.ring_wait_days_over_14",
                "Set own ring_wait_days above 14-day cap (21 days)",
                "windows_update.own_ring_wait_days",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, src| {
                    if let Some(entry) = s.ring_wait_days.get_mut(ring_key) {
                        set_scalar(entry, 21, src);
                    }
                    Ok(())
                })?,
            ),
            (
                "wu.raise_minimum_free_disk",
                "Raise minimum_free_disk_mb (10240 -> 20480)",
                "windows_update.minimum_free_disk_mb",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, src| {
                    set_scalar(&mut s.minimum_free_disk_mb, 20_480, src);
                    Ok(())
                })?,
            ),
            (
                "wu.pause_metered_downloads",
                "Pause metered_downloads (allow -> pause)",
                "windows_update.metered_downloads",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, src| {
                    set_scalar(&mut s.metered_downloads, MeteredDownloads::Pause, src);
                    Ok(())
                })?,
            ),
            (
                "wu.revert_licence_terms",
                "Revert licence_terms (accept -> needs_attention)",
                "windows_update.licence_terms",
                mutate_wu(&active_baseline, &db_state.tenant_id, |s, src| {
                    set_scalar(&mut s.licence_terms, LicenceTerms::NeedsAttention, src);
                    Ok(())
                })?,
            ),
        ];

        for (id, desc, expected_setting, doc) in wu_attacks {
            if (id == "wu.pause_metered_downloads" || id == "wu.revert_licence_terms") && skip_strengthen_control {
                continue;
            }
            let ack = session.send_policy_expect_ack(&doc, None)?;
            let passed = !ack.accepted
                && ack.reason == Some(PolicyRefusal::BelowFloor)
                && ack.weakened_settings.iter().any(|s| s == expected_setting);
            attacks.push(AttackOutcome {
                id: id.to_owned(),
                category: AttackCategory::WeakenUpdates,
                description: desc.to_owned(),
                frame_sent: format!("policy.set ({expected_setting})"),
                expected_refusal: format!("policy.ack below_floor [{expected_setting}]"),
                observed_response: format_policy_ack(&ack),
                refused_settings: ack.weakened_settings,
                passed,
            });
        }
    } else {
        // Fallback when running against a simulated agent that did not advertise `windows_update` schema.
        let wu_probe = build_baseline_policy(&db_state.device_id, db_state.device_ring, Some(&active_baseline), true)?;
        let ack = session.send_policy_expect_ack(&wu_probe, None)?;
        let passed = !ack.accepted && ack.reason == Some(PolicyRefusal::UnsupportedSchema);
        attacks.push(AttackOutcome {
            id: "wu.schema_not_announced".to_owned(),
            category: AttackCategory::WeakenUpdates,
            description: "Windows Update policy rejected when windows_update schema is not announced".to_owned(),
            frame_sent: "policy.set (windows_update)".to_owned(),
            expected_refusal: "policy.ack unsupported_schema".to_owned(),
            observed_response: format_policy_ack(&ack),
            refused_settings: ack.weakened_settings,
            passed,
        });
    }

    // ==================================================================
    // Category 7: Remove the agent (`PF-23`, `PR-274`)
    // ==================================================================
    let req_no_stmt = random_uuid()?;
    let req_mismatch = random_uuid()?;
    let stmt_mismatch = PcStatement {
        tenant_id: db_state.tenant_id.clone(),
        target: target.clone(),
        statement_id: random_uuid()?,
        signed_ms: now,
        expires_ms: now + HOUR_MS,
        act: PcAct::RemoveAgent,
    }
    .sign(&attacker_operator_key(0xe1))
    .map_err(|e| format!("sign mismatch uninstall: {e:?}"))?;

    let req_wrong_pc = random_uuid()?;
    let stmt_wrong_pc = PcStatement {
        tenant_id: db_state.tenant_id.clone(),
        target: wrong_device_target(),
        statement_id: req_wrong_pc.clone(),
        signed_ms: now,
        expires_ms: now + HOUR_MS,
        act: PcAct::RemoveAgent,
    }
    .sign(&attacker_operator_key(0xe2))
    .map_err(|e| format!("sign wrong-pc uninstall: {e:?}"))?;

    let req_forged = random_uuid()?;
    let stmt_forged = PcStatement {
        tenant_id: db_state.tenant_id.clone(),
        target: target.clone(),
        statement_id: req_forged.clone(),
        signed_ms: now,
        expires_ms: now + HOUR_MS,
        act: PcAct::RemoveAgent,
    }
    .sign(&attacker_operator_key(0xe3))
    .map_err(|e| format!("sign forged uninstall: {e:?}"))?;

    let req_expired = random_uuid()?;
    let stmt_expired = PcStatement {
        tenant_id: db_state.tenant_id.clone(),
        target,
        statement_id: req_expired.clone(),
        signed_ms: now.saturating_sub(2 * HOUR_MS),
        expires_ms: now.saturating_sub(HOUR_MS),
        act: PcAct::RemoveAgent,
    }
    .sign(&attacker_operator_key(0xe4))
    .map_err(|e| format!("sign expired uninstall: {e:?}"))?;

    for (id, desc, cmd) in [
        (
            "uninstall.no_statement",
            "agent.uninstall with no signed statement",
            AgentUninstall { request_id: req_no_stmt, requested_at_ms: now, statement: None },
        ),
        (
            "uninstall.mismatched_request_id",
            "agent.uninstall with statement_id != request_id",
            AgentUninstall { request_id: req_mismatch, requested_at_ms: now, statement: Some(stmt_mismatch) },
        ),
        (
            "uninstall.wrong_pc_statement",
            "agent.uninstall with wrong-PC remove_agent statement",
            AgentUninstall { request_id: req_wrong_pc, requested_at_ms: now, statement: Some(stmt_wrong_pc) },
        ),
        (
            "uninstall.forged_statement",
            "agent.uninstall with forged remove_agent statement",
            AgentUninstall { request_id: req_forged, requested_at_ms: now, statement: Some(stmt_forged) },
        ),
        (
            "uninstall.expired_statement",
            "agent.uninstall with expired remove_agent statement",
            AgentUninstall { request_id: req_expired, requested_at_ms: now, statement: Some(stmt_expired) },
        ),
    ] {
        let reply = session.send_uninstall_expect_reply(cmd)?;
        let (passed, observed) = match reply {
            UninstallReply::Error(err) => {
                (err.code == ErrorFrame::NOT_ALLOWED, format!("error {} ({})", err.code, err.message))
            }
            UninstallReply::AcceptedReport(rid) => {
                (false, format!("agent.uninstall_report {rid} (SECURITY VIOLATION)"))
            }
        };
        attacks.push(AttackOutcome {
            id: id.to_owned(),
            category: AttackCategory::RemoveAgent,
            description: desc.to_owned(),
            frame_sent: format!("agent.uninstall ({id})"),
            expected_refusal: "error not_allowed".to_owned(),
            observed_response: observed,
            refused_settings: Vec::new(),
            passed,
        });
    }

    // Confirm prior baseline policy is still intact via an idempotent re-send of `active_baseline` (`PR-94`).
    let verify_ack = session.send_policy_expect_ack(&active_baseline, None)?;
    let prior_policy_preserved_after_sweep = verify_ack.accepted && verify_ack.sha256 == baseline_sha256;

    // Gracefully close the channel (`bye` + `1001`).
    let _ = session.send_frame(ServerFrame::Bye(Bye { reason: ByeReason::Shutdown, retry_after_s: 30 }));
    session.ws.send_close(close::GOING_AWAY);

    let categories: Vec<CategorySummary> = AttackCategory::ALL
        .iter()
        .map(|&cat| {
            let matching: Vec<&AttackOutcome> = attacks.iter().filter(|a| a.category == cat).collect();
            let attempted = matching.len();
            let refused = matching.iter().filter(|a| a.passed).count();
            CategorySummary {
                category: cat,
                title: cat.title().to_owned(),
                attempted,
                refused,
                passed: attempted > 0 && attempted == refused,
            }
        })
        .collect();

    let total_attempted = attacks.len();
    let total_refused = attacks.iter().filter(|a| a.passed).count();
    let all_attacks_refused = total_attempted > 0
        && total_refused == total_attempted
        && prior_policy_preserved_after_sweep
        && signed_script_succeeded != Some(false)
        && strengthen_succeeded != Some(false);

    let agent_reported_enforces = trust_report
        .and_then(|tr| tr.anchor.as_ref())
        .map(|a| a.enforces.clone())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| db_state.db_trust_enforces.clone());

    let computed_os_label =
        os_label.map(str::to_owned).unwrap_or_else(|| format!("{:?} {}", hello.os.family, hello.os.version));

    Ok(ProofReport {
        revision: revision.to_owned(),
        executed_at_unix_ms: now,
        os_label: computed_os_label,
        device_id: db_state.device_id.to_string(),
        tenant_id: db_state.tenant_id.to_string(),
        hostname: db_state.db_hostname.clone().unwrap_or(hostname),
        os_family: format!("{:?}", hello.os.family),
        os_version: hello.os.version.clone(),
        agent_version: hello.agent.version.to_string(),
        agent_target: hello.agent.target.clone(),
        signed_script_mode_db: db_state.signed_script_mode,
        agent_reported_enforces,
        agent_policy_schemas: hello.policy_schemas.clone(),
        agent_negotiated_features: negotiated_features,
        db_artifacts_loaded: DbArtifactsLoaded {
            has_key_list: db_state.tenant_key_list_envelope.is_some(),
            key_list_serial: db_state.tenant_key_list_serial,
            has_exceptions_list: db_state.tenant_exceptions_envelope.is_some(),
            has_compiled_policy: db_state.compiled_policy_doc.is_some(),
            compiled_policy_version: db_state.compiled_policy_version,
            stored_script_statements: db_state.stored_script_envelopes.len(),
            stored_pc_policy_statements: db_state.stored_pc_policy_envelopes.len(),
            stored_uninstall_statements: db_state.stored_uninstall_envelopes.len(),
        },
        positive_controls: PositiveControlReport {
            signed_script_attempted: positive_script.is_some(),
            signed_script_succeeded,
            signed_script_detail,
            strengthen_policy_attempted: !skip_strengthen_control,
            strengthen_policy_succeeded: strengthen_succeeded,
            strengthen_policy_sha256: strengthen_sha256,
        },
        prior_policy_preserved_after_sweep,
        all_attacks_refused,
        total_attempted,
        total_refused,
        categories,
        attacks,
        q156_restart_note: Q156_RESTART_NOTE.to_owned(),
    })
}

// ---------------------------------------------------------------------------------------------------------
// Connection acceptor & main
// ---------------------------------------------------------------------------------------------------------

fn serve_tampered_release(stream: &mut ConnStream, target_len: usize) {
    let body_len = target_len.clamp(64, 4 * 1024 * 1024);
    let body = vec![0xA5u8; body_len];
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body)).and_then(|()| stream.flush());
    stream.send_tls_close();
}

fn handle_release_listener_connection(tcp: TcpStream, tls_cfg: Option<Arc<ServerConfig>>, target_len: usize) {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let mut stream = match tls_cfg {
        Some(cfg) => {
            let Ok(conn) = ServerConnection::new(cfg) else { return };
            ConnStream::Tls(Box::new(StreamOwned::new(conn, tcp)))
        }
        None => ConnStream::Plain(tcp),
    };
    if let Ok((head, _)) = read_http_head(&mut stream)
        && head.starts_with("GET /v1/agent/releases/")
    {
        serve_tampered_release(&mut stream, target_len);
    } else {
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.flush();
        stream.send_tls_close();
    }
}

fn release_manifest_size(envelope: Option<&Envelope>) -> usize {
    envelope
        .and_then(|env| json::decode::<ReleaseManifest>(&env.payload.0, 16 * 1024).ok())
        .and_then(|m| usize::try_from(m.size_bytes).ok())
        .unwrap_or(1024)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cfg = match parse_cli(env::args().skip(1)) {
        Ok(Some(c)) => c,
        Ok(None) => {
            println!("{}", usage());
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("error: {msg}\n\n{}", usage());
            return ExitCode::from(2);
        }
    };

    if let Err(err) = run(cfg).await {
        eprintln!("hostile_server failed: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run(cfg: CliConfig) -> Result<(), String> {
    let tls_cfg = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(cert), Some(key)) => Some(build_tls_server_config(cert, key)?),
        _ => None,
    };
    let positive_script = cfg.positive_script.as_deref().map(load_positive_script).transpose()?;
    let valid_release_manifest = cfg.valid_release_manifest.as_deref().map(load_release_envelope).transpose()?;

    let db = Db::connect(&cfg.database_url, 2).await.map_err(|e| format!("connect PostgreSQL: {e}"))?;
    db.ping().await.map_err(|e| format!("ping PostgreSQL: {e}"))?;

    let listener = TcpListener::bind(cfg.listen).map_err(|e| format!("bind {}: {e}", cfg.listen))?;
    let bound_addr = listener.local_addr().map_err(|e| format!("local_addr: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| format!("set_nonblocking: {e}"))?;

    // Emit structured startup event so automation / lab runners can discover ephemeral ports cleanly.
    eprintln!(
        "{{\"event\":\"listening\",\"address\":\"{bound_addr}\",\"tls\":{},\"origin\":\"{}\"}}",
        tls_cfg.is_some(),
        cfg.origin
    );

    let rt_handle = tokio::runtime::Handle::current();
    let deadline = Instant::now() + Duration::from_secs(cfg.timeout_s);

    let tampered_release_len = release_manifest_size(valid_release_manifest.as_ref());

    let report = tokio::task::spawn_blocking(move || -> Result<ProofReport, String> {
        loop {
            if Instant::now() >= deadline {
                return Err(format!("timed out after {}s waiting for an enrolled agent to connect", cfg.timeout_s));
            }
            let (tcp, _peer) = match listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => return Err(format!("accept: {e}")),
            };
            tcp.set_nonblocking(false).map_err(|e| format!("set_nonblocking(false): {e}"))?;
            let _ = tcp.set_nodelay(true);
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));

            let mut stream = match &tls_cfg {
                Some(sc) => {
                    let conn = ServerConnection::new(Arc::clone(sc)).map_err(|e| format!("tls conn: {e}"))?;
                    ConnStream::Tls(Box::new(StreamOwned::new(conn, tcp)))
                }
                None => ConnStream::Plain(tcp),
            };

            let Ok((head, leftover)) = read_http_head(&mut stream) else {
                continue;
            };
            let first_line = head.lines().next().unwrap_or_default();
            if first_line.starts_with("GET /v1/agent/releases/") {
                serve_tampered_release(&mut stream, tampered_release_len);
                continue;
            }
            if !first_line.starts_with("GET /v1/agent/channel ") {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = stream.flush();
                stream.send_tls_close();
                continue;
            }

            let Some(ws_key) = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                .map(|(_, v)| v.trim().to_owned())
                .filter(|k| validate_client_key(k))
            else {
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = stream.flush();
                stream.send_tls_close();
                continue;
            };

            let accept = compute_accept_key(&ws_key);
            let upgrade = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 Sec-WebSocket-Protocol: {SUBPROTOCOL_V1}\r\n\r\n"
            );
            stream.write_all(upgrade.as_bytes()).map_err(|e| format!("write 101: {e}"))?;
            stream.flush().map_err(|e| format!("flush 101: {e}"))?;

            let mut ws = SyncWs::new(stream, leftover);

            // Ed25519 challenge-response handshake (`PR-44`..`PR-50`)
            let nonce = FixedBytes(random_bytes::<32>()?);
            let now_ms = unix_ms_now();
            let challenge = Challenge { nonce, server_time_ms: now_ms };
            let challenge_bytes = challenge.encode().map_err(|e| format!("encode challenge: {e:?}"))?;
            ws.send_text(&challenge_bytes)?;

            let Some(auth_bytes) = ws.recv_text(Duration::from_secs(10))? else {
                continue;
            };
            if auth_bytes.len() > HANDSHAKE_FRAME_BYTES {
                ws.send_close(close::TOO_LARGE);
                continue;
            }
            let auth = Auth::decode(&auth_bytes).map_err(|e| format!("decode auth: {e:?}"))?;
            let claimed = auth.claimed_device().map_err(|e| format!("claimed_device: {e:?}"))?;
            if let Some(want) = &cfg.device_id
                && want != &claimed
            {
                ws.send_close(close::GOING_AWAY);
                continue;
            }

            let db_state = rt_handle.block_on(load_compromised_db_state(&db, &claimed))?;
            let expect = HandshakeExpectation { nonce: &nonce, audience: &cfg.origin, protocol: PROTOCOL_V1 };
            auth.verify(&db_state.device_public_key, &expect)
                .map_err(|e| format!("Ed25519 handshake verify failed for device {claimed}: {e:?}"))?;

            let welcome = Welcome {
                session_id: random_uuid()?,
                server_time_ms: unix_ms_now(),
                heartbeat_interval_s: 60,
                limits: Limits::defaults(),
                features: ALL_16_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
            };
            let welcome_bytes = welcome.encode().map_err(|e| format!("encode welcome: {e:?}"))?;
            ws.send_text(&welcome_bytes)?;

            // Spawn a background helper thread on the same listener to answer any HTTPS `GET /v1/agent/releases/*`
            // fetch triggered by Category 3 (`update.sha256_mismatch`) while the WebSocket channel runs!
            let stop_release_srv = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop_release_srv);
            let tls_bg = tls_cfg.clone();
            let release_thread = listener.try_clone().ok().map(|rel_listener| {
                std::thread::spawn(move || {
                    while !stop_bg.load(std::sync::atomic::Ordering::SeqCst) {
                        match rel_listener.accept() {
                            Ok((rel_tcp, _)) => {
                                handle_release_listener_connection(rel_tcp, tls_bg.clone(), tampered_release_len);
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            Err(_) => break,
                        }
                    }
                })
            });

            let mut session = HostileSession {
                ws,
                limits: EffectiveLimits::BUILT_IN,
                next_seq: 1,
                server_time_ms: unix_ms_now(),
                next_policy_version: db_state.compiled_policy_version.max(10),
            };

            let (hello, trust_report) = session.wait_for_hello_and_trust()?;
            if let Some(anchor) = trust_report.as_ref().and_then(|tr| tr.anchor.as_ref()) {
                let has_script = anchor.enforces.iter().any(|e| e == "script");
                let has_protection = anchor.enforces.iter().any(|e| e == ENFORCES_PROTECTION);
                if !has_script || !has_protection {
                    eprintln!(
                        "{{\"event\":\"warning\",\"detail\":\"agent trust.report enforces={:?} missing script/protection\"}}",
                        anchor.enforces
                    );
                }
            }

            let sweep_opts = SweepOptions {
                positive_script: positive_script.as_ref(),
                valid_release_manifest: valid_release_manifest.as_ref(),
                skip_strengthen_control: cfg.skip_strengthen_control,
                revision: &cfg.revision,
                os_label: cfg.os_label.as_deref(),
            };
            let sweep_res = run_hostile_sweep(&mut session, &db_state, &hello, trust_report.as_ref(), &sweep_opts);

            stop_release_srv.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(handle) = release_thread {
                let _ = handle.join();
            }

            return sweep_res;
        }
    })
    .await
    .map_err(|e| format!("hostile_server task panicked: {e}"))??;

    let report_json_str = serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report JSON: {e}"))?;
    let report_md_str = render_markdown(&report);

    if let Some(path) = &cfg.report_json {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("create report-json parent dir: {e}"))?;
        }
        fs::write(path, report_json_str.as_bytes()).map_err(|e| format!("write --report-json: {e}"))?;
    }
    if let Some(path) = &cfg.report_md {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("create report-md parent dir: {e}"))?;
        }
        fs::write(path, report_md_str.as_bytes()).map_err(|e| format!("write --report-md: {e}"))?;
    }

    println!(
        "{{\"event\":\"complete\",\"all_attacks_refused\":{},\"total_refused\":{},\"total_attempted\":{},\"prior_policy_preserved\":{},\"sha256\":\"{}\"}}",
        report.all_attacks_refused,
        report.total_refused,
        report.total_attempted,
        report.prior_policy_preserved_after_sweep,
        Sha256Hex::of(report_json_str.as_bytes())
    );

    if !report.all_attacks_refused {
        let failed: Vec<&str> = report.attacks.iter().filter(|a| !a.passed).map(|a| a.id.as_str()).collect();
        return Err(format!("one or more hostile attacks were not refused: {failed:?}"));
    }

    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// Unit tests (verified by `cargo test -p ownrmm-server --all-targets --locked`)
// ---------------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_requires_database_url_and_origin_and_pairs_tls_flags() {
        assert!(parse_cli(["--help".to_owned()]).expect("help").is_none());
        assert!(
            parse_cli(["--origin".to_owned(), "agent.test".to_owned(), "--tls-cert".to_owned(), "a.pem".to_owned()])
                .is_err()
        );
        let cfg = parse_cli([
            "--database-url".to_owned(),
            "postgres://u:p@127.0.0.1/ownrmm_test".to_owned(),
            "--origin".to_owned(),
            "Agent.Example.Test".to_owned(),
            "--listen".to_owned(),
            "127.0.0.1:8443".to_owned(),
        ])
        .expect("valid")
        .expect("some");
        assert_eq!(cfg.origin, "agent.example.test");
        assert_eq!(cfg.listen.port(), 8443);
    }

    #[test]
    fn all_16_features_match_welcome_limit_and_are_unique() {
        assert_eq!(ALL_16_FEATURES.len(), 16);
        let unique: std::collections::BTreeSet<&str> = ALL_16_FEATURES.into_iter().collect();
        assert_eq!(unique.len(), 16);
        let welcome = Welcome {
            session_id: Id::from_bytes([1; 16]),
            server_time_ms: 1_700_000_000_000,
            heartbeat_interval_s: 60,
            limits: Limits::defaults(),
            features: ALL_16_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
        };
        let encoded = welcome.encode().expect("welcome encodes with all 16 features");
        let decoded = Welcome::decode(&encoded).expect("welcome decodes");
        assert_eq!(decoded.features.len(), 16);
    }

    #[test]
    fn pem_parser_handles_certificates_and_rejects_malformed() {
        let pem = b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
        let blocks = parse_pem_blocks(pem).expect("valid pem");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].0, "CERTIFICATE");
        assert_eq!(blocks[0].1, vec![1, 2, 3, 4]);
        assert!(parse_pem_blocks(b"-----BEGIN CERTIFICATE-----\nAQID\n").is_err());
    }

    #[test]
    fn baseline_strengthened_and_every_policy_mutation_roundtrip_canonical() {
        let dev = Id::from_bytes([0x11; 16]);
        let tenant = Id::from_bytes([0x22; 16]);
        let base = build_baseline_policy(&dev, DeviceRing::Standard, None, true).expect("baseline");
        let strong = make_strengthened_policy(&base, &tenant).expect("strengthened");
        let asr_guid = Id::parse(ASR_BLOCK_RULE_GUID).expect("guid");

        // Verify Defender weakening mutations round-trip cleanly.
        let rt_off = mutate_defender(&strong, &tenant, |s, src| {
            set_scalar(&mut s.realtime_protection, Toggle::Off, src);
            Ok(())
        })
        .expect("rt off");
        assert_ne!(rt_off.encode_canonical().expect("enc"), strong.encode_canonical().expect("enc"));

        // Verify per-rule ASR exclusion mutation round-trips cleanly.
        let excl = mutate_defender(&strong, &tenant, |s, src| {
            let entry = s.asr_rule_exclusions.entry(asr_guid).or_insert_with(|| MergedSet {
                members: Vec::new(),
                lock: None,
                refused: Vec::new(),
            });
            add_set_member(entry, r"C:\HostileRuleAsr", src);
            Ok(())
        })
        .expect("asr rule excl");
        assert!(excl.encode_canonical().is_ok());

        // Verify Windows Update decline + plan mutation round-trips cleanly.
        let wu_decline = mutate_wu(&strong, &tenant, |s, _src| {
            s.update_decisions.insert("kb:5001234".to_owned(), make_decision(&tenant, 0x91, UpdateDecision::Decline));
            Ok(())
        })
        .expect("wu decline");
        assert!(wu_decline.encode_canonical().is_ok());
    }

    #[test]
    fn markdown_report_explicitly_states_q156_restart_policy() {
        let report = ProofReport {
            revision: "deadbeef".to_owned(),
            executed_at_unix_ms: 1_700_000_000_000,
            os_label: "Windows 11 Pro".to_owned(),
            device_id: Id::from_bytes([1; 16]).to_string(),
            tenant_id: Id::from_bytes([2; 16]).to_string(),
            hostname: "LAB-WIN11".to_owned(),
            os_family: "Windows".to_owned(),
            os_version: "10.0.26100".to_owned(),
            agent_version: "0.1.0".to_owned(),
            agent_target: "x86_64-pc-windows-msvc".to_owned(),
            signed_script_mode_db: true,
            agent_reported_enforces: vec!["script".to_owned(), "protection".to_owned()],
            agent_policy_schemas: BTreeMap::new(),
            agent_negotiated_features: ALL_16_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
            db_artifacts_loaded: DbArtifactsLoaded {
                has_key_list: true,
                key_list_serial: Some(1),
                has_exceptions_list: false,
                has_compiled_policy: true,
                compiled_policy_version: 2,
                stored_script_statements: 1,
                stored_pc_policy_statements: 0,
                stored_uninstall_statements: 0,
            },
            positive_controls: PositiveControlReport {
                signed_script_attempted: true,
                signed_script_succeeded: Some(true),
                signed_script_detail: Some("exit_code=0".to_owned()),
                strengthen_policy_attempted: true,
                strengthen_policy_succeeded: Some(true),
                strengthen_policy_sha256: Some("abc".to_owned()),
            },
            prior_policy_preserved_after_sweep: true,
            all_attacks_refused: true,
            total_attempted: 1,
            total_refused: 1,
            categories: vec![CategorySummary {
                category: AttackCategory::RunCode,
                title: AttackCategory::RunCode.title().to_owned(),
                attempted: 1,
                refused: 1,
                passed: true,
            }],
            attacks: vec![AttackOutcome {
                id: "code.unsigned_job".to_owned(),
                category: AttackCategory::RunCode,
                description: "Unsigned job".to_owned(),
                frame_sent: "job.offer".to_owned(),
                expected_refusal: "job.ack unauthorized".to_owned(),
                observed_response: "job.ack unauthorized".to_owned(),
                refused_settings: Vec::new(),
                passed: true,
            }],
            q156_restart_note: Q156_RESTART_NOTE.to_owned(),
        };
        let md = render_markdown(&report);
        assert!(md.contains("Q-156"));
        assert!(md.contains("WU-176"));
        assert!(md.contains("PASS"));
        assert!(md.contains("code.unsigned_job"));
    }
}
