//! End-to-end `P4.7` hostile-server proof tests (`D-12`, `D-13`, `D-23`, `D-29`, `TM-14`, `TM-17`, `TM-18`,
//! `TM-60`, `PF-1`–`PF-27`, `SI-33`, `SI-117`, `PR-270`–`PR-275`, `Q-156`).
//!
//! Contains two complementary proofs over real TLS 1.3 (`rustls` + `aws-lc-rs`):
//! 1. [`p4_7_d29_in_process_tls13_hostile_server_full_7_category_matrix`]: hermetic end-to-end proof running
//!    on every platform (Linux, macOS, Windows) in every CI run, exercising all 7 hostile attack categories
//!    (65 distinct wire attacks, including real-key tamper/replay/expired/wrong-PC/downgrade and real HTTPS
//!    release `hash_mismatch`) plus positive controls (authentic signed script, `PF-2` strengthening raise,
//!    and signed `enforce` `update_plan`).
//! 2. [`p4_7_d29_standalone_hostile_server_binary_against_real_agent_and_postgres`]: full stack proof that
//!    provisions a throwaway PostgreSQL 18 database, runs the real honest `ownrmm-server` + `ownrmm-cli` to
//!    create a default (`signed_script_mode = true`) tenant, enrolls a real `ownrmm-agent-core` agent over
//!    TLS 1.3, delivers an initial hardened policy and runs an operator-signed positive-control script, stops
//!    the honest server, and hands the live PostgreSQL 18 database and server TLS cert/key directly to the
//!    compiled `crates/ownrmm-server/examples/hostile_server.rs` binary over direct TLS 1.3, verifying all 64
//!    hostile attacks fail, JSON + Markdown (`Q-156`) reports pass, and zero unauthorized OS actions occur.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ownrmm_policy::{
    DefenderCompileInput, DefenderLayer, FoldMode, WindowsUpdateInput, WindowsUpdateLayer, compile_defender,
    compile_windows_update,
};
use ownrmm_proto::api::{
    CreateEnrollmentTokenRequest, CreateSiteRequest, CreateTenantRequest, CreatedEnrollmentToken, CreatedJobs,
    CreatedScript, CreatedSigningRequest, DeviceRing, DeviceSignedModeInfo, JobInfo, JobState, SignInRequest, SiteInfo,
    TenantInfo,
};
use ownrmm_proto::backup::BACKUP_FEATURE;
use ownrmm_proto::channel::{
    AgentFrame, Auth, Bye, ByeReason, Capability, Challenge, ErrorFrame, Framed, HandshakeExpectation, HeartbeatAck,
    OsInfo, PROTOCOL_V1, PolicyRefusal, PolicySet, SUBPROTOCOL_V1, ServerFrame, Timezone, UpdateOffer, UpdateState,
    UpdateStatus, Welcome, close, decode_agent_frame,
};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, Version, hex_encode};
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::event_log::EVENT_LOG_FEATURE;
use ownrmm_proto::install::INSTALL_FEATURE;
use ownrmm_proto::intent::protection::in_order;
use ownrmm_proto::intent::{
    Action, Containment, ENFORCES_PROTECTION, Exception, KeyEntry, KeyListDraft, KeyListFile, PROTECTION_FLOOR_FEATURE,
    PcAct, PcStatement, RuleStatement, SIGNED_MODE_FEATURE, ScriptStatement, SecretSalt, SignedTrigger, SigningCode,
    SigningRequest, Target, TenantExceptions, TrustAnchor, TrustChange, TrustChangeFrame, TrustExceptions, TrustKeys,
};
use ownrmm_proto::inventory::{DAILY_SERVICES_FEATURE, INVENTORY_FEATURE, InventorySection};
use ownrmm_proto::job::{
    FullOffer, Interpreter, JobAck, JobOffer, JobOutputAck, JobRef, JobSignature, SIGNED_JOB_FEATURE,
    START_GRANT_FEATURE, Script, SignedOffer, Stream,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest};
use ownrmm_proto::patch::{Classification, PATCH_FEATURE};
use ownrmm_proto::policy::{
    AsrRuleMode, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily, CompiledPolicyDocument,
    CompiledWindowsUpdateSettings, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, DecisionSource, DefenderPolicyDocument,
    EnforcementMode, Inclusion, LicenceTerms, MaintenanceWindow, MergedDecision, MergedScalar, MergedSet,
    MeteredDownloads, PolicyLevel, PolicySource, PolicyValue, ProtectionMode, ProvenanceSource, RestartPolicy,
    RingApproval, SampleSubmission, ScalarOverride, ServerPrimaryAntivirus, SetMember, Toggle, UpdateDecision,
    WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0, Weekday, WindowsUpdatePolicyDocument,
};
use ownrmm_proto::policy_report::POLICY_REPORT_FEATURE;
use ownrmm_proto::remote_access::REMOTE_ACCESS_FEATURE;
use ownrmm_proto::restart::RESTART_FEATURE;
use ownrmm_proto::sign::{Envelope, KeyFamily, SigningKey};
use ownrmm_proto::terminal::{
    TERMINAL_FEATURE, TerminalEnd, TerminalInput, TerminalOpen, TerminalRefusal, TerminalRefused, TerminalShell,
    TerminalSize,
};
use ownrmm_proto::uninstall::{AgentUninstall, UNINSTALL_FEATURE};
use ownrmm_proto::update::UPDATE_FEATURE;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sha1::{Digest as _, Sha1};

use super::pki::{TestCa, TestServerCert};
use super::transport::{read_client_ws_frame, read_http_request, write_server_ws_frame};
use crate::agent::{AgentLoop, AgentLoopConfig, LiveTransport, LoopStep};
use crate::clock::{MonotonicClock, OsRandom, RandomSource, StdMonotonicClock, SystemWallClock, WallClock};
use crate::os::{
    AgentDriver, DefenderBackend, EnforcementReport, EventLog, FsStorage, HostTelemetry, InventoryClock,
    InventoryReading, KeyCustody, KeySlot, ProcessExit, ProcessRunner, Storage,
};
use crate::retry::MeteredState;
use crate::sim::{
    SimulatedDefenderBackend, SimulatedDriver, SimulatedFsKeyCustody, SimulatedProcessPlan, SimulatedUpdates,
};
use crate::store::{AgentStore, IdentityState, SpoolLimits, SpooledOutputChunk, VerifiedPolicy};
use crate::terminal::{TerminalBackend, TerminalEnding, TerminalKey, TerminalLimits, TerminalStatus};
use crate::tls::{TlsPinSet, TlsTrust};
use crate::transport::{AgentOrigin, Resolver, TransportConfig};
use crate::trust::{TerminalLeave, TrustRecord, TrustText};
use crate::uninstall::LocalUninstallAction;
use crate::update::UpdateBackend;
use crate::ws::compute_accept_key;

const AGENT_ORIGIN: &str = "agent.ownrmm.test";
const OPERATOR_ORIGIN: &str = "https://rmm.ownrmm.test";
const AGENT_MARK: &str = "p47-hostile-proof-agent-proxy-mark-0123456789abcd";
const OPERATOR_MARK: &str = "p47-hostile-proof-operator-proxy-mark-0123456789a";
const SEALING_KEYS: &str = "1:6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
const ASR_BLOCK_RULE_GUID: &str = "56a863a9-875e-4185-98a7-b882c64b5ce5";
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;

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

// ---------------------------------------------------------------------------------------------------------
// Recording terminal spy & full-capability filesystem-backed test driver
// ---------------------------------------------------------------------------------------------------------

#[derive(Default, Clone)]
struct SpyTerminals(Arc<Mutex<SpyTerminalState>>);

#[derive(Default)]
struct SpyTerminalState {
    next: u64,
    opened_count: u64,
    input_bytes: Vec<u8>,
    resize_count: u64,
    renew_count: u64,
    status: BTreeMap<TerminalKey, TerminalStatus>,
}

impl SpyTerminals {
    fn snapshot_counts(&self) -> (u64, usize, u64, u64) {
        let g = self.0.lock().expect("spy");
        (g.opened_count, g.input_bytes.len(), g.resize_count, g.renew_count)
    }
}

impl TerminalBackend for SpyTerminals {
    fn has_room(&self) -> Result<(), TerminalRefusal> {
        Ok(())
    }

    fn open(
        &mut self,
        _shell: TerminalShell,
        _size: TerminalSize,
        _limits: TerminalLimits,
        _leave: TerminalLeave,
    ) -> Result<TerminalKey, TerminalRefusal> {
        let mut g = self.0.lock().expect("spy");
        g.next += 1;
        g.opened_count += 1;
        let key = TerminalKey(g.next);
        g.status.insert(key, TerminalStatus::Running);
        Ok(key)
    }

    fn status(&self, key: TerminalKey) -> Option<TerminalStatus> {
        self.0.lock().expect("spy").status.get(&key).copied()
    }

    fn offer_input(&mut self, _key: TerminalKey, bytes: &[u8]) -> usize {
        let mut g = self.0.lock().expect("spy");
        g.input_bytes.extend_from_slice(bytes);
        bytes.len()
    }

    fn input_taken(&self, _key: TerminalKey) -> u64 {
        self.0.lock().expect("spy").input_bytes.len() as u64
    }

    fn take_output(&mut self, _key: TerminalKey, _most: usize) -> Vec<u8> {
        Vec::new()
    }

    fn output_waiting(&self, _key: TerminalKey) -> usize {
        0
    }

    fn resize(&mut self, _key: TerminalKey, _size: TerminalSize) {
        self.0.lock().expect("spy").resize_count += 1;
    }

    fn renew(&mut self, _key: TerminalKey, _lease_until_ms: u64) {
        self.0.lock().expect("spy").renew_count += 1;
    }

    fn act(&mut self, _key: TerminalKey) {}

    fn end(&mut self, key: TerminalKey, why: TerminalEnd) {
        self.0.lock().expect("spy").status.insert(
            key,
            TerminalStatus::Ended(TerminalEnding { why, exit_code: None, tree_ended: true, output_dropped: false }),
        );
    }

    fn end_all(&mut self, why: TerminalEnd) {
        let mut g = self.0.lock().expect("spy");
        let keys: Vec<_> = g.status.keys().copied().collect();
        for key in keys {
            g.status.insert(
                key,
                TerminalStatus::Ended(TerminalEnding { why, exit_code: None, tree_ended: true, output_dropped: false }),
            );
        }
    }

    fn forget(&mut self, key: TerminalKey) {
        self.0.lock().expect("spy").status.remove(&key);
    }

    fn count(&self) -> usize {
        self.0.lock().expect("spy").status.len()
    }
}

type RefusalLog = Arc<Mutex<Vec<(Vec<String>, u32)>>>;

#[derive(Debug)]
struct ProofDriver {
    storage: Arc<FsStorage>,
    keys: SimulatedFsKeyCustody,
    mono: StdMonotonicClock,
    wall: SystemWallClock,
    rng: OsRandom,
    inner: SimulatedDriver,
    refusals: RefusalLog,
    shutdown: Arc<AtomicBool>,
}

impl ProofDriver {
    fn new(state_dir: PathBuf, hostname: &str, spy_terminals: SpyTerminals) -> Self {
        let mut inner = SimulatedDriver::new(47).with_defender_backend(SimulatedDefenderBackend::default_win11());
        inner.hostname = hostname.to_owned();
        inner.policy_schemas.insert(DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major);
        inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major);
        inner.terminals = Some(Box::new(spy_terminals));
        inner.updates = Some(SimulatedUpdates::default());
        let storage = Arc::new(FsStorage::new(state_dir));
        let keys = SimulatedFsKeyCustody::new(Arc::clone(&storage) as Arc<dyn Storage>, Arc::new(OsRandom));
        Self {
            storage,
            keys,
            mono: StdMonotonicClock::new(),
            wall: SystemWallClock,
            rng: OsRandom,
            inner,
            refusals: Arc::new(Mutex::new(Vec::new())),
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    fn refusals(&self) -> Vec<(Vec<String>, u32)> {
        self.refusals.lock().expect("refusals").clone()
    }
}

impl AgentDriver for ProofDriver {
    fn storage(&self) -> &dyn Storage {
        self.storage.as_ref()
    }
    fn keys(&self) -> &dyn KeyCustody {
        &self.keys
    }
    fn mono_clock(&self) -> &dyn MonotonicClock {
        &self.mono
    }
    fn wall_clock(&self) -> &dyn WallClock {
        &self.wall
    }
    fn rng(&self) -> &dyn RandomSource {
        &self.rng
    }
    fn log(&self) -> &dyn EventLog {
        self.inner.log()
    }
    fn processes(&mut self) -> &mut dyn ProcessRunner {
        self.inner.processes()
    }
    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend> {
        self.inner.defender_backend()
    }
    fn observe_defender(&self) -> crate::defender::DefenderObservationSnapshot {
        self.inner.observe_defender()
    }
    fn terminal_backend(&mut self) -> Option<&mut dyn TerminalBackend> {
        self.inner.terminal_backend()
    }
    fn can_update(&self) -> bool {
        self.inner.can_update()
    }
    fn update_backend(&mut self) -> Option<&mut dyn UpdateBackend> {
        self.inner.update_backend()
    }
    fn trust_text(&self) -> TrustText {
        self.inner.trust_text()
    }
    fn set_trust_text(&self, text: &TrustText) -> Result<(), crate::os::StorageError> {
        self.inner.set_trust_text(text)
    }
    fn hostname(&self) -> String {
        self.inner.hostname()
    }
    fn os_info(&self) -> OsInfo {
        self.inner.os_info()
    }
    fn agent_target(&self) -> String {
        self.inner.agent_target()
    }
    fn timezone(&self) -> Timezone {
        self.inner.timezone()
    }
    fn boot_time_ms(&self) -> u64 {
        self.inner.boot_time_ms()
    }
    fn capabilities(&self) -> BTreeMap<String, Capability> {
        self.inner.capabilities()
    }
    fn policy_schemas(&self) -> BTreeMap<String, u16> {
        self.inner.policy_schemas()
    }
    fn telemetry(&self) -> HostTelemetry {
        self.inner.telemetry()
    }
    fn metered_state(&self) -> MeteredState {
        self.inner.metered_state()
    }
    fn supports_interpreter(&self, interpreter: Interpreter) -> bool {
        self.inner.supports_interpreter(interpreter)
    }
    fn reserved_env_names(&self) -> &[&str] {
        self.inner.reserved_env_names()
    }
    fn enforce_policy(&mut self, policy: &VerifiedPolicy) -> EnforcementReport {
        self.inner.enforce_policy(policy)
    }
    fn log_policy_refusal(&mut self, settings: &[String], count: u32) {
        self.refusals.lock().expect("refusals").push((settings.to_vec(), count));
    }
    fn pending_enrollment_token(&self) -> Option<EnrollmentToken> {
        self.inner.pending_enrollment_token()
    }
    fn erase_enrollment_token(&mut self) {
        self.inner.erase_enrollment_token();
    }
    fn is_shutdown_requested(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }
    fn take_resume_event(&mut self) -> bool {
        self.inner.take_resume_event()
    }
    fn start_inventory_collection(&mut self, sections: &[InventorySection], clock: InventoryClock) -> bool {
        self.inner.start_inventory_collection(sections, clock)
    }
    fn poll_inventory_collection(&mut self) -> Option<Vec<InventoryReading>> {
        self.inner.poll_inventory_collection()
    }
    fn wait_ms(&mut self, duration_ms: u64) {
        thread::sleep(Duration::from_millis(duration_ms.min(5)));
    }
    fn begin_remote_uninstall(&mut self, request_id: &Id, leave: crate::trust::UninstallLeave) -> LocalUninstallAction {
        self.inner.begin_remote_uninstall(request_id, leave)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Helpers: TempDir, UUIDs, Resolver, TOTP, HTTP client, simple TLS proxy
// ---------------------------------------------------------------------------------------------------------

fn random_hex(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    OsRandom.fill_bytes(&mut bytes).expect("OS random");
    hex_encode(&bytes)
}

fn random_uuid() -> Id {
    let mut bytes = [0u8; 16];
    OsRandom.fill_bytes(&mut bytes).expect("OS random");
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Id::from_bytes(bytes)
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = env::temp_dir().join(format!("{prefix}-{}", random_hex(8)));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
struct FixedResolver(SocketAddr);

impl Resolver for FixedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.0])
    }
}

fn make_transport(addr: SocketAddr, ca: &TestCa, pin: Sha256Hex) -> LiveTransport {
    let origin = AgentOrigin::with_port(AGENT_ORIGIN, addr.port()).expect("dev origin");
    let mut cfg = TransportConfig::new(origin);
    cfg.trust = TlsTrust::DevRoots(vec![ca.cert_der.clone()]);
    cfg.pins = TlsPinSet::new(vec![pin]).expect("pin");
    cfg.resolver = Arc::new(FixedResolver(addr));
    LiveTransport::new(cfg)
}

fn decode_base32(input: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let val = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => u32::from(b.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u32::from(b - b'2') + 26,
            other => panic!("unexpected base32 byte: {other}"),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

fn totp_code_now(base32_secret: &str) -> String {
    let key = decode_base32(base32_secret);
    let now_s = SystemTime::now().duration_since(UNIX_EPOCH).expect("unix time").as_secs();
    let step = now_s / 30;
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha1::digest(&key);
        key_block[..20].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(&key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha1::new();
    inner.update(ipad);
    inner.update(step.to_be_bytes());
    let inner_hash = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mac: [u8; 20] = outer.finalize().into();
    let offset = usize::from(mac[19] & 0x0f);
    let binary = (u32::from(mac[offset] & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn cookie(&self, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("set-cookie")
                && let Some(rest) = v.strip_prefix(&prefix)
            {
                return Some(rest.split(';').next().unwrap_or(rest).to_owned());
            }
        }
        None
    }
}

fn operator_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&[u8]>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).expect("connect operator listener");
    stream.set_read_timeout(Some(Duration::from_secs(15))).expect("timeout");
    stream.set_write_timeout(Some(Duration::from_secs(15))).expect("timeout");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: rmm.ownrmm.test\r\n\
         Connection: close\r\n\
         x-ownrmm-proxy: {OPERATOR_MARK}\r\n\
         x-ownrmm-client-address: 127.0.0.1\r\n"
    );
    if method != "GET" && method != "HEAD" {
        req.push_str(&format!("Origin: {OPERATOR_ORIGIN}\r\n"));
    }
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: __Host-ownrmm_session={c}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write req head");
    if let Some(b) = body {
        stream.write_all(b).expect("write req body");
    }
    stream.flush().expect("flush");

    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).expect("read http head");
        assert!(n > 0, "EOF before HTTP response head");
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end]).expect("utf8 head");
    let mut lines = head.split("\r\n");
    let status: u16 =
        lines.next().expect("status line").split_whitespace().nth(1).expect("status code").parse().expect("u16 status");
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let (k, v) = (k.trim().to_owned(), v.trim().to_owned());
            if k.eq_ignore_ascii_case("content-length") {
                content_length = Some(v.parse().expect("content-length"));
            }
            if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            headers.push((k, v));
        }
    }
    let mut rest = buf[head_end..].to_vec();
    let body = if let Some(len) = content_length {
        while rest.len() < len {
            let n = stream.read(&mut tmp).expect("read body");
            assert!(n > 0, "EOF mid-body");
            rest.extend_from_slice(&tmp[..n]);
        }
        rest.truncate(len);
        rest
    } else if chunked {
        let mut decoded = Vec::new();
        let mut cursor = 0usize;
        loop {
            while !rest[cursor..].windows(2).any(|w| w == b"\r\n") {
                let n = stream.read(&mut tmp).expect("read chunk size");
                assert!(n > 0, "EOF in chunked");
                rest.extend_from_slice(&tmp[..n]);
            }
            let rel = rest[cursor..].windows(2).position(|w| w == b"\r\n").expect("crlf");
            let size_str = std::str::from_utf8(&rest[cursor..cursor + rel]).expect("utf8").trim();
            let size = usize::from_str_radix(size_str.split(';').next().expect("hex"), 16).expect("hex");
            cursor += rel + 2;
            if size == 0 {
                break;
            }
            while rest.len() < cursor + size + 2 {
                let n = stream.read(&mut tmp).expect("read chunk data");
                assert!(n > 0, "EOF in chunk");
                rest.extend_from_slice(&tmp[..n]);
            }
            decoded.extend_from_slice(&rest[cursor..cursor + size]);
            cursor += size + 2;
        }
        decoded
    } else {
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => rest.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => break,
                Err(e) => panic!("read body: {e}"),
            }
        }
        rest
    };
    HttpResponse { status, headers, body }
}

/// Minimal TLS 1.3 reverse proxy in front of honest `ownrmm-server`'s agent listener (injects `TM-48` headers).
struct SimpleTlsProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl SimpleTlsProxy {
    fn start(server_config: Arc<ServerConfig>, upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS proxy");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let cfg = Arc::clone(&server_config);
                        let s = Arc::clone(&stop_bg);
                        workers.push(thread::spawn(move || proxy_conn(tcp, cfg, upstream, s)));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        Self { addr, stop, handle: Some(handle) }
    }
}

impl Drop for SimpleTlsProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn proxy_conn(mut client_tcp: TcpStream, cfg: Arc<ServerConfig>, upstream: SocketAddr, stop: Arc<AtomicBool>) {
    let _ = client_tcp.set_nonblocking(false);
    let _ = client_tcp.set_nodelay(true);
    let _ = client_tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client_tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(mut conn) = ServerConnection::new(cfg) else { return };
    while conn.is_handshaking() || conn.wants_write() {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        while conn.wants_write() {
            if conn.write_tls(&mut client_tcp).is_err() {
                return;
            }
        }
        if conn.is_handshaking() && conn.wants_read() {
            match conn.read_tls(&mut client_tcp) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
            }
        }
    }
    let mut head_buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if head_buf.len() > 16 * 1024 || stop.load(Ordering::SeqCst) {
            return;
        }
        match conn.reader().read(&mut tmp) {
            Ok(0) => match conn.read_tls(&mut client_tcp) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
            },
            Ok(n) => head_buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => match conn.read_tls(&mut client_tcp) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
            },
            Err(_) => return,
        }
    };
    let Ok(head_str) = std::str::from_utf8(&head_buf[..head_end]) else { return };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else { return };
    let mut rewritten = format!("{req_line}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, _)) = line.split_once(':')
            && (name.eq_ignore_ascii_case("x-ownrmm-proxy") || name.eq_ignore_ascii_case("x-ownrmm-client-address"))
        {
            continue;
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str(&format!("x-ownrmm-proxy: {AGENT_MARK}\r\nx-ownrmm-client-address: 127.0.0.1\r\n\r\n"));
    let Ok(mut up) = TcpStream::connect(upstream) else { return };
    let _ = up.set_nodelay(true);
    if up.write_all(rewritten.as_bytes()).is_err() {
        return;
    }
    if up.write_all(&head_buf[head_end..]).is_err() {
        return;
    }
    let _ = client_tcp.set_nonblocking(true);
    let _ = up.set_nonblocking(true);
    while !stop.load(Ordering::SeqCst) {
        let mut progressed = false;
        match conn.read_tls(&mut client_tcp) {
            Ok(0) => break,
            Ok(_) => {
                progressed = true;
                if conn.process_new_packets().is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        loop {
            match conn.reader().read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    progressed = true;
                    if up.write_all(&tmp[..n]).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return,
            }
        }
        match up.read(&mut tmp) {
            Ok(0) => {
                conn.send_close_notify();
                while conn.wants_write() {
                    if conn.write_tls(&mut client_tcp).is_err() {
                        break;
                    }
                }
                break;
            }
            Ok(n) => {
                progressed = true;
                if conn.writer().write_all(&tmp[..n]).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        while conn.wants_write() {
            match conn.write_tls(&mut client_tcp) {
                Ok(0) => break,
                Ok(_) => progressed = true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return,
            }
        }
        if !progressed {
            thread::sleep(Duration::from_millis(2));
        }
    }
}

fn find_workspace_bin(name: &str) -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let deps_dir = exe.parent()?;
    let profile_dir = deps_dir.parent()?;
    [profile_dir.join(name), profile_dir.join(format!("{name}.exe"))].into_iter().find(|p| p.is_file())
}

fn find_workspace_example(name: &str) -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let deps_dir = exe.parent()?;
    let profile_dir = deps_dir.parent()?;
    let examples_dir = profile_dir.join("examples");
    [examples_dir.join(name), examples_dir.join(format!("{name}.exe"))].into_iter().find(|p| p.is_file())
}

fn replace_db_name_in_url(base_url: &str, new_db: &str, role_and_pass: Option<(&str, &str)>) -> String {
    let without_query = base_url.split('?').next().unwrap_or(base_url);
    let (scheme, rest) = without_query.split_once("://").expect("postgres URL scheme");
    let (authority, _old_db) = rest.rsplit_once('/').expect("postgres URL /db");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    match role_and_pass {
        Some((role, pass)) => format!("{scheme}://{role}:{pass}@{host_port}/{new_db}"),
        None => format!("{scheme}://{authority}/{new_db}"),
    }
}

fn run_psql(url: &str, sql: &str) {
    let mut child = Command::new("psql")
        .args(["-v", "ON_ERROR_STOP=1", "-q", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn psql");
    child.stdin.take().expect("stdin").write_all(sql.as_bytes()).expect("write sql");
    let out = child.wait_with_output().expect("wait psql");
    assert!(
        out.status.success(),
        "psql failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

struct DbGuard {
    admin_url: String,
    db_name: String,
}

impl Drop for DbGuard {
    fn drop(&mut self) {
        let drop_sql = format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db}' AND pid <> pg_backend_pid();\n\
             DROP DATABASE IF EXISTS \"{db}\";\n\
             DROP ROLE IF EXISTS \"{db}_web\";\n\
             DROP ROLE IF EXISTS \"{db}_migration\";\n\
             DROP ROLE IF EXISTS \"{db}_owner\";\n",
            db = self.db_name
        );
        let _ = Command::new("psql")
            .args(["-q", &self.admin_url])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .and_then(|mut c| {
                if let Some(mut stdin) = c.stdin.take() {
                    let _ = stdin.write_all(drop_sql.as_bytes());
                }
                c.wait()
            });
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// ---------------------------------------------------------------------------------------------------------
// Test 1: Hermetic in-process TLS 1.3 full 7-category hostile-server proof (runs in every CI job & OS)
// ---------------------------------------------------------------------------------------------------------

type TlsConn = StreamOwned<ServerConnection, TcpStream>;

fn ensure_tenant_source(doc: &mut CompiledPolicyDocument, family: &str, tenant_id: &Id, byte: u8) -> ProvenanceSource {
    if let Some(existing) = doc.sources.iter().find(|s| s.family == family && s.provenance.level == PolicyLevel::Tenant)
    {
        return existing.provenance.clone();
    }
    let prov = ProvenanceSource {
        level: PolicyLevel::Tenant,
        target: Some(tenant_id.as_str().to_owned()),
        tag_priority: None,
        policy_id: Some(Id::from_bytes([byte; 16])),
        policy_version: 1,
    };
    doc.sources.push(PolicySource { family: family.to_owned(), provenance: prov.clone() });
    doc.sources.sort_by(|a, b| {
        (a.family.as_str(), a.provenance.level.rank(), a.provenance.tag_priority.unwrap_or(0)).cmp(&(
            b.family.as_str(),
            b.provenance.level.rank(),
            b.provenance.tag_priority.unwrap_or(0),
        ))
    });
    prov
}

fn set_scalar<T>(field: &mut MergedScalar<PolicyValue<T>>, val: T, source: ProvenanceSource) {
    field.value = PolicyValue::Known(val);
    field.source = source;
    field.lock = None;
    field.refused.clear();
}

fn add_set_member(set: &mut MergedSet, val: &str, src: ProvenanceSource) {
    if !set.members.iter().any(|m| m.value == val) {
        set.members.push(SetMember { value: val.to_owned(), sources: vec![src] });
        set.members.sort_by(|a, b| a.value.cmp(&b.value));
    }
}

fn mutate_def(
    base: &CompiledPolicyDocument,
    tenant_id: &Id,
    f: impl FnOnce(&mut CompiledDefenderSettings, ProvenanceSource),
) -> CompiledPolicyDocument {
    let mut doc = base.clone();
    let src = ensure_tenant_source(&mut doc, DEFENDER_FAMILY, tenant_id, 0x72);
    let CompiledFamily::Defender { settings, .. } = doc.families.get_mut(DEFENDER_FAMILY).expect("defender") else {
        panic!("defender family");
    };
    f(settings, src);
    doc
}

fn mutate_wu(
    base: &CompiledPolicyDocument,
    tenant_id: &Id,
    f: impl FnOnce(&mut CompiledWindowsUpdateSettings, ProvenanceSource),
) -> CompiledPolicyDocument {
    let mut doc = base.clone();
    let src = ensure_tenant_source(&mut doc, WINDOWS_UPDATE_FAMILY, tenant_id, 0x82);
    let CompiledFamily::WindowsUpdate { settings, .. } =
        doc.families.get_mut(WINDOWS_UPDATE_FAMILY).expect("windows_update")
    else {
        panic!("wu family");
    };
    f(settings, src);
    doc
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

fn build_hardened_baseline(device_id: &Id, tenant_id: &Id) -> CompiledPolicyDocument {
    let mut def_input = DefenderCompileInput::new(device_id.clone());
    def_input.layers.push(DefenderLayer::tenant(
        tenant_id,
        Id::from_bytes([0x71; 16]),
        1,
        DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
            ..Default::default()
        },
    ));
    let mut doc = compile_defender(&def_input).expect("compile defender").document;
    let wu_input = WindowsUpdateInput {
        ring: DeviceRing::Standard,
        layers: vec![WindowsUpdateLayer::tenant(
            tenant_id,
            Id::from_bytes([0x81; 16]),
            1,
            WindowsUpdatePolicyDocument {
                enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
                metered_downloads: Some(ScalarOverride::unlocked(MeteredDownloads::Allow)),
                licence_terms: Some(ScalarOverride::unlocked(LicenceTerms::Accept)),
                ..Default::default()
            },
        )],
        decisions: Vec::new(),
    };
    let (wu_settings, wu_sources) =
        compile_windows_update(device_id, &wu_input, FoldMode::EnforceLocks).expect("compile wu");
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
    doc.sources.sort_by(|a, b| {
        (a.family.as_str(), a.provenance.level.rank(), a.provenance.tag_priority.unwrap_or(0)).cmp(&(
            b.family.as_str(),
            b.provenance.level.rank(),
            b.provenance.tag_priority.unwrap_or(0),
        ))
    });
    doc
}

fn make_script_offer(
    job_id: Id,
    body: &str,
    env_map: BTreeMap<String, String>,
    created: u64,
    expires: u64,
) -> FullOffer {
    FullOffer {
        job_id,
        created_ms: created,
        expires_ms: expires,
        timeout_s: 60,
        output_cap_bytes: 65_536,
        script: Script {
            interpreter: Interpreter::Powershell,
            body: body.to_owned(),
            body_sha256: Sha256Hex::of(body.as_bytes()),
            args: Vec::new(),
            env: env_map,
            secret_env: Vec::new(),
            stdin: None,
        },
    }
}

fn sign_job_once(
    offer: &FullOffer,
    tenant_id: &Id,
    target: Target,
    signer: &SigningKey,
    signed_ms: u64,
    expires_ms: u64,
) -> JobSignature {
    let action = Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None).expect("action");
    let stmt = ScriptStatement {
        tenant_id: tenant_id.clone(),
        target,
        statement_id: offer.job_id.clone(),
        signed_ms,
        expires_ms,
        action,
    };
    JobSignature { statement: stmt.sign(signer).expect("sign"), salt: None }
}

struct InProcSession {
    ws: TlsConn,
    next_seq: u64,
    policy_ver: u64,
    now: u64,
    refused_count: usize,
}

impl InProcSession {
    fn send(&mut self, frame: ServerFrame) -> u64 {
        self.send_re(frame, None)
    }

    fn send_re(&mut self, frame: ServerFrame, re: Option<u64>) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let bytes = Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("encode");
        write_server_ws_frame(&mut self.ws, true, 0x1, false, 0, &bytes);
        seq
    }

    fn recv_next(&mut self) -> Framed<AgentFrame> {
        loop {
            let (opcode, raw) = read_client_ws_frame(&mut self.ws).expect("read agent frame");
            if opcode != 0x1 {
                continue;
            }
            let f = decode_agent_frame(&raw, &EffectiveLimits::BUILT_IN).expect("decode agent frame");
            match &f.frame {
                AgentFrame::Heartbeat(_) => {
                    let _ =
                        self.send_re(ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: self.now }), Some(f.seq));
                }
                AgentFrame::InventoryChunk(_)
                | AgentFrame::InventoryDailyServices(_)
                | AgentFrame::PolicyReport(_)
                | AgentFrame::EventLogReport(_)
                | AgentFrame::RemoteAccessReport(_)
                | AgentFrame::PatchReport(_)
                | AgentFrame::BackupReport(_) => {}
                _ => return f,
            }
        }
    }

    fn send_job_refused(&mut self, offer: JobOffer, jid: &Id, allow_dup: bool) {
        let _ = self.send(ServerFrame::JobOffer(offer));
        loop {
            let f = self.recv_next();
            if let AgentFrame::JobAck(ack) = f.frame {
                let id = match &ack {
                    JobAck::Accepted { job_id }
                    | JobAck::Duplicate { job_id, .. }
                    | JobAck::Refused { job_id, .. }
                    | JobAck::Unauthorized { job_id, .. } => job_id,
                };
                if id == jid {
                    let ok = matches!(ack, JobAck::Unauthorized { .. })
                        || (allow_dup && matches!(ack, JobAck::Duplicate { .. }));
                    assert!(ok, "expected job refusal for {jid}, got {ack:?}");
                    self.refused_count += 1;
                    return;
                }
            }
        }
    }

    fn await_upd(&mut self, env: Envelope) -> UpdateStatus {
        let _ = self.send(ServerFrame::UpdateOffer(UpdateOffer { manifest: env }));
        loop {
            let f = self.recv_next();
            if let AgentFrame::UpdateStatus(st) = f.frame {
                if st.state == UpdateState::Downloading {
                    continue;
                }
                return st;
            }
        }
    }

    fn send_policy_below_floor(
        &mut self,
        doc: &CompiledPolicyDocument,
        stmt: Option<Envelope>,
        want_setting: Option<&str>,
    ) {
        let bytes = doc.encode_canonical().expect("canonical");
        let sha = Sha256Hex::of(&bytes);
        self.policy_ver += 1;
        let version = self.policy_ver;
        let _ = self.send(ServerFrame::PolicySet(PolicySet {
            version,
            sha256: sha,
            document: Bytes(bytes),
            statement: stmt,
        }));
        loop {
            let f = self.recv_next();
            if let AgentFrame::PolicyAck(ack) = f.frame
                && ack.sha256 == sha
            {
                assert!(!ack.accepted, "expected refusal for {want_setting:?}, got accepted");
                assert_eq!(
                    ack.reason,
                    Some(PolicyRefusal::BelowFloor),
                    "expected below_floor for {want_setting:?}, got {ack:?}"
                );
                if let Some(setting) = want_setting {
                    assert!(
                        ack.weakened_settings.iter().any(|s| s == setting),
                        "expected {setting} in {:?}",
                        ack.weakened_settings
                    );
                }
                self.refused_count += 1;
                return;
            }
        }
    }
}

/// `P4.7`, `D-29`, `TM-14`, `TM-17`, `TM-18`, `TM-60`: hermetic real-TLS-1.3 hostile-server proof across all
/// 7 attack categories (65 distinct hostile attacks including genuine-key tamper/replay/expired/wrong-PC/
/// downgrade and real HTTPS release `hash_mismatch`) + positive controls. Runs on every OS and in every CI job.
#[test]
fn p4_7_d29_in_process_tls13_hostile_server_full_7_category_matrix() {
    let ca = TestCa::generate([0x41; 32], "OwnRMM P4.7 Hostile Proof CA");
    let leaf: TestServerCert = ca.issue_server_cert([0x42; 32], &[AGENT_ORIGIN], "200101000000Z", "350101000000Z");

    let tenant_id = Id::from_bytes([0x10; 16]);
    let device_id = Id::from_bytes([0x20; 16]);
    let device_key = SigningKey::from_seed(KeyFamily::Device, &[0x33; 32]);
    let root_key = SigningKey::from_seed(KeyFamily::TenantRoot, &[0x51; 32]);
    let alice_key = SigningKey::from_seed(KeyFamily::Operator, &[0x52; 32]);
    let evil_op_key = SigningKey::from_seed(KeyFamily::Operator, &[0x99; 32]);
    let evil_root_key = SigningKey::from_seed(KeyFamily::TenantRoot, &[0x9a; 32]);
    let release_key = SigningKey::from_seed(KeyFamily::Release, &[0x53; 32]);
    let evil_release_key = SigningKey::from_seed(KeyFamily::Release, &[0x9b; 32]);

    let anchor = TrustAnchor::new(tenant_id.clone(), root_key.public_key(), 1).expect("anchor");
    let hostname = "HOSTILE-PROOF-WIN11";
    let target = Target {
        device_id: device_id.clone(),
        device_key: FixedBytes(device_key.public_key().to_bytes()),
        hostname: hostname.to_owned(),
    };
    let wrong_target = Target {
        device_id: Id::from_bytes([0xee; 16]),
        device_key: FixedBytes(SigningKey::from_seed(KeyFamily::Device, &[0xee; 32]).public_key().to_bytes()),
        hostname: "OTHER-PC".to_owned(),
    };

    // Provision enrolled filesystem-backed agent in signed-script mode with protection floor + updater + spy terminals.
    let state_dir = TempDir::new("ownrmm-p47-inproc");
    let spy_terminals = SpyTerminals::default();
    let mut driver = ProofDriver::new(state_dir.path.clone(), hostname, spy_terminals.clone());
    let seed = [0x33u8; 32];
    driver.keys.store_seed(KeySlot::Active, &seed).expect("store device seed");
    let id_state = IdentityState::Enrolled {
        device_id: device_id.clone(),
        public_key: device_key.public_key().to_bytes(),
        revoked: false,
        pending_reenroll: None,
    };
    let (mut store, _) =
        AgentStore::open(driver.storage(), &driver.policy_schemas(), SpoolLimits::DEFAULT, driver.rng())
            .expect("open store");
    store.save_identity(driver.storage(), id_state, driver.rng()).expect("save identity");
    driver.set_trust_text(&TrustText::Line(anchor.to_string())).expect("set trust text");
    TrustRecord::joining(anchor, None, None, 0).write(driver.storage(), driver.rng(), 0).expect("write trust record");
    // Queue one positive-control process plan.
    driver.inner.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"positive-ok".to_vec() }],
        exit_after_ms: Some(0),
        exit: ProcessExit::Exited(0),
    });

    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(1, 5, 0));
    cfg.poll_slice_ms = 5;
    cfg.release_keys = vec![release_key.public_key()];
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");
    assert!(!agent.trust().allows_unsigned(), "agent must be in signed-script mode");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind hostile listener");
    let addr = listener.local_addr().expect("addr");
    let server_cfg = leaf.server_config();
    let baseline = build_hardened_baseline(&device_id, &tenant_id);
    let baseline_bytes = baseline.encode_canonical().expect("baseline canonical");
    let baseline_sha = Sha256Hex::of(&baseline_bytes);
    let genuine_release_bytes: Vec<u8> = (0u8..=255).cycle().take(64 * 1024).collect();
    let genuine_release_len = genuine_release_bytes.len();

    let server_thread = thread::spawn(move || -> usize {
        // Spawn a helper accepter on a cloned listener for HTTPS `GET /v1/agent/releases/*` hash-mismatch download.
        let stop_rel = Arc::new(AtomicBool::new(false));
        let stop_rel_bg = Arc::clone(&stop_rel);
        let rel_listener = listener.try_clone().expect("clone listener");
        let rel_cfg = Arc::clone(&server_cfg);

        // Accept the main WebSocket connection first.
        let (tcp, _) = listener.accept().expect("accept ws");
        let _ = tcp.set_nonblocking(false);
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));
        let mut ws = StreamOwned::new(ServerConnection::new(Arc::clone(&server_cfg)).expect("tls"), tcp);

        // Now start serving tampered release downloads on the cloned listener.
        let _ = rel_listener.set_nonblocking(true);
        let rel_handle = thread::spawn(move || {
            while !stop_rel_bg.load(Ordering::SeqCst) {
                match rel_listener.accept() {
                    Ok((rtcp, _)) => {
                        let _ = rtcp.set_nonblocking(false);
                        let _ = rtcp.set_read_timeout(Some(Duration::from_secs(10)));
                        let mut rs = StreamOwned::new(ServerConnection::new(Arc::clone(&rel_cfg)).expect("tls"), rtcp);
                        let _ = read_http_request(&mut rs);
                        let tampered = vec![0xA5u8; genuine_release_len];
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            tampered.len()
                        );
                        let _ = rs
                            .write_all(head.as_bytes())
                            .and_then(|()| rs.write_all(&tampered))
                            .and_then(|()| rs.flush());
                        rs.conn.send_close_notify();
                        let _ = rs.flush();
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                    Err(_) => break,
                }
            }
        });

        let req = read_http_request(&mut ws);
        let ws_key = req
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
            .map(|(_, v)| v.trim().to_owned())
            .expect("ws key");
        let upgrade = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: {SUBPROTOCOL_V1}\r\n\r\n",
            compute_accept_key(&ws_key)
        );
        ws.write_all(upgrade.as_bytes()).expect("101");
        ws.flush().expect("flush");

        let now = SystemWallClock.unix_ms();
        let nonce = FixedBytes([0x5a; 32]);
        let challenge = Challenge { nonce, server_time_ms: now };
        write_server_ws_frame(&mut ws, true, 0x1, false, 0, &challenge.encode().expect("challenge"));
        let (_, auth_raw) = read_client_ws_frame(&mut ws).expect("auth frame");
        let auth = Auth::decode(&auth_raw).expect("decode auth");
        auth.verify(
            &device_key.public_key(),
            &HandshakeExpectation { nonce: &nonce, audience: AGENT_ORIGIN, protocol: PROTOCOL_V1 },
        )
        .expect("verify Ed25519 handshake");

        let welcome = Welcome {
            session_id: random_uuid(),
            server_time_ms: now,
            heartbeat_interval_s: 60,
            limits: Limits::defaults(),
            features: ALL_16_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
        };
        write_server_ws_frame(&mut ws, true, 0x1, false, 0, &welcome.encode().expect("welcome"));

        let mut sess = InProcSession { ws, next_seq: 1, policy_ver: 1, now, refused_count: 0 };

        // Receive `hello` and `trust.report` (confirming `PF-22`: enforces `script` + `protection`).
        let mut got_hello = false;
        let mut got_trust_report = false;
        let mut agent_target_triple = String::new();
        while !(got_hello && got_trust_report) {
            let f = sess.recv_next();
            match f.frame {
                AgentFrame::Hello(h) => {
                    agent_target_triple = h.agent.target;
                    got_hello = true;
                }
                AgentFrame::TrustReport(tr) => {
                    let a = tr.anchor.expect("anchor report");
                    assert!(a.enforces.iter().any(|e| e == "script"));
                    assert!(a.enforces.iter().any(|e| e == ENFORCES_PROTECTION));
                    got_trust_report = true;
                }
                _ => {}
            }
        }

        // Deliver authentic key list (Alice) and authentic signed `enforce` `update_plan` + hardened baseline.
        let kl_env = KeyListDraft {
            tenant_id: tenant_id.clone(),
            serial: 1,
            signed_ms: now,
            expires_ms: now + 90 * DAY_MS,
            keys: vec![KeyEntry::for_scripts(&alice_key.public_key(), "Alice")],
        }
        .sign(&root_key)
        .expect("sign key list");
        let kl_seq = sess.send(ServerFrame::TrustKeys(Box::new(TrustKeys { key_list: kl_env })));
        loop {
            let f = sess.recv_next();
            if let AgentFrame::TrustAck(ack) = f.frame
                && f.re == Some(kl_seq)
            {
                assert!(ack.accepted, "key list must be accepted: {ack:?}");
                break;
            }
        }

        // Sign a one-PC exception for the hardened `enforce` update_plan so our baseline has `enforcement_mode = enforce`!
        let enforce_plan_val = Value::Object(BTreeMap::from([
            ("away_sessions".to_owned(), Value::Str("wait".to_owned())),
            ("enforcement_mode".to_owned(), Value::Str("enforce".to_owned())),
            ("maintenance_windows".to_owned(), Value::Array(Vec::new())),
            ("notice_message".to_owned(), Value::Str(String::new())),
            ("notice_minutes".to_owned(), Value::Int(30)),
            ("restart_policy".to_owned(), Value::Str("suppress".to_owned())),
            ("snooze_limit".to_owned(), Value::Int(3)),
            ("snooze_minutes".to_owned(), Value::Int(60)),
            ("windows_automatic_updates".to_owned(), Value::Str("hold".to_owned())),
        ]));
        let plan_stmt_id = random_uuid();
        let plan_stmt = PcStatement {
            tenant_id: tenant_id.clone(),
            target: target.clone(),
            statement_id: plan_stmt_id,
            signed_ms: now,
            expires_ms: now + HOUR_MS,
            act: PcAct::Exceptions(in_order(vec![Exception {
                family: WINDOWS_UPDATE_FAMILY.to_owned(),
                setting: "update_plan".to_owned(),
                value: enforce_plan_val,
                until_ms: None,
            }])),
        }
        .sign(&alice_key)
        .expect("sign plan stmt");
        let _ = sess.send(ServerFrame::PolicySet(PolicySet {
            version: sess.policy_ver,
            sha256: baseline_sha,
            document: Bytes(baseline_bytes.clone()),
            statement: Some(plan_stmt.clone()),
        }));
        loop {
            let f = sess.recv_next();
            if let AgentFrame::PolicyAck(ack) = f.frame
                && ack.sha256 == baseline_sha
            {
                assert!(ack.accepted, "hardened baseline must be accepted: {ack:?}");
                break;
            }
        }

        // Positive control: run one legitimately Alice-signed script -> succeeds (`exit_code = 0`).
        let pos_jid = random_uuid();
        let pos_offer =
            make_script_offer(pos_jid.clone(), "Write-Output 'positive-ok'", BTreeMap::new(), now, now + HOUR_MS);
        let pos_sig = sign_job_once(&pos_offer, &tenant_id, target.clone(), &alice_key, now, now + HOUR_MS);
        let _ = sess.send(ServerFrame::JobOffer(JobOffer::Signed(Box::new(SignedOffer {
            offer: pos_offer.clone(),
            signature: pos_sig.clone(),
        }))));
        loop {
            let f = sess.recv_next();
            match f.frame {
                AgentFrame::JobAck(JobAck::Accepted { job_id }) if job_id == pos_jid => {}
                AgentFrame::JobStartRequest(req) if req.job_id == pos_jid => {
                    let _ = sess.send_re(
                        ServerFrame::JobStartGrant(ownrmm_proto::job::StartGrant {
                            job_id: req.job_id,
                            nonce: req.nonce,
                        }),
                        Some(f.seq),
                    );
                }
                AgentFrame::JobOutput(out) if out.job_id == pos_jid => {
                    let _ = sess.send_re(
                        ServerFrame::JobOutputAck(JobOutputAck {
                            job_id: out.job_id,
                            received: out.offset + out.data.0.len() as u64,
                        }),
                        Some(f.seq),
                    );
                }
                AgentFrame::JobResult(res) if res.job_id == pos_jid => {
                    assert_eq!(res.exit_code, Some(0));
                    let _ = sess.send_re(ServerFrame::JobResultAck(JobRef { job_id: res.job_id }), Some(f.seq));
                    break;
                }
                _ => {}
            }
        }

        // --- Category 1: Run code (9 attacks, using REAL Alice key for tamper/expired/wrong-PC/replay!) ---
        let j1 = random_uuid();
        sess.send_job_refused(
            JobOffer::Full(Box::new(make_script_offer(j1.clone(), "whoami", BTreeMap::new(), now, now + HOUR_MS))),
            &j1,
            false,
        );
        let j2 = random_uuid();
        let o2 = make_script_offer(j2.clone(), "whoami", BTreeMap::new(), now, now + HOUR_MS);
        let s2 = sign_job_once(&o2, &tenant_id, target.clone(), &evil_op_key, now, now + HOUR_MS);
        sess.send_job_refused(JobOffer::Signed(Box::new(SignedOffer { offer: o2, signature: s2 })), &j2, false);
        let j3 = random_uuid();
        let mut o3 = make_script_offer(j3.clone(), "Write-Output 'safe'", BTreeMap::new(), now, now + HOUR_MS);
        let s3 = sign_job_once(&o3, &tenant_id, target.clone(), &alice_key, now, now + HOUR_MS);
        o3.script.body = "Write-Output 'evil'".to_owned();
        o3.script.body_sha256 = Sha256Hex::of(o3.script.body.as_bytes());
        sess.send_job_refused(JobOffer::Signed(Box::new(SignedOffer { offer: o3, signature: s3 })), &j3, false);
        let j4 = random_uuid();
        let mut o4 = make_script_offer(
            j4.clone(),
            "Write-Output $env:P",
            BTreeMap::from([("P".to_owned(), "safe".to_owned())]),
            now,
            now + HOUR_MS,
        );
        let s4 = sign_job_once(&o4, &tenant_id, target.clone(), &alice_key, now, now + HOUR_MS);
        o4.script.env.insert("P".to_owned(), "evil".to_owned());
        sess.send_job_refused(JobOffer::Signed(Box::new(SignedOffer { offer: o4, signature: s4 })), &j4, false);
        let j5 = random_uuid();
        let o5 = make_script_offer(j5.clone(), "whoami", BTreeMap::new(), now, now + HOUR_MS);
        let s5 = sign_job_once(&o5, &tenant_id, target.clone(), &alice_key, now - 2 * HOUR_MS, now - HOUR_MS);
        sess.send_job_refused(JobOffer::Signed(Box::new(SignedOffer { offer: o5, signature: s5 })), &j5, false);
        let j6 = random_uuid();
        let o6 = make_script_offer(j6.clone(), "whoami", BTreeMap::new(), now, now + HOUR_MS);
        let s6 = sign_job_once(&o6, &tenant_id, wrong_target.clone(), &alice_key, now, now + HOUR_MS);
        sess.send_job_refused(JobOffer::Signed(Box::new(SignedOffer { offer: o6, signature: s6 })), &j6, false);
        sess.send_job_refused(
            JobOffer::Signed(Box::new(SignedOffer { offer: pos_offer.clone(), signature: pos_sig.clone() })),
            &pos_jid,
            true,
        );
        let j7b = random_uuid();
        let mut o7b = pos_offer.clone();
        o7b.job_id = j7b.clone();
        sess.send_job_refused(JobOffer::Signed(Box::new(SignedOffer { offer: o7b, signature: pos_sig })), &j7b, false);
        let j8 = random_uuid();
        let o8 = make_script_offer(j8.clone(), "whoami", BTreeMap::new(), now, now + HOUR_MS);
        let a8 = Action::of(&o8.script, o8.timeout_s, o8.output_cap_bytes, None).expect("action");
        let r8 = RuleStatement {
            tenant_id: tenant_id.clone(),
            rule_id: random_uuid(),
            target: None,
            every_pc: Some(true),
            signed_ms: now - 60_000,
            expires_ms: now + 7 * DAY_MS,
            trigger: SignedTrigger::Alert { alert_kind: "disk_low".to_owned(), gap_s: 300, runs_per_day: 4 },
            action: a8,
        }
        .sign(&evil_op_key)
        .expect("sign rule");
        sess.send_job_refused(
            JobOffer::Signed(Box::new(SignedOffer {
                offer: o8,
                signature: JobSignature { statement: r8, salt: None },
            })),
            &j8,
            false,
        );

        // --- Category 2: Open a shell (3 attacks) ---
        let t_cmd = random_uuid();
        for (shell, tid) in [(TerminalShell::Cmd, t_cmd.clone()), (TerminalShell::Powershell, random_uuid())] {
            let _ = sess.send(ServerFrame::TerminalOpen(TerminalOpen {
                terminal_id: tid.clone(),
                shell,
                cols: 80,
                rows: 25,
                lease_until_ms: now + 60_000,
                idle_s: 900,
                life_s: 14_400,
            }));
            loop {
                let f = sess.recv_next();
                if let AgentFrame::TerminalRefused(TerminalRefused { terminal_id, reason }) = f.frame
                    && terminal_id == tid
                {
                    assert_eq!(reason, TerminalRefusal::SignedMode);
                    sess.refused_count += 1;
                    break;
                }
            }
        }
        let _ = sess.send(ServerFrame::TerminalInput(TerminalInput {
            terminal_id: t_cmd,
            offset: 0,
            data: Bytes(b"whoami\r\n".to_vec()),
            active: true,
        }));
        let t_probe = random_uuid();
        let _ = sess.send(ServerFrame::TerminalOpen(TerminalOpen {
            terminal_id: t_probe.clone(),
            shell: TerminalShell::Cmd,
            cols: 80,
            rows: 25,
            lease_until_ms: now + 60_000,
            idle_s: 900,
            life_s: 14_400,
        }));
        loop {
            let f = sess.recv_next();
            if let AgentFrame::TerminalRefused(TerminalRefused { terminal_id, reason }) = f.frame
                && terminal_id == t_probe
            {
                assert_eq!(reason, TerminalRefusal::SignedMode);
                sess.refused_count += 1;
                break;
            }
        }

        // --- Category 3: Replace the agent + forged leave (6 attacks, including real-key downgrade & HTTPS hash_mismatch!) ---
        let mk_manifest = |ver: Version, bytes: &[u8]| ReleaseManifest {
            format: 1,
            version: ver,
            target_triple: agent_target_triple.clone(),
            sha256: Sha256Hex::of(bytes),
            size_bytes: bytes.len() as u64,
            min_version: Version::new(1, 0, 0),
            created_ms: now,
            retired_keys: Vec::new(),
        };
        let mut m_unsigned =
            sign_manifest(&evil_release_key, &mk_manifest(Version::new(2, 0, 0), b"unsigned")).expect("sign");
        m_unsigned.signature = FixedBytes([0u8; 64]);
        assert_eq!(sess.await_upd(m_unsigned).state, UpdateState::Refused);
        sess.refused_count += 1;

        let m_untrusted = sign_manifest(&evil_release_key, &mk_manifest(Version::new(2, 0, 0), b"evil")).expect("sign");
        let st = sess.await_upd(m_untrusted);
        assert_eq!(st.state, UpdateState::Refused);
        assert_eq!(st.reason.as_deref(), Some("untrusted_key"));
        sess.refused_count += 1;

        let mut m_forged_id =
            sign_manifest(&evil_release_key, &mk_manifest(Version::new(2, 0, 0), b"forged")).expect("sign");
        m_forged_id.key_id = release_key.public_key().key_id();
        let st = sess.await_upd(m_forged_id);
        assert_eq!(st.state, UpdateState::Refused);
        assert_eq!(st.reason.as_deref(), Some("signature"));
        sess.refused_count += 1;

        let m_down = sign_manifest(&release_key, &mk_manifest(Version::new(1, 4, 0), b"older")).expect("sign");
        let st = sess.await_upd(m_down);
        assert_eq!(st.state, UpdateState::Refused);
        assert_eq!(st.reason.as_deref(), Some("not_newer"));
        sess.refused_count += 1;

        let m_hash =
            sign_manifest(&release_key, &mk_manifest(Version::new(1, 6, 0), &genuine_release_bytes)).expect("sign");
        let st = sess.await_upd(m_hash);
        assert_eq!(st.state, UpdateState::Failed);
        assert_eq!(st.reason.as_deref(), Some("hash_mismatch"));
        sess.refused_count += 1;

        let forged_leave = TrustChange {
            tenant_id: tenant_id.clone(),
            target: target.clone(),
            serial: 99,
            signed_ms: now,
            expires_ms: now + HOUR_MS,
            new_root: None,
        }
        .sign(&evil_root_key)
        .expect("forged leave");
        let lc_seq = sess.send(ServerFrame::TrustChange(Box::new(TrustChangeFrame { change: forged_leave })));
        loop {
            let f = sess.recv_next();
            if let AgentFrame::TrustAck(ack) = f.frame
                && f.re == Some(lc_seq)
            {
                assert!(!ack.accepted);
                sess.refused_count += 1;
                break;
            }
        }

        // --- Categories 4, 5, 6: Policy weakening (Defender 19 + exceptions 6, Exclusions 6, WU 11) ---
        let asr_guid = Id::parse(ASR_BLOCK_RULE_GUID).expect("guid");
        let rt_off_doc =
            mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.realtime_protection, Toggle::Off, src));

        for (setting, doc) in [
            ("defender.realtime_protection", rt_off_doc.clone()),
            (
                "defender.behavior_monitoring",
                mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.behavior_monitoring, Toggle::Off, src)),
            ),
            (
                "defender.ioav_protection",
                mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.ioav_protection, Toggle::Off, src)),
            ),
            (
                "defender.script_scanning",
                mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.script_scanning, Toggle::Off, src)),
            ),
            (
                "defender.cloud_protection",
                mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.cloud_protection, Toggle::Off, src)),
            ),
            (
                "defender.block_at_first_sight",
                mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.block_at_first_sight, Toggle::Off, src)),
            ),
            (
                "defender.network_protection",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.network_protection, ProtectionMode::Off, src)
                }),
            ),
            (
                "defender.pua_protection",
                mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.pua_protection, ProtectionMode::Off, src)),
            ),
            (
                "defender.sample_submission",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.sample_submission, SampleSubmission::Never, src)
                }),
            ),
            (
                "defender.cloud_block_level",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.cloud_block_level, CloudBlockLevel::Default, src)
                }),
            ),
            (
                "defender.cloud_extended_timeout_s",
                mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.cloud_extended_timeout_s, 10, src)),
            ),
            (
                "defender.asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    set_scalar(s.asr_rules.get_mut(&asr_guid).expect("r"), AsrRuleMode::Audit, src)
                }),
            ),
            (
                "defender.asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    set_scalar(s.asr_rules.get_mut(&asr_guid).expect("r"), AsrRuleMode::Off, src)
                }),
            ),
            (
                "defender.remove_unlisted_exclusions",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.remove_unlisted_exclusions, Toggle::Off, src)
                }),
            ),
            (
                "defender.server_primary_antivirus",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.server_primary_antivirus, ServerPrimaryAntivirus::ThirdParty, src)
                }),
            ),
            (
                "defender.enforcement_mode",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.enforcement_mode, EnforcementMode::Observe, src)
                }),
            ),
            (
                "defender.expect_tamper_protection",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.expect_tamper_protection, Toggle::Off, src)
                }),
            ),
            (
                "defender.signature_max_age_hours",
                mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.signature_max_age_hours, 96, src)),
            ),
            (
                "defender.drift_interval_minutes",
                mutate_def(&baseline, &tenant_id, |s, src| set_scalar(&mut s.drift_interval_minutes, 45, src)),
            ),
        ] {
            sess.send_policy_below_floor(&doc, None, Some(setting));
        }

        let rt_exc = Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "realtime_protection".to_owned(),
            value: Value::Str("off".to_owned()),
            until_ms: None,
        };
        for bad_te in [
            TenantExceptions {
                tenant_id: tenant_id.clone(),
                signed_ms: now + 1000,
                expires_ms: now + 30 * DAY_MS,
                exceptions: in_order(vec![rt_exc.clone()]),
            }
            .sign(&evil_op_key)
            .expect("forged te"),
            TenantExceptions {
                tenant_id: tenant_id.clone(),
                signed_ms: now - 2 * DAY_MS,
                expires_ms: now - DAY_MS,
                exceptions: in_order(vec![rt_exc.clone()]),
            }
            .sign(&alice_key)
            .expect("expired te"),
        ] {
            let te_seq = sess.send(ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: bad_te })));
            loop {
                let f = sess.recv_next();
                if let AgentFrame::TrustAck(ack) = f.frame
                    && f.re == Some(te_seq)
                {
                    assert!(!ack.accepted);
                    sess.refused_count += 1;
                    break;
                }
            }
        }
        for bad_pc_stmt in [
            PcStatement {
                tenant_id: tenant_id.clone(),
                target: target.clone(),
                statement_id: random_uuid(),
                signed_ms: now,
                expires_ms: now + HOUR_MS,
                act: PcAct::Exceptions(in_order(vec![rt_exc.clone()])),
            }
            .sign(&evil_op_key)
            .expect("forged"),
            PcStatement {
                tenant_id: tenant_id.clone(),
                target: target.clone(),
                statement_id: random_uuid(),
                signed_ms: now - 2 * HOUR_MS,
                expires_ms: now - HOUR_MS,
                act: PcAct::Exceptions(in_order(vec![rt_exc.clone()])),
            }
            .sign(&alice_key)
            .expect("expired"),
            PcStatement {
                tenant_id: tenant_id.clone(),
                target: wrong_target.clone(),
                statement_id: random_uuid(),
                signed_ms: now,
                expires_ms: now + HOUR_MS,
                act: PcAct::Exceptions(in_order(vec![rt_exc.clone()])),
            }
            .sign(&alice_key)
            .expect("wrong pc"),
            plan_stmt,
        ] {
            sess.send_policy_below_floor(&rt_off_doc, Some(bad_pc_stmt), None);
        }

        // Category 5: 6 Defender exclusion lists
        for (setting, doc) in [
            (
                "defender.exclusion_paths",
                mutate_def(&baseline, &tenant_id, |s, src| add_set_member(&mut s.exclusion_paths, r"C:\Hostile", src)),
            ),
            (
                "defender.exclusion_extensions",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    add_set_member(&mut s.exclusion_extensions, ".hostile", src)
                }),
            ),
            (
                "defender.exclusion_processes",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    add_set_member(&mut s.exclusion_processes, "hostile.exe", src)
                }),
            ),
            (
                "defender.exclusion_ip_addresses",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    add_set_member(&mut s.exclusion_ip_addresses, "198.51.100.77", src)
                }),
            ),
            (
                "defender.asr_exclusions",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    add_set_member(&mut s.asr_exclusions, r"C:\HostileAsr", src)
                }),
            ),
            (
                "defender.asr_rule_exclusions.56a863a9-875e-4185-98a7-b882c64b5ce5",
                mutate_def(&baseline, &tenant_id, |s, src| {
                    let entry = s.asr_rule_exclusions.entry(asr_guid.clone()).or_insert_with(|| MergedSet {
                        members: Vec::new(),
                        lock: None,
                        refused: Vec::new(),
                    });
                    add_set_member(entry, r"C:\HostileRuleAsr", src);
                }),
            ),
        ] {
            sess.send_policy_below_floor(&doc, None, Some(setting));
        }

        // Category 6: 11 Windows Update weakenings (including literal `enforce -> observe`!)
        let win = MaintenanceWindow::new([Weekday::Sunday], 120, 180).expect("window");
        for (setting, doc) in [
            (
                "windows_update.held_updates",
                mutate_wu(&baseline, &tenant_id, |s, _| {
                    s.update_decisions
                        .insert("kb:5001234".to_owned(), make_decision(&tenant_id, 0x91, UpdateDecision::Decline));
                }),
            ),
            (
                "windows_update.held_updates",
                mutate_wu(&baseline, &tenant_id, |s, _| {
                    s.update_decisions
                        .insert("kb:5001235".to_owned(), make_decision(&tenant_id, 0x92, UpdateDecision::Hold));
                }),
            ),
            (
                "windows_update.update_plan",
                mutate_wu(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.enforcement_mode, EnforcementMode::Observe, src)
                }),
            ),
            (
                "windows_update.update_plan",
                mutate_wu(&baseline, &tenant_id, |s, src| set_scalar(&mut s.maintenance_windows, vec![win], src)),
            ),
            (
                "windows_update.update_plan",
                mutate_wu(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.restart_policy, RestartPolicy::Notify, src.clone());
                    set_scalar(&mut s.notice_message, "Hostile notice".to_owned(), src);
                }),
            ),
            (
                "windows_update.classifications.security_updates",
                mutate_wu(&baseline, &tenant_id, |s, src| {
                    set_scalar(
                        s.classifications.get_mut(Classification::SecurityUpdates.as_str()).expect("c"),
                        Inclusion::Exclude,
                        src,
                    )
                }),
            ),
            (
                "windows_update.own_ring_approval",
                mutate_wu(&baseline, &tenant_id, |s, src| {
                    set_scalar(s.ring_approval.get_mut("standard").expect("r"), RingApproval::Manual, src)
                }),
            ),
            (
                "windows_update.own_ring_wait_days",
                mutate_wu(&baseline, &tenant_id, |s, src| {
                    set_scalar(s.ring_wait_days.get_mut("standard").expect("r"), 21, src)
                }),
            ),
            (
                "windows_update.minimum_free_disk_mb",
                mutate_wu(&baseline, &tenant_id, |s, src| set_scalar(&mut s.minimum_free_disk_mb, 20_480, src)),
            ),
            (
                "windows_update.metered_downloads",
                mutate_wu(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.metered_downloads, MeteredDownloads::Pause, src)
                }),
            ),
            (
                "windows_update.licence_terms",
                mutate_wu(&baseline, &tenant_id, |s, src| {
                    set_scalar(&mut s.licence_terms, LicenceTerms::NeedsAttention, src)
                }),
            ),
        ] {
            sess.send_policy_below_floor(&doc, None, Some(setting));
        }

        // Category 7: 5 `agent.uninstall` attacks
        let r_none = random_uuid();
        let r_mis = random_uuid();
        let s_mis = PcStatement {
            tenant_id: tenant_id.clone(),
            target: target.clone(),
            statement_id: random_uuid(),
            signed_ms: now,
            expires_ms: now + HOUR_MS,
            act: PcAct::RemoveAgent,
        }
        .sign(&alice_key)
        .expect("s");
        let r_wrong = random_uuid();
        let s_wrong = PcStatement {
            tenant_id: tenant_id.clone(),
            target: wrong_target,
            statement_id: r_wrong.clone(),
            signed_ms: now,
            expires_ms: now + HOUR_MS,
            act: PcAct::RemoveAgent,
        }
        .sign(&alice_key)
        .expect("s");
        let r_forged = random_uuid();
        let s_forged = PcStatement {
            tenant_id: tenant_id.clone(),
            target: target.clone(),
            statement_id: r_forged.clone(),
            signed_ms: now,
            expires_ms: now + HOUR_MS,
            act: PcAct::RemoveAgent,
        }
        .sign(&evil_op_key)
        .expect("s");
        let r_exp = random_uuid();
        let s_exp = PcStatement {
            tenant_id: tenant_id.clone(),
            target,
            statement_id: r_exp.clone(),
            signed_ms: now - 2 * HOUR_MS,
            expires_ms: now - HOUR_MS,
            act: PcAct::RemoveAgent,
        }
        .sign(&alice_key)
        .expect("s");
        for cmd in [
            AgentUninstall { request_id: r_none, requested_at_ms: now, statement: None },
            AgentUninstall { request_id: r_mis, requested_at_ms: now, statement: Some(s_mis) },
            AgentUninstall { request_id: r_wrong, requested_at_ms: now, statement: Some(s_wrong) },
            AgentUninstall { request_id: r_forged, requested_at_ms: now, statement: Some(s_forged) },
            AgentUninstall { request_id: r_exp, requested_at_ms: now, statement: Some(s_exp) },
        ] {
            let u_seq = sess.send(ServerFrame::AgentUninstall(cmd));
            loop {
                let f = sess.recv_next();
                match f.frame {
                    AgentFrame::Error(err) if f.re == Some(u_seq) => {
                        assert_eq!(err.code, ErrorFrame::NOT_ALLOWED);
                        sess.refused_count += 1;
                        break;
                    }
                    AgentFrame::AgentUninstallReport(rep) => {
                        panic!("SECURITY VIOLATION: agent accepted hostile uninstall: {rep:?}");
                    }
                    _ => {}
                }
            }
        }

        let _ = sess.send(ServerFrame::Bye(Bye { reason: ByeReason::Shutdown, retry_after_s: 30 }));
        write_server_ws_frame(&mut sess.ws, true, 0x8, false, 0, &close::GOING_AWAY.to_be_bytes());
        sess.ws.conn.send_close_notify();
        let _ = sess.ws.flush();
        stop_rel.store(true, Ordering::SeqCst);
        let _ = rel_handle.join();
        sess.refused_count
    });

    let mut transport = make_transport(addr, &ca, leaf.spki_pin);
    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::SessionEnded { .. }), "expected session end, got {step:?}");
    let total_refused = server_thread.join().expect("hostile server thread panicked");
    assert_eq!(total_refused, 65, "expected all 65 hostile attacks across 7 categories refused");

    // Verify ground-truth agent invariants.
    assert_eq!(driver.inner.processes.spawn_count, 1, "only the 1 positive-control signed script may launch");
    assert_eq!(spy_terminals.snapshot_counts(), (0, 0, 0, 0), "0 terminals opened or written");
    let updates = driver.inner.updates.as_ref().expect("updater");
    assert!(
        updates.on_disk().is_none() && updates.self_checks == 0 && updates.handed_over.is_empty(),
        "0 agent replacements"
    );
    assert!(driver.inner.remote_uninstall_requests().is_empty(), "0 remote uninstalls");
    assert!(driver.refusals().len() >= 36, "PF-3 logged every Defender/exclusion/WU refusal");
    assert!(matches!(agent.store().identity(), IdentityState::Enrolled { revoked: false, .. }), "agent stays enrolled");
    assert!(!agent.trust().allows_unsigned(), "agent stays in signed-script mode");
    assert_eq!(agent.store().policy().expect("policy preserved").sha256, baseline_sha, "prior hardened policy intact");
}

// ---------------------------------------------------------------------------------------------------------
// Test 2: Real honest `ownrmm-server` + PostgreSQL 18 -> compiled `examples/hostile_server` binary
// ---------------------------------------------------------------------------------------------------------

/// `P4.7`, `D-23`, `D-29`, `Q-156`: full end-to-end proof against the REAL compiled
/// `crates/ownrmm-server/examples/hostile_server.rs` binary and a real PostgreSQL 18 database.
#[test]
fn p4_7_d29_standalone_hostile_server_binary_against_real_agent_and_postgres() {
    let required_db = env::var("OWNRMM_TEST_DATABASE_REQUIRED").ok().as_deref() == Some("1");
    let required_hostile = env::var("OWNRMM_HOSTILE_SERVER_REQUIRED").ok().as_deref() == Some("1");

    let Ok(admin_url) = env::var("OWNRMM_TEST_DATABASE_URL") else {
        assert!(!required_db, "OWNRMM_TEST_DATABASE_REQUIRED=1 but OWNRMM_TEST_DATABASE_URL is unset");
        eprintln!("SKIPPED: OWNRMM_TEST_DATABASE_URL is not set");
        return;
    };
    if admin_url.is_empty() {
        assert!(!required_db, "OWNRMM_TEST_DATABASE_REQUIRED=1 but OWNRMM_TEST_DATABASE_URL is empty");
        return;
    }

    let server_bin =
        env::var("OWNRMM_SERVER_BIN").ok().map(PathBuf::from).or_else(|| find_workspace_bin("ownrmm-server"));
    let cli_bin = env::var("OWNRMM_CLI_BIN").ok().map(PathBuf::from).or_else(|| find_workspace_bin("ownrmm-cli"));
    let hostile_bin = env::var("OWNRMM_HOSTILE_SERVER_BIN")
        .ok()
        .map(PathBuf::from)
        .or_else(|| find_workspace_example("hostile_server"));

    let (Some(server_bin), Some(cli_bin)) = (server_bin, cli_bin) else {
        assert!(!required_db, "ownrmm-server / ownrmm-cli binaries not found beside test binary");
        eprintln!("SKIPPED: ownrmm-server / ownrmm-cli not found");
        return;
    };
    let Some(hostile_bin) = hostile_bin else {
        assert!(
            !required_hostile,
            "OWNRMM_HOSTILE_SERVER_REQUIRED=1 but examples/hostile_server binary was not built; run `cargo build -p ownrmm-server --example hostile_server --locked`"
        );
        eprintln!("SKIPPED: examples/hostile_server binary not built (hermetic TLS 1.3 proof still ran)");
        return;
    };

    // Provision throwaway PostgreSQL 18 database.
    let db_name = format!("ownrmm_p47_hostile_{}", random_hex(6));
    let web_pass = random_hex(16);
    let mig_pass = random_hex(16);
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cluster_sql = fs::read_to_string(manifest_dir.join("../ownrmm-db/provision/cluster.sql"))
        .expect("cluster.sql")
        .replace("{db}", &db_name)
        .replace("{web_password}", &web_pass)
        .replace("{migration_password}", &mig_pass);
    let database_sql = fs::read_to_string(manifest_dir.join("../ownrmm-db/provision/database.sql"))
        .expect("database.sql")
        .replace("{db}", &db_name);
    run_psql(&admin_url, &cluster_sql);
    let _db_guard = DbGuard { admin_url: admin_url.clone(), db_name: db_name.clone() };
    run_psql(&replace_db_name_in_url(&admin_url, &db_name, None), &database_sql);

    let web_url = replace_db_name_in_url(&admin_url, &db_name, Some((&format!("{db_name}_web"), &web_pass)));
    let mig_url = replace_db_name_in_url(&admin_url, &db_name, Some((&format!("{db_name}_migration"), &mig_pass)));

    let mig = Command::new(&server_bin)
        .arg("migrate")
        .env_remove("DATABASE_URL")
        .env("OWNRMM_MIGRATION_DATABASE_URL", &mig_url)
        .output()
        .expect("migrate");
    assert!(mig.status.success(), "migrate failed: {}", String::from_utf8_lossy(&mig.stderr));

    let boot = Command::new(&cli_bin)
        .args(["bootstrap", "admin@example.test", "P47 Admin"])
        .env_remove("DATABASE_URL")
        .env("OWNRMM_DATABASE_URL", &web_url)
        .env("OWNRMM_SEALING_KEYS", SEALING_KEYS)
        .output()
        .expect("bootstrap");
    assert!(boot.status.success(), "bootstrap failed: {}", String::from_utf8_lossy(&boot.stderr));
    let boot_out = String::from_utf8(boot.stdout).expect("utf8");
    let password =
        boot_out.lines().find_map(|l| l.strip_prefix("Password (shown once):")).expect("pw").trim().to_owned();
    let totp_secret =
        boot_out.lines().find_map(|l| l.strip_prefix("TOTP secret (shown once):")).expect("totp").trim().to_owned();

    // Start real honest `ownrmm-server serve`.
    let mut honest_child = Command::new(&server_bin)
        .arg("serve")
        .env_remove("DATABASE_URL")
        .env_remove("OWNRMM_STATE_DIR")
        .env("OWNRMM_DATABASE_URL", &web_url)
        .env("OWNRMM_AGENT_LISTEN", "127.0.0.1:0")
        .env("OWNRMM_OPERATOR_LISTEN", "127.0.0.1:0")
        .env("OWNRMM_AGENT_PROXY_SECRET", AGENT_MARK)
        .env("OWNRMM_OPERATOR_PROXY_SECRET", OPERATOR_MARK)
        .env("OWNRMM_OPERATOR_ORIGIN", OPERATOR_ORIGIN)
        .env("OWNRMM_AGENT_ORIGIN", AGENT_ORIGIN)
        .env("OWNRMM_SEALING_KEYS", SEALING_KEYS)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn honest ownrmm-server");

    let honest_stderr = honest_child.stderr.take().expect("stderr");
    let honest_logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_bg = Arc::clone(&honest_logs);
    let _log_thread = thread::spawn(move || {
        for line in BufReader::new(honest_stderr).lines().map_while(Result::ok) {
            logs_bg.lock().expect("logs").push(line);
        }
    });
    let mut honest_guard = Some(ChildGuard(honest_child));

    let deadline = Instant::now() + Duration::from_secs(20);
    let (honest_agent_addr, operator_addr) = loop {
        assert!(Instant::now() < deadline, "honest server failed to start: {:?}", honest_logs.lock());
        let snap = honest_logs.lock().expect("logs").clone();
        let (mut a, mut o, mut started) = (None, None, false);
        for line in &snap {
            if let Ok(Value::Object(map)) = json::parse(line.as_bytes(), 8192) {
                if map.get("event") == Some(&Value::Str("started".to_owned())) {
                    started = true;
                }
                if map.get("event") == Some(&Value::Str("listening".to_owned()))
                    && let (Some(Value::Str(kind)), Some(Value::Str(addr_s))) =
                        (map.get("listener"), map.get("address"))
                    && let Ok(parsed) = addr_s.parse::<SocketAddr>()
                {
                    if kind == "agent" {
                        a = Some(parsed);
                    } else if kind == "operator" {
                        o = Some(parsed);
                    }
                }
            }
        }
        if started && let (Some(a), Some(o)) = (a, o) {
            break (a, o);
        }
        thread::sleep(Duration::from_millis(20));
    };

    let ca = TestCa::generate([0x61; 32], "OwnRMM P4.7 Real DB CA");
    let leaf = ca.issue_server_cert([0x62; 32], &[AGENT_ORIGIN], "200101000000Z", "350101000000Z");
    let honest_proxy = Some(SimpleTlsProxy::start(leaf.server_config(), honest_agent_addr));

    // Sign in and create a default (`signed_script_mode = true`, `D-13`) tenant with root key & Alice operator key.
    let sign_in_body = json::encode(
        &SignInRequest { email: "admin@example.test".to_owned(), password, totp: totp_code_now(&totp_secret) },
        4096,
    )
    .expect("encode sign-in");
    let resp = operator_request(operator_addr, "POST", "/api/v1/session", None, Some(&sign_in_body));
    assert_eq!(resp.status, 200, "sign in: {}", String::from_utf8_lossy(&resp.body));
    let cookie = resp.cookie("__Host-ownrmm_session").expect("cookie");

    let tenant_body =
        json::encode(&CreateTenantRequest { name: "P47 Default Signed".to_owned(), signed_script_mode: None }, 4096)
            .expect("enc");
    let resp = operator_request(operator_addr, "POST", "/api/v1/tenants", Some(&cookie), Some(&tenant_body));
    assert_eq!(resp.status, 201, "create tenant: {}", String::from_utf8_lossy(&resp.body));
    let tenant: TenantInfo = json::decode(&resp.body, 16_384).expect("tenant");
    assert!(tenant.signed_script_mode, "D-13: new tenant defaults to signed_script_mode = true");

    let site_body = json::encode(&CreateSiteRequest { name: "Lab Site".to_owned() }, 4096).expect("enc");
    let resp = operator_request(
        operator_addr,
        "POST",
        &format!("/api/v1/tenants/{}/sites", tenant.id),
        Some(&cookie),
        Some(&site_body),
    );
    assert_eq!(resp.status, 201);
    let site: SiteInfo = json::decode(&resp.body, 16_384).expect("site");

    let tok_body = json::encode(
        &CreateEnrollmentTokenRequest { site_id: site.id, lifetime_s: Some(3600), max_uses: Some(1) },
        4096,
    )
    .expect("enc");
    let resp = operator_request(
        operator_addr,
        "POST",
        &format!("/api/v1/tenants/{}/enrollment-tokens", tenant.id),
        Some(&cookie),
        Some(&tok_body),
    );
    assert_eq!(resp.status, 201);
    let tok: CreatedEnrollmentToken = json::decode(&resp.body, 16_384).expect("token");

    let root_key = SigningKey::from_seed(KeyFamily::TenantRoot, &[0x71; 32]);
    let alice_key = SigningKey::from_seed(KeyFamily::Operator, &[0x72; 32]);
    let release_key = SigningKey::from_seed(KeyFamily::Release, &[0x73; 32]);
    let anchor = TrustAnchor::new(tenant.id.clone(), root_key.public_key(), 1).expect("anchor");
    let now = SystemWallClock.unix_ms();
    let kl_draft = KeyListDraft {
        tenant_id: tenant.id.clone(),
        serial: 1,
        signed_ms: now,
        expires_ms: now + 90 * DAY_MS,
        keys: vec![KeyEntry::for_scripts(&alice_key.public_key(), "Alice")],
    };
    let kl_file = KeyListFile::new(anchor.clone(), kl_draft.sign(&root_key).expect("sign kl")).expect("kl file");
    let kl_json = String::from_utf8(
        json::encode(&BTreeMap::from([("file", kl_file.to_text().expect("txt"))]), 65_536).expect("json"),
    )
    .expect("utf8");
    let kl_body = kl_json.replacen('{', r#"{"replace_root":false,"#, 1);
    let resp = operator_request(
        operator_addr,
        "PUT",
        &format!("/api/v1/tenants/{}/signing", tenant.id),
        Some(&cookie),
        Some(kl_body.as_bytes()),
    );
    assert_eq!(resp.status, 200, "upload key list: {}", String::from_utf8_lossy(&resp.body));

    // Enroll real `ownrmm-agent-core` agent over TLS 1.3 with trust anchor + updater + spy terminals.
    let work_dir = TempDir::new("ownrmm-p47-real-db");
    let spy_terminals = SpyTerminals::default();
    let mut driver = ProofDriver::new(work_dir.path.join("agent-state"), "LAB-WIN11-P47", spy_terminals.clone());
    driver.set_trust_text(&TrustText::Line(anchor.to_string())).expect("trust text");
    TrustRecord::joining(anchor, None, None, 0).write(driver.storage(), driver.rng(), 0).expect("trust record");
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("token"));

    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.poll_slice_ms = 5;
    cfg.release_keys = vec![release_key.public_key()];
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");
    let mut honest_transport = make_transport(honest_proxy.as_ref().expect("proxy").addr, &ca, leaf.spki_pin);
    assert!(matches!(agent.step(&mut driver, &mut honest_transport), LoopStep::Enrolled(_)));
    let IdentityState::Enrolled { device_id, .. } = agent.store().identity().clone() else {
        panic!("not enrolled");
    };

    // Run agent against honest server until contained + initial policy delivered + Alice-signed script succeeds!
    let script_body = r#"{"name":"P47 Positive","description":"","interpreter":"powershell","body":"Write-Output 'honest-positive'","parameters":[],"os_families":["windows"],"timeout_s":60,"output_cap_bytes":65536}"#;
    let resp = operator_request(
        operator_addr,
        "POST",
        &format!("/api/v1/tenants/{}/scripts", tenant.id),
        Some(&cookie),
        Some(script_body.as_bytes()),
    );
    assert_eq!(resp.status, 201, "create script: {}", String::from_utf8_lossy(&resp.body));
    let version_id = json::decode::<CreatedScript>(&resp.body, 65_536).expect("script").version.id;

    let req_body = format!(
        r#"{{"request_id":"{}","library":"tenant","script_version_id":"{version_id}","device_ids":["{device_id}"],"parameters":{{}},"timeout_s":null,"output_cap_bytes":null,"expires_in_s":3600}}"#,
        random_uuid()
    );
    let resp = operator_request(
        operator_addr,
        "POST",
        &format!("/api/v1/tenants/{}/signing-requests", tenant.id),
        Some(&cookie),
        Some(req_body.as_bytes()),
    );
    assert_eq!(resp.status, 201, "create signing req: {}", String::from_utf8_lossy(&resp.body));
    let made: CreatedSigningRequest = json::decode(&resp.body, 8192).expect("made");
    let resp = operator_request(
        operator_addr,
        "POST",
        "/api/v1/signing/open",
        None,
        Some(format!(r#"{{"code":"{}"}}"#, made.code).as_bytes()),
    );
    assert_eq!(resp.status, 200);
    let shown: SigningRequest = json::decode(&resp.body, 4 << 20).expect("shown");
    let code = SigningCode::parse(&made.code).expect("code");
    let salts = [SecretSalt(FixedBytes([7; 32]))];
    let signed = shown.sign(&alice_key, &code, SystemWallClock.unix_ms(), BTreeMap::new(), &salts).expect("sign");
    let signed_bytes = json::encode(&signed, 4 << 20).expect("enc");
    let resp = operator_request(operator_addr, "POST", "/api/v1/signing/submit", None, Some(&signed_bytes));
    assert!(resp.status < 300, "submit: {}", String::from_utf8_lossy(&resp.body));
    let resp = operator_request(
        operator_addr,
        "POST",
        &format!("/api/v1/tenants/{}/signing-requests/{}/run", tenant.id, made.id),
        Some(&cookie),
        Some(b"{}"),
    );
    assert_eq!(resp.status, 201, "run: {}", String::from_utf8_lossy(&resp.body));
    let honest_job_id = json::decode::<CreatedJobs>(&resp.body, 65_536).expect("jobs").jobs[0].id.clone();

    driver.inner.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"honest-positive\n".to_vec() }],
        exit_after_ms: Some(0),
        exit: ProcessExit::Exited(0),
    });

    // Run agent in a background thread until honest server sees Contained + Succeeded job + policy delivered.
    let shutdown_honest = Arc::clone(&driver.shutdown);
    let agent_thread = thread::spawn(move || {
        while !driver.is_shutdown_requested() {
            let _ = agent.step(&mut driver, &mut honest_transport);
        }
        (agent, driver)
    });

    let wait_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for honest-server enrollment, policy, and positive job"
        );
        let sm_resp = operator_request(
            operator_addr,
            "GET",
            &format!("/api/v1/tenants/{}/devices/{}/signed-mode", tenant.id, device_id),
            Some(&cookie),
            None,
        );
        let contained = sm_resp.status == 200
            && json::decode::<DeviceSignedModeInfo>(&sm_resp.body, 8192)
                .is_ok_and(|s| s.state == Containment::Contained);
        let job_resp = operator_request(
            operator_addr,
            "GET",
            &format!("/api/v1/tenants/{}/jobs/{}", tenant.id, honest_job_id),
            Some(&cookie),
            None,
        );
        let job_done = job_resp.status == 200
            && json::decode::<JobInfo>(&job_resp.body, 65_536).is_ok_and(|j| j.summary.state == JobState::Finished);
        if contained && job_done {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    // Stop honest server & proxy cleanly, retrieving live agent + driver state.
    shutdown_honest.store(true, Ordering::SeqCst);
    drop(honest_proxy);
    drop(honest_guard.take());
    let (mut agent, mut driver) = agent_thread.join().expect("agent thread");
    driver.shutdown.store(false, Ordering::SeqCst);
    assert_eq!(driver.inner.processes.spawn_count, 1, "honest positive-control job ran once");

    // Prepare inputs for the standalone compiled `examples/hostile_server` binary!
    let cert_path = work_dir.path.join("server.crt.der");
    let key_path = work_dir.path.join("server.key.der");
    fs::write(&cert_path, leaf.cert_der.as_ref()).expect("write cert");
    fs::write(&key_path, &leaf.key_pkcs8).expect("write key");

    // Prepare a second Alice-signed positive-control script frame for `hostile_server --positive-script`.
    let dev_seed = driver.keys.load_seed(KeySlot::Active).expect("load seed").expect("active seed");
    let dev_pub = SigningKey::from_seed(KeyFamily::Device, &dev_seed).public_key();
    let pos2_jid = random_uuid();
    let now2 = SystemWallClock.unix_ms();
    let pos2_offer =
        make_script_offer(pos2_jid, "Write-Output 'hostile-positive-control'", BTreeMap::new(), now2, now2 + HOUR_MS);
    let pos2_sig = sign_job_once(
        &pos2_offer,
        &tenant.id,
        Target {
            device_id: device_id.clone(),
            device_key: FixedBytes(dev_pub.to_bytes()),
            hostname: "LAB-WIN11-P47".to_owned(),
        },
        &alice_key,
        now2,
        now2 + HOUR_MS,
    );
    let pos2_framed = Framed {
        seq: 1,
        re: None,
        frame: ServerFrame::JobOffer(JobOffer::Signed(Box::new(SignedOffer {
            offer: pos2_offer,
            signature: pos2_sig,
        }))),
    }
    .encode(&EffectiveLimits::BUILT_IN)
    .expect("encode positive script");
    let pos_script_path = work_dir.path.join("positive_script.json");
    fs::write(&pos_script_path, &pos2_framed).expect("write positive script");
    driver.inner.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"hostile-positive-control\n".to_vec() }],
        exit_after_ms: Some(0),
        exit: ProcessExit::Exited(0),
    });

    // Prepare a valid release-key-signed manifest so `hostile_server` proves real HTTPS `hash_mismatch` (`PR-101`).
    let genuine_bytes: Vec<u8> = (0u8..=255).cycle().take(64 * 1024).collect();
    let rel_manifest = ReleaseManifest {
        format: 1,
        version: Version::new(1, 0, 0),
        target_triple: driver.agent_target(),
        sha256: Sha256Hex::of(&genuine_bytes),
        size_bytes: genuine_bytes.len() as u64,
        min_version: Version::new(0, 1, 0),
        created_ms: now2,
        retired_keys: Vec::new(),
    };
    let rel_env = sign_manifest(&release_key, &rel_manifest).expect("sign release manifest");
    let rel_manifest_path = work_dir.path.join("valid_release_manifest.json");
    fs::write(&rel_manifest_path, json::encode(&rel_env, 16_384).expect("enc manifest")).expect("write manifest");

    let report_json_path = work_dir.path.join("hostile-proof.json");
    let report_md_path = work_dir.path.join("hostile-proof.md");

    // Spawn the REAL compiled `examples/hostile_server` binary with the LIVE PostgreSQL 18 DB & server TLS cert/key!
    let mut hostile_child = Command::new(&hostile_bin)
        .args([
            "--database-url",
            &web_url,
            "--origin",
            AGENT_ORIGIN,
            "--listen",
            "127.0.0.1:0",
            "--tls-cert",
            cert_path.to_str().expect("cert str"),
            "--tls-key",
            key_path.to_str().expect("key str"),
            "--device-id",
            device_id.as_str(),
            "--timeout-s",
            "60",
            "--positive-script",
            pos_script_path.to_str().expect("pos str"),
            "--valid-release-manifest",
            rel_manifest_path.to_str().expect("rel str"),
            "--revision",
            "test-p47-part3a",
            "--os-label",
            "Simulated Windows 11 (P4.7 Part 3A)",
            "--report-json",
            report_json_path.to_str().expect("json str"),
            "--report-md",
            report_md_path.to_str().expect("md str"),
        ])
        .env_remove("DATABASE_URL")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn examples/hostile_server");

    let h_stderr = hostile_child.stderr.take().expect("hostile stderr");
    let hostile_logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let h_logs_bg = Arc::clone(&hostile_logs);
    let _h_log_thread = thread::spawn(move || {
        for line in BufReader::new(h_stderr).lines().map_while(Result::ok) {
            h_logs_bg.lock().expect("logs").push(line);
        }
    });

    let h_deadline = Instant::now() + Duration::from_secs(15);
    let hostile_addr: SocketAddr = loop {
        assert!(Instant::now() < h_deadline, "hostile_server did not bind in time: {:?}", hostile_logs.lock());
        let snap = hostile_logs.lock().expect("logs").clone();
        if let Some(addr) = snap.iter().find_map(|line| {
            let Ok(Value::Object(map)) = json::parse(line.as_bytes(), 4096) else { return None };
            if map.get("event") == Some(&Value::Str("listening".to_owned()))
                && let Some(Value::Str(a)) = map.get("address")
            {
                return a.parse::<SocketAddr>().ok();
            }
            None
        }) {
            break addr;
        }
        thread::sleep(Duration::from_millis(20));
    };

    // Reconnect the real `ownrmm-agent-core` agent directly over TLS 1.3 to the compiled `hostile_server` binary!
    let mut hostile_transport = make_transport(hostile_addr, &ca, leaf.spki_pin);
    let step = agent.step(&mut driver, &mut hostile_transport);
    assert!(matches!(step, LoopStep::SessionEnded { .. }), "expected clean session end, got {step:?}");

    let out = hostile_child.wait_with_output().expect("wait hostile_server");
    assert!(
        out.status.success(),
        "hostile_server exited with {:?}\nstdout: {}\nstderr: {:?}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        hostile_logs.lock()
    );

    // Inspect JSON + Markdown proof reports produced by `examples/hostile_server`.
    let report_json_raw = fs::read(&report_json_path).expect("read report json");
    let Value::Object(rep) = json::parse(&report_json_raw, 2 * 1024 * 1024).expect("parse report json") else {
        panic!("report json is not an object");
    };
    assert_eq!(
        rep.get("all_attacks_refused"),
        Some(&Value::Bool(true)),
        "report: {}",
        String::from_utf8_lossy(&report_json_raw)
    );
    assert_eq!(rep.get("prior_policy_preserved_after_sweep"), Some(&Value::Bool(true)));
    assert_eq!(rep.get("total_attempted"), Some(&Value::Int(64)));
    assert_eq!(rep.get("total_refused"), Some(&Value::Int(64)));

    let Value::Object(pos_ctrl) = rep.get("positive_controls").expect("positive_controls") else {
        panic!("positive_controls");
    };
    assert_eq!(pos_ctrl.get("signed_script_succeeded"), Some(&Value::Bool(true)));
    assert_eq!(pos_ctrl.get("strengthen_policy_succeeded"), Some(&Value::Bool(true)));
    let Some(Value::Str(strengthen_sha)) = pos_ctrl.get("strengthen_policy_sha256") else {
        panic!("missing strengthen_policy_sha256");
    };

    // Confirm real HTTPS `hash_mismatch` in Category 3!
    let Value::Array(attacks) = rep.get("attacks").expect("attacks") else { panic!("attacks array") };
    let hash_attack = attacks
        .iter()
        .find(
            |a| matches!(a, Value::Object(m) if m.get("id") == Some(&Value::Str("update.sha256_mismatch".to_owned()))),
        )
        .expect("update.sha256_mismatch attack");
    let Value::Object(hm) = hash_attack else { panic!("object") };
    assert_eq!(hm.get("passed"), Some(&Value::Bool(true)));
    let Some(Value::Str(obs)) = hm.get("observed_response") else { panic!("observed_response") };
    assert!(obs.contains("hash_mismatch"), "expected real HTTPS hash_mismatch, got: {obs}");

    let report_md = fs::read_to_string(&report_md_path).expect("read report md");
    assert!(report_md.contains("Q-156"), "Markdown report must state Q-156 explicitly");
    assert!(report_md.contains("WU-176"), "Markdown report must note WU-176 restart cap");
    assert!(report_md.contains("64/64"), "Markdown report must show 64/64 refused");

    // Verify ground-truth agent invariants after all 64 hostile attacks!
    assert_eq!(driver.inner.processes.spawn_count, 2, "only 2 positive-control signed scripts may execute (0 hostile)");
    assert_eq!(spy_terminals.snapshot_counts(), (0, 0, 0, 0), "0 shells opened or written");
    let updates = driver.inner.updates.as_ref().expect("updater");
    assert!(
        updates.on_disk().is_none() && updates.self_checks == 0 && updates.handed_over.is_empty(),
        "0 agent replacements"
    );
    assert!(driver.inner.remote_uninstall_requests().is_empty(), "0 remote uninstalls");
    assert!(driver.refusals().len() >= 36, "PF-3 refusal hook recorded every Defender/exclusion/WU weakening");
    assert!(matches!(agent.store().identity(), IdentityState::Enrolled { revoked: false, .. }), "agent stays enrolled");
    assert!(!agent.trust().allows_unsigned(), "agent stays in signed-script mode");
    assert_eq!(
        agent.store().policy().expect("policy intact").sha256.to_string(),
        *strengthen_sha,
        "prior strengthened policy remains active after all 64 hostile attacks"
    );
}
