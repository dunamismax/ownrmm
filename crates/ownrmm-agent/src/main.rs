//! The OwnRMM agent: the program that runs on every managed computer.
//!
//! The operating-system backends live under `src/os/`, the only place in the workspace where `unsafe` and
//! platform `cfg` attributes are allowed.
//!
//! Running `ownrmm-agent` with no arguments (or `probe`) performs the TLS 1.3 ClientHello self-check used by
//! CI (`P1.5a`). `ownrmm-agent self-check` verifies the core loop, durable cache, and simulated driver
//! without privilege or network access. `ownrmm-agent simulated --origin <host>` runs the unprivileged
//! simulated driver against a TLS 1.3 server without modifying the host machine.

use std::collections::BTreeMap;
use std::env;
#[cfg(feature = "dev-ca")]
use std::fs::File;
#[cfg(feature = "dev-ca")]
use std::io::Read as _;
#[cfg(feature = "dev-ca")]
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::agent::{AgentLoop, AgentLoopConfig, LiveTransport};
use ownrmm_agent_core::clock::{MonotonicClock, OsRandom, RandomSource, StdMonotonicClock, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{
    AgentDriver, EnforcementReport, EventLog, FsStorage, HostTelemetry, KeyCustody, LogEvent, ProcessRunner, Storage,
};
use ownrmm_agent_core::retry::MeteredState;
use ownrmm_agent_core::sim::{SimulatedDriver, SimulatedFsKeyCustody};
use ownrmm_agent_core::store::VerifiedPolicy;
#[cfg(feature = "dev-ca")]
use ownrmm_agent_core::tls::TlsTrust;
use ownrmm_agent_core::tls::{self, TlsPinSet};
#[cfg(feature = "dev-ca")]
use ownrmm_agent_core::transport::Resolver;
use ownrmm_agent_core::transport::{AgentOrigin, HttpProxy, TransportConfig};
use ownrmm_proto::channel::{Capability, OsInfo, Timezone};
use ownrmm_proto::encoding::{Sha256Hex, Version};
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::job::Interpreter;

/// Agent version compiled into this binary (`PR-17`).
const AGENT_VERSION: Version = Version::new(0, 1, 0);

/// Environment variable supplying an enrollment token for local simulated runs (never a CLI argument,
/// `PR-8`).
const ENROLL_TOKEN_ENV: &str = "OWNRMM_ENROLL_TOKEN";

/// Maximum accepted size of a development CA certificate file (`64 KiB`, `dev-ca` builds only).
#[cfg(feature = "dev-ca")]
const MAX_DEV_CA_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
struct SimulatedOptions {
    origin: AgentOrigin,
    pins: TlsPinSet,
    proxy: Option<HttpProxy>,
    state_dir: Option<PathBuf>,
    reset_identity: bool,
    duration_s: Option<u64>,
    #[cfg(feature = "dev-ca")]
    dev_ca_path: Option<PathBuf>,
    #[cfg(feature = "dev-ca")]
    connect_addr: Option<SocketAddr>,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Probe,
    SelfCheck,
    Help,
    Simulated(SimulatedOptions),
}

fn parse_args<I>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(Command::Probe);
    };

    match first.as_str() {
        "probe" => {
            if iter.next().is_some() {
                return Err("`probe` takes no additional arguments".to_owned());
            }
            Ok(Command::Probe)
        }
        "self-check" => {
            if iter.next().is_some() {
                return Err("`self-check` takes no additional arguments".to_owned());
            }
            Ok(Command::SelfCheck)
        }
        "-h" | "--help" | "help" => Ok(Command::Help),
        "simulated" => {
            let mut origin_host: Option<String> = None;
            let mut pin_list: Vec<Sha256Hex> = Vec::new();
            let mut proxy: Option<HttpProxy> = None;
            let mut state_dir: Option<PathBuf> = None;
            let mut reset_identity = false;
            let mut duration_s: Option<u64> = None;
            #[cfg(feature = "dev-ca")]
            let mut port_override: Option<u16> = None;
            #[cfg(feature = "dev-ca")]
            let mut dev_ca_path: Option<PathBuf> = None;
            #[cfg(feature = "dev-ca")]
            let mut connect_addr: Option<SocketAddr> = None;

            while let Some(flag) = iter.next() {
                match flag.as_str() {
                    "--origin" => {
                        let val = iter.next().ok_or_else(|| "--origin requires a hostname".to_owned())?;
                        origin_host = Some(val);
                    }
                    "--pin" => {
                        let val = iter.next().ok_or_else(|| "--pin requires a 64-char SHA-256 hex pin".to_owned())?;
                        let pin = Sha256Hex::parse(&val)
                            .map_err(|_| "--pin must be 64 lowercase hexadecimal characters".to_owned())?;
                        pin_list.push(pin);
                    }
                    "--proxy" => {
                        let val = iter.next().ok_or_else(|| "--proxy requires <host>:<port>".to_owned())?;
                        let (host, port_s) = val
                            .rsplit_once(':')
                            .ok_or_else(|| "--proxy must be formatted as <host>:<port>".to_owned())?;
                        let port: u16 =
                            port_s.parse().map_err(|_| "--proxy port must be a valid TCP port".to_owned())?;
                        let parsed = HttpProxy::new(host, port).map_err(|e| e.to_string())?;
                        proxy = Some(parsed);
                    }
                    "--state-dir" => {
                        let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                        if val.is_empty() {
                            return Err("--state-dir cannot be empty".to_owned());
                        }
                        state_dir = Some(PathBuf::from(val));
                    }
                    "--reset-identity" => {
                        reset_identity = true;
                    }
                    "--duration-s" => {
                        let val = iter.next().ok_or_else(|| "--duration-s requires a positive integer".to_owned())?;
                        let secs: u64 = val
                            .parse()
                            .map_err(|_| "--duration-s must be a positive integer count of seconds".to_owned())?;
                        if secs == 0 || secs > 86_400 {
                            return Err("--duration-s must be between 1 and 86400".to_owned());
                        }
                        duration_s = Some(secs);
                    }
                    #[cfg(feature = "dev-ca")]
                    "--port" => {
                        let val = iter.next().ok_or_else(|| "--port requires a TCP port".to_owned())?;
                        let port: u16 = val.parse().map_err(|_| "--port must be a valid TCP port".to_owned())?;
                        if port == 0 {
                            return Err("--port must be non-zero".to_owned());
                        }
                        port_override = Some(port);
                    }
                    #[cfg(feature = "dev-ca")]
                    "--dev-ca" => {
                        let val =
                            iter.next().ok_or_else(|| "--dev-ca requires a path to a DER or PEM file".to_owned())?;
                        if val.is_empty() {
                            return Err("--dev-ca path cannot be empty".to_owned());
                        }
                        dev_ca_path = Some(PathBuf::from(val));
                    }
                    #[cfg(feature = "dev-ca")]
                    "--connect" => {
                        let val = iter.next().ok_or_else(|| "--connect requires <ip>:<port>".to_owned())?;
                        let addr: SocketAddr = val
                            .parse()
                            .map_err(|_| "--connect must be a valid <ip>:<port> socket address".to_owned())?;
                        if !addr.ip().is_loopback() {
                            return Err("--connect accepts loopback addresses only".to_owned());
                        }
                        connect_addr = Some(addr);
                    }
                    other => {
                        return Err(format!("unknown simulated option: {other}"));
                    }
                }
            }

            let host = origin_host.ok_or_else(|| "`simulated` requires --origin <hostname>".to_owned())?;
            #[cfg(feature = "dev-ca")]
            let origin = match port_override {
                Some(port) => AgentOrigin::with_port(&host, port).map_err(|e| e.to_string())?,
                None => AgentOrigin::new(&host).map_err(|e| e.to_string())?,
            };
            #[cfg(not(feature = "dev-ca"))]
            let origin = AgentOrigin::new(&host).map_err(|e| e.to_string())?;
            let pins = TlsPinSet::new(pin_list).map_err(|e| e.to_string())?;
            Ok(Command::Simulated(SimulatedOptions {
                origin,
                pins,
                proxy,
                state_dir,
                reset_identity,
                duration_s,
                #[cfg(feature = "dev-ca")]
                dev_ca_path,
                #[cfg(feature = "dev-ca")]
                connect_addr,
            }))
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn run_probe() -> ExitCode {
    match tls::client_hello() {
        Ok(hello) => {
            println!("{}: made a TLS 1.3 ClientHello of {} bytes", tls::PROVIDER, hello.len());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}: {error}", tls::PROVIDER);
            ExitCode::FAILURE
        }
    }
}

fn run_self_check() -> ExitCode {
    let hello = match tls::client_hello() {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("{}: {error}", tls::PROVIDER);
            return ExitCode::FAILURE;
        }
    };

    let driver = SimulatedDriver::new(1);
    let config = AgentLoopConfig::new("self-check.invalid", AGENT_VERSION);
    let agent = match AgentLoop::open(config, &driver) {
        Ok(agent) => agent,
        Err(error) => {
            eprintln!("agent core self-check failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "{}: TLS 1.3 ClientHello ({} bytes), simulated loop and durable store ready (journal {})",
        tls::PROVIDER,
        hello.len(),
        agent.store().journal_id()
    );
    ExitCode::SUCCESS
}

/// Secret-free structured diagnostic logger for local simulated runs (`PR-8`, `PR-109`, `AGENTS.md` section 8).
#[derive(Debug, Default)]
struct StderrEventLog;

impl EventLog for StderrEventLog {
    fn record(&self, event: LogEvent) {
        match event {
            LogEvent::StoreLoaded {
                has_policy,
                spooled_results,
                journal_entries,
                stale_temps_removed,
                policy_corrupt,
                spool_corrupt,
                journal_corrupt,
            } => {
                eprintln!(
                    "{{\"event\":\"store_loaded\",\"has_policy\":{has_policy},\"spooled_results\":{spooled_results},\"journal_entries\":{journal_entries},\"stale_temps_removed\":{stale_temps_removed},\"policy_corrupt\":{policy_corrupt},\"spool_corrupt\":{spool_corrupt},\"journal_corrupt\":{journal_corrupt}}}"
                );
            }
            LogEvent::Enrolled { device_id } => {
                eprintln!("{{\"event\":\"enrolled\",\"device_id\":\"{device_id}\"}}");
            }
            LogEvent::EnrollmentRefused => {
                eprintln!("{{\"event\":\"enrollment_refused\"}}");
            }
            LogEvent::TlsFailure(cause) => {
                eprintln!("{{\"event\":\"tls_failure\",\"cause\":\"{}\"}}", cause.code());
            }
            LogEvent::ChannelAuthenticated { session_id, heartbeat_interval_s } => {
                eprintln!(
                    "{{\"event\":\"channel_authenticated\",\"session_id\":\"{session_id}\",\"heartbeat_interval_s\":{heartbeat_interval_s}}}"
                );
            }
            LogEvent::ChannelEnded { ending, wait_ms } => {
                eprintln!("{{\"event\":\"channel_ended\",\"ending\":\"{ending:?}\",\"wait_ms\":{wait_ms}}}");
            }
            LogEvent::DeviceRevoked => {
                eprintln!("{{\"event\":\"device_revoked\"}}");
            }
            LogEvent::RevocationCleared => {
                eprintln!("{{\"event\":\"revocation_cleared\"}}");
            }
            LogEvent::IdentityReset => {
                eprintln!("{{\"event\":\"identity_reset\"}}");
            }
            LogEvent::StoreFailure { area, error } => {
                eprintln!("{{\"event\":\"store_failure\",\"area\":\"{area}\",\"error\":\"{error}\"}}");
            }
            LogEvent::ClockBackwardJump { delta_ms } => {
                eprintln!("{{\"event\":\"clock_backward_jump\",\"delta_ms\":{delta_ms}}}");
            }
            LogEvent::UncertainResume => {
                eprintln!("{{\"event\":\"uncertain_resume\"}}");
            }
            LogEvent::PolicyAccepted { sha256, version } => {
                eprintln!("{{\"event\":\"policy_accepted\",\"sha256\":\"{sha256}\",\"version\":{version}}}");
            }
            LogEvent::PolicyRefused { sha256, reason } => {
                eprintln!("{{\"event\":\"policy_refused\",\"sha256\":\"{sha256}\",\"reason\":\"{reason:?}\"}}");
            }
            LogEvent::PolicyEnforced { sha256, online } => {
                eprintln!("{{\"event\":\"policy_enforced\",\"sha256\":\"{sha256}\",\"online\":{online}}}");
            }
            LogEvent::JournalRecovered { interrupted_jobs, cleaned_orphans } => {
                eprintln!(
                    "{{\"event\":\"journal_recovered\",\"interrupted_jobs\":{interrupted_jobs},\"cleaned_orphans\":{cleaned_orphans}}}"
                );
            }
            LogEvent::SpoolFull { entries, bytes } => {
                eprintln!("{{\"event\":\"spool_full\",\"entries\":{entries},\"bytes\":{bytes}}}");
            }
            LogEvent::ActivityDeferred(reason) => {
                eprintln!("{{\"event\":\"activity_deferred\",\"reason\":\"{reason:?}\"}}");
            }
            LogEvent::ServerError { code, re } => {
                if let Some(re_seq) = re {
                    eprintln!("{{\"event\":\"server_error\",\"code\":\"{code}\",\"re\":{re_seq}}}");
                } else {
                    eprintln!("{{\"event\":\"server_error\",\"code\":\"{code}\"}}");
                }
            }
        }
    }
}

#[cfg(feature = "dev-ca")]
#[derive(Debug)]
struct FixedLoopbackResolver(SocketAddr);

#[cfg(feature = "dev-ca")]
impl Resolver for FixedLoopbackResolver {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.0])
    }
}

#[cfg(feature = "dev-ca")]
fn load_dev_ca_der(path: &PathBuf) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|err| format!("failed to open --dev-ca file: {err}"))?;
    let mut raw = Vec::new();
    file.take(MAX_DEV_CA_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|err| format!("failed to read --dev-ca file: {err}"))?;
    if raw.len() as u64 > MAX_DEV_CA_FILE_BYTES {
        return Err("--dev-ca file exceeds 64 KiB limit".to_owned());
    }
    if raw.is_empty() {
        return Err("--dev-ca file is empty".to_owned());
    }
    if let Ok(text) = std::str::from_utf8(&raw)
        && let Some(start) = text.find("-----BEGIN CERTIFICATE-----")
    {
        let after_begin = &text[start + "-----BEGIN CERTIFICATE-----".len()..];
        let end = after_begin
            .find("-----END CERTIFICATE-----")
            .ok_or_else(|| "PEM certificate missing END marker".to_owned())?;
        return decode_std_base64(&after_begin[..end]);
    }
    Ok(raw)
}

#[cfg(feature = "dev-ca")]
fn decode_std_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    let mut ended = false;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            ended = true;
            continue;
        }
        if ended {
            return Err("invalid base64 padding in --dev-ca PEM".to_owned());
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("invalid base64 character in --dev-ca PEM".to_owned()),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err("empty certificate body in --dev-ca PEM".to_owned());
    }
    Ok(out)
}

/// Wraps [`SimulatedDriver`] for interactive developer runs: keeps all enforcement and process execution
/// purely simulated without privilege, while using real OS randomness (`OsRandom`), real monotonic/wall
/// clocks, optional filesystem-backed state/key custody (`--state-dir`), and real bounded sleeps so
/// network retries never busy-spin (`TM-1`, `TM-41`).
#[derive(Debug)]
struct DevSimulatedDriver {
    inner: SimulatedDriver,
    fs_storage: Option<Arc<FsStorage>>,
    fs_keys: Option<SimulatedFsKeyCustody>,
    mono: StdMonotonicClock,
    wall: SystemWallClock,
    rng: OsRandom,
    log: StderrEventLog,
    stop_at_mono_ms: Option<u64>,
}

impl DevSimulatedDriver {
    fn new(state_dir: Option<PathBuf>, duration_s: Option<u64>) -> Self {
        let mono = StdMonotonicClock::new();
        let stop_at_mono_ms = duration_s.map(|secs| mono.now_ms().saturating_add(secs.saturating_mul(1_000)));
        let (fs_storage, fs_keys) = match state_dir {
            Some(dir) => {
                let storage = Arc::new(FsStorage::new(dir));
                let keys = SimulatedFsKeyCustody::new(Arc::clone(&storage) as Arc<dyn Storage>, Arc::new(OsRandom));
                (Some(storage), Some(keys))
            }
            None => (None, None),
        };
        Self {
            inner: SimulatedDriver::new(1),
            fs_storage,
            fs_keys,
            mono,
            wall: SystemWallClock,
            rng: OsRandom,
            log: StderrEventLog,
            stop_at_mono_ms,
        }
    }
}

impl AgentDriver for DevSimulatedDriver {
    fn storage(&self) -> &dyn Storage {
        match &self.fs_storage {
            Some(fs) => fs.as_ref(),
            None => self.inner.storage(),
        }
    }

    fn keys(&self) -> &dyn KeyCustody {
        match &self.fs_keys {
            Some(keys) => keys,
            None => self.inner.keys(),
        }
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
        &self.log
    }

    fn processes(&mut self) -> &mut dyn ProcessRunner {
        self.inner.processes()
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

    fn pending_enrollment_token(&self) -> Option<EnrollmentToken> {
        self.inner.pending_enrollment_token()
    }

    fn erase_enrollment_token(&mut self) {
        self.inner.erase_enrollment_token();
    }

    fn take_resume_event(&mut self) -> bool {
        self.inner.take_resume_event()
    }

    fn is_shutdown_requested(&self) -> bool {
        if self.inner.is_shutdown_requested() {
            return true;
        }
        self.stop_at_mono_ms.is_some_and(|deadline| self.mono.now_ms() >= deadline)
    }

    fn wait_ms(&mut self, duration_ms: u64) {
        let mut clamped = duration_ms.min(60_000);
        if let Some(deadline) = self.stop_at_mono_ms {
            let now = self.mono.now_ms();
            if now >= deadline {
                return;
            }
            clamped = clamped.min(deadline.saturating_sub(now));
        }
        if clamped > 0 {
            thread::sleep(Duration::from_millis(clamped));
        }
    }
}

fn run_simulated(opts: SimulatedOptions) -> ExitCode {
    let mut driver = DevSimulatedDriver::new(opts.state_dir, opts.duration_s);
    if let Ok(raw_token) = env::var(ENROLL_TOKEN_ENV) {
        match EnrollmentToken::parse(raw_token.trim()) {
            Ok(token) => driver.inner.enrollment_token = Some(token),
            Err(_) => {
                eprintln!("{ENROLL_TOKEN_ENV} is not a valid OwnRMM enrollment token");
                return ExitCode::FAILURE;
            }
        }
    }

    let loop_config = AgentLoopConfig::new(opts.origin.host(), AGENT_VERSION);
    let mut agent = match AgentLoop::open(loop_config, &driver) {
        Ok(agent) => agent,
        Err(error) => {
            eprintln!("failed to open simulated agent store: {error}");
            return ExitCode::FAILURE;
        }
    };

    if opts.reset_identity
        && let Err(error) = agent.local_reset_identity(&mut driver)
    {
        eprintln!("failed to reset simulated agent identity: {error}");
        return ExitCode::FAILURE;
    }

    let mut transport_config = TransportConfig::new(opts.origin);
    transport_config.pins = opts.pins;
    transport_config.proxy = opts.proxy;
    #[cfg(feature = "dev-ca")]
    if let Some(ca_path) = opts.dev_ca_path {
        let der = match load_dev_ca_der(&ca_path) {
            Ok(der) => der,
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        };
        transport_config.trust = TlsTrust::from_dev_der(vec![der]);
    }
    #[cfg(feature = "dev-ca")]
    if let Some(addr) = opts.connect_addr {
        transport_config.resolver = Arc::new(FixedLoopbackResolver(addr));
    }
    let mut transport = LiveTransport::new(transport_config);

    agent.run(&mut driver, &mut transport);
    ExitCode::SUCCESS
}

fn print_usage() {
    #[cfg(feature = "dev-ca")]
    let dev_flags = " [--port <port>] [--dev-ca <der-or-pem>] [--connect <loopback-ip:port>]";
    #[cfg(not(feature = "dev-ca"))]
    let dev_flags = "";
    println!(
        "ownrmm-agent {AGENT_VERSION}\n\
         Usage:\n\
         \townrmm-agent [probe]\n\
         \townrmm-agent self-check\n\
         \townrmm-agent simulated --origin <hostname> [--pin <sha256>] [--proxy <host:port>] [--state-dir <dir>] [--reset-identity] [--duration-s <seconds>]{dev_flags}\n\
         \t(Enrollment tokens are read from {ENROLL_TOKEN_ENV}, never CLI arguments.)"
    );
}

fn main() -> ExitCode {
    match parse_args(env::args().skip(1)) {
        Ok(Command::Probe) => run_probe(),
        Ok(Command::SelfCheck) => run_self_check(),
        Ok(Command::Help) => {
            print_usage();
            ExitCode::SUCCESS
        }
        Ok(Command::Simulated(opts)) => run_simulated(opts),
        Err(message) => {
            eprintln!("error: {message}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_args_runs_probe_for_ci_agent_build() {
        assert_eq!(parse_args(Vec::<String>::new()), Ok(Command::Probe));
        assert_eq!(run_probe(), ExitCode::SUCCESS);
    }

    #[test]
    fn self_check_verifies_tls_and_simulated_loop_without_privilege() {
        assert_eq!(parse_args(vec!["self-check".to_owned()]), Ok(Command::SelfCheck));
        assert_eq!(run_self_check(), ExitCode::SUCCESS);
    }

    #[test]
    fn simulated_args_validate_origin_pins_and_reject_unknown_or_token_flags() {
        let ok = parse_args(vec![
            "simulated".to_owned(),
            "--origin".to_owned(),
            "agent.example.test".to_owned(),
            "--proxy".to_owned(),
            "127.0.0.1:8080".to_owned(),
            "--state-dir".to_owned(),
            "/tmp/ownrmm-sim-test".to_owned(),
            "--reset-identity".to_owned(),
            "--duration-s".to_owned(),
            "30".to_owned(),
        ]);
        assert!(matches!(ok, Ok(Command::Simulated(_))));

        // Reject uppercase / invalid origin and reject passing a token on the CLI (PR-8).
        assert!(parse_args(vec!["simulated".to_owned(), "--origin".to_owned(), "BAD.HOST".to_owned()]).is_err());
        assert!(
            parse_args(vec![
                "simulated".to_owned(),
                "--origin".to_owned(),
                "agent.example.test".to_owned(),
                "--token".to_owned(),
                "secret".to_owned(),
            ])
            .is_err()
        );
        assert!(
            parse_args(vec![
                "simulated".to_owned(),
                "--origin".to_owned(),
                "agent.example.test".to_owned(),
                "--duration-s".to_owned(),
                "0".to_owned(),
            ])
            .is_err()
        );
    }

    #[cfg(not(feature = "dev-ca"))]
    #[test]
    fn pr_1_pr_3_release_build_refuses_dev_ca_port_and_connect_flags() {
        for flag in [vec!["--dev-ca", "/tmp/ca.der"], vec!["--port", "8443"], vec!["--connect", "127.0.0.1:8443"]] {
            let mut args = vec!["simulated".to_owned(), "--origin".to_owned(), "agent.example.test".to_owned()];
            args.extend(flag.into_iter().map(str::to_owned));
            assert!(parse_args(args).is_err(), "release build must refuse dev-ca flag");
        }
    }

    #[cfg(feature = "dev-ca")]
    #[test]
    fn dev_ca_build_accepts_loopback_connect_and_refuses_non_loopback_connect() {
        let ok = parse_args(vec![
            "simulated".to_owned(),
            "--origin".to_owned(),
            "agent.localhost".to_owned(),
            "--port".to_owned(),
            "8443".to_owned(),
            "--dev-ca".to_owned(),
            "/tmp/ca.der".to_owned(),
            "--connect".to_owned(),
            "127.0.0.1:8443".to_owned(),
        ]);
        assert!(matches!(ok, Ok(Command::Simulated(_))));

        let non_loopback = parse_args(vec![
            "simulated".to_owned(),
            "--origin".to_owned(),
            "agent.localhost".to_owned(),
            "--connect".to_owned(),
            "10.0.0.1:8443".to_owned(),
        ]);
        assert!(non_loopback.is_err());
    }
}
