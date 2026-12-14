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
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::agent::{AgentLoop, AgentLoopConfig, LiveTransport};
use ownrmm_agent_core::clock::{MonotonicClock, OsRandom, RandomSource, StdMonotonicClock, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{
    AgentDriver, EnforcementReport, EventLog, HostTelemetry, KeyCustody, ProcessRunner, Storage,
};
use ownrmm_agent_core::retry::MeteredState;
use ownrmm_agent_core::sim::SimulatedDriver;
use ownrmm_agent_core::store::VerifiedPolicy;
use ownrmm_agent_core::tls::{self, TlsPinSet};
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

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Probe,
    SelfCheck,
    Help,
    Simulated { origin: AgentOrigin, pins: TlsPinSet, proxy: Option<HttpProxy> },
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
                    other => {
                        return Err(format!("unknown simulated option: {other}"));
                    }
                }
            }

            let host = origin_host.ok_or_else(|| "`simulated` requires --origin <hostname>".to_owned())?;
            let origin = AgentOrigin::new(&host).map_err(|e| e.to_string())?;
            let pins = TlsPinSet::new(pin_list).map_err(|e| e.to_string())?;
            Ok(Command::Simulated { origin, pins, proxy })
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

/// Wraps [`SimulatedDriver`] for interactive developer runs: keeps all enforcement and process execution
/// purely simulated without privilege, while using real OS randomness (`OsRandom`), real monotonic/wall
/// clocks, and real bounded sleeps so network retries never busy-spin (`TM-1`, `TM-41`).
#[derive(Debug)]
struct DevSimulatedDriver {
    inner: SimulatedDriver,
    mono: StdMonotonicClock,
    wall: SystemWallClock,
    rng: OsRandom,
}

impl DevSimulatedDriver {
    fn new() -> Self {
        Self { inner: SimulatedDriver::new(1), mono: StdMonotonicClock::new(), wall: SystemWallClock, rng: OsRandom }
    }
}

impl AgentDriver for DevSimulatedDriver {
    fn storage(&self) -> &dyn Storage {
        self.inner.storage()
    }

    fn keys(&self) -> &dyn KeyCustody {
        self.inner.keys()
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
        self.inner.is_shutdown_requested()
    }

    fn wait_ms(&mut self, duration_ms: u64) {
        let clamped = duration_ms.min(60_000);
        if clamped > 0 {
            thread::sleep(Duration::from_millis(clamped));
        }
    }
}

fn run_simulated(origin: AgentOrigin, pins: TlsPinSet, proxy: Option<HttpProxy>) -> ExitCode {
    let mut driver = DevSimulatedDriver::new();
    if let Ok(raw_token) = env::var(ENROLL_TOKEN_ENV) {
        match EnrollmentToken::parse(raw_token.trim()) {
            Ok(token) => driver.inner.enrollment_token = Some(token),
            Err(_) => {
                eprintln!("{ENROLL_TOKEN_ENV} is not a valid OwnRMM enrollment token");
                return ExitCode::FAILURE;
            }
        }
    }

    let loop_config = AgentLoopConfig::new(origin.host(), AGENT_VERSION);
    let mut agent = match AgentLoop::open(loop_config, &driver) {
        Ok(agent) => agent,
        Err(error) => {
            eprintln!("failed to open simulated agent store: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut transport_config = TransportConfig::new(origin);
    transport_config.pins = pins;
    transport_config.proxy = proxy;
    let mut transport = LiveTransport::new(transport_config);

    agent.run(&mut driver, &mut transport);
    ExitCode::SUCCESS
}

fn print_usage() {
    println!(
        "ownrmm-agent {AGENT_VERSION}\n\
         Usage:\n\
         \townrmm-agent [probe]\n\
         \townrmm-agent self-check\n\
         \townrmm-agent simulated --origin <hostname> [--pin <sha256>] [--proxy <host:port>]\n\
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
        Ok(Command::Simulated { origin, pins, proxy }) => run_simulated(origin, pins, proxy),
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
        ]);
        assert!(matches!(ok, Ok(Command::Simulated { .. })));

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
    }
}
