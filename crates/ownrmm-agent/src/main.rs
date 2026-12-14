//! The OwnRMM agent: the program that runs on every managed computer.
//!
//! The operating-system backends live under `src/os/`, the only place in the workspace where `unsafe` and
//! platform `cfg` attributes are allowed.
//!
//! Until the agent has a loop (`P1.5c`), it does one thing when it runs: it has its TLS crypto provider make
//! the first bytes of a TLS 1.3 connection, sends them nowhere, and says whether that worked (`P1.5a`).

use std::process::ExitCode;

use ownrmm_agent_core::tls;

fn main() -> ExitCode {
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
