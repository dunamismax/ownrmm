//! The OwnRMM agent: the program that runs on every managed computer.
//!
//! The operating-system backends live under `src/os/`, the only place in the workspace where `unsafe` and
//! platform `cfg` attributes are allowed.
//!
//! Until the agent has a loop (`P1.5c`), a build with a TLS crypto provider does one thing when it runs: it
//! has each provider it was built with make the first bytes of a TLS 1.3 connection, sends them nowhere,
//! and says whether that worked (`P1.5a`). A build with no provider does nothing.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    for provider in ownrmm_agent_core::tls::Provider::BUILT {
        match ownrmm_agent_core::tls::client_hello(*provider) {
            Ok(hello) => println!("{}: made a TLS 1.3 ClientHello of {} bytes", provider.name(), hello.len()),
            Err(error) => {
                eprintln!("{}: {error}", provider.name());
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}
