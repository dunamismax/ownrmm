//! `ownrmm-server`: the OwnRMM server. See `ownrmm_server::cli` for its commands.

use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    ownrmm_server::cli::main(&arguments, |name| std::env::var(name).ok())
}
