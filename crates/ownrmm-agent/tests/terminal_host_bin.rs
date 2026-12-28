//! Integration tests for the real `ownrmm-agent` binary's `terminal-host` entry point (`RT-64`, `Q-205`).
//!
//! Portable across Linux, macOS, and Windows: zero `unsafe` and zero OS `cfg` attributes (`AGENTS.md` §6 & §8).

use std::io::Write as _;
use std::process::{Command, Stdio};

fn agent_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ownrmm-agent")
}

#[test]
fn rt_64_terminal_host_refuses_direct_invocation_without_pipe_or_with_extra_args() {
    // 1. Direct invocation with null stdin (no pipe) fails closed and writes nothing.
    let out = Command::new(agent_bin())
        .arg("terminal-host")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run ownrmm-agent terminal-host");
    assert!(!out.status.success(), "terminal-host must fail without a parent control pipe");
    assert!(out.stdout.is_empty(), "terminal-host must produce no stdout");

    // 2. Extra arguments are rejected immediately.
    let out = Command::new(agent_bin())
        .args(["terminal-host", "unexpected-arg"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run ownrmm-agent terminal-host with extra arg");
    assert!(!out.status.success(), "terminal-host must refuse extra arguments");
    assert!(out.stdout.is_empty(), "terminal-host must produce no stdout");

    // 3. Piped stdin carrying malformed bytes (wrong magic / truncated frame) fails closed.
    let mut child = Command::new(agent_bin())
        .arg("terminal-host")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ownrmm-agent terminal-host");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"NOT-OPTY-GARBAGE");
    }
    let out = child.wait_with_output().expect("wait for terminal-host");
    assert!(!out.status.success(), "terminal-host must refuse malformed startup frames");
    assert!(out.stdout.is_empty(), "terminal-host must produce no stdout");
}
