#![cfg(windows)]

use std::ffi::OsString;
use std::io::{self, Read};
use std::os::windows::ffi::OsStringExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

// PK-44. Check each pipe independently. Return only a comparison result, never the captured bytes.
fn watch(stream: impl Read + Send + 'static, expected: &'static [u8]) -> io::Result<mpsc::Receiver<bool>> {
    let (send, receive) = mpsc::sync_channel(1);
    thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let read = stream.take(expected.len() as u64 + 1).read_to_end(&mut bytes);
        let _ = send.send(read.is_ok() && bytes == expected);
    })?;
    Ok(receive)
}

fn exited(child: &mut Child, deadline: Instant) -> io::Result<Option<ExitStatus>> {
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(None)
}

fn refused(child: &mut Child, deadline: Instant) -> io::Result<bool> {
    const OUT: &[u8] = b"status=refused_or_failed category=arguments msi=none cleanup=unconfirmed\n";
    const ERR: &[u8] = b"A token may remain. Revoke it and reconcile before another job.\n";
    const _: () = assert!(OUT.len() + ERR.len() <= 4096);
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else { return Ok(false) };
    let out = watch(stdout, OUT)?;
    let err = watch(stderr, ERR)?;
    let status = exited(child, deadline)?;
    let check = |pipe: mpsc::Receiver<bool>| {
        matches!(pipe.recv_timeout(deadline.saturating_duration_since(Instant::now())), Ok(true))
    };
    let matches = check(out) & check(err);
    Ok(matches && status.and_then(|s| s.code()) == Some(1) && Instant::now() < deadline)
}

fn assert_refusal(case: &str, args: &[OsString]) {
    let Some(root) = std::env::var_os("SystemRoot") else { panic!("missing Windows system root") };
    let deadline = Instant::now() + Duration::from_secs(15);
    let Ok(mut child) = Command::new(env!("CARGO_BIN_EXE_ownrmm-agent"))
        .arg("install-msi")
        .args(args)
        .env_clear()
        .env("SystemRoot", root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        panic!("{case}: could not start argument refusal test");
    };
    if !matches!(refused(&mut child, deadline), Ok(true)) {
        let _ = child.kill();
        let reaped = exited(&mut child, Instant::now() + Duration::from_secs(2));
        assert!(matches!(reaped, Ok(Some(_))), "{case}: argument test child exit unconfirmed");
        panic!("{case}: argument refusal timed out or returned an unexpected result");
    }
}

#[test]
fn pk_40_44_install_msi_refuses_incomplete_options_without_panic_or_echo() {
    for value in [OsString::from("invalid host"), OsString::from_wide(&[0xd800])] {
        assert_refusal("incomplete", &["--server-host".into(), value]);
    }
}

#[test]
fn pk_40_44_install_msi_refuses_malformed_options_without_panic_or_echo() {
    use ownrmm_agent_core::transport::AgentOrigin;
    use ownrmm_proto::{encoding::Sha256Hex, intent::TrustAnchor};

    // Public SI-6 trust_line from ownrmm-proto/fixtures/intent/vectors.json. Never launch the unmodified set.
    const TRUST: &str =
        "ownrmm-trust-v1.11111111-1111-4111-8111-111111111111.-0gvhwuNKl2LThxrUVPJ31L7zDbC7mJV6KcZdm8GeUs.5.38b4e95a";
    let host = "agent.example.test";
    let digest = "ab".repeat(32);
    assert!(AgentOrigin::new(host).is_ok());
    assert!(Sha256Hex::parse(&digest).is_ok());
    assert!(TrustAnchor::parse(TRUST).is_ok());
    let base = ["--server-host", host, "--sha256", &digest, "--trust", TRUST, "--token-variable", "OwnRMMToken"]
        .map(OsString::from);
    let replace = |case: &str, index: usize, value: OsString| {
        let mut args = base.clone();
        assert!(args[index] != value);
        args[index] = value;
        assert_refusal(case, &args);
    };

    for (index, arg) in base.iter().enumerate() {
        let mut bad = arg.clone();
        bad.push(OsString::from_wide(&[0xd800]));
        assert!(bad.to_str().is_none());
        replace(&format!("invalid UTF-16 at index {index}"), index, bad);
    }

    // All labels are individually legal in the 254-byte name.
    let long_host = format!("{}{}", format!("{}.", "a".repeat(63)).repeat(3), "b".repeat(62));
    assert_eq!(long_host.len(), 254);
    replace("host length", 1, long_host.into());
    replace("label length", 1, format!("{}.test", "a".repeat(64)).into());
    for (case, value) in [
        ("empty host", ""),
        ("upper case", "Agent.example.test"),
        ("trailing dot", "agent.example.test."),
        ("port", "agent.example.test:443"),
        ("URL", "https://agent.example.test"),
        ("IP literal", "127.0.0.1"),
        ("embedded option", "agent.example.test --other"),
        ("quote", "agent.example.test\""),
        ("newline", "agent.example.test\n"),
        ("prefix only", "ownrmm-enroll-v1.example.test"),
    ] {
        replace(case, 1, value.into());
    }
    for len in [63, 65] {
        replace(&format!("digest length {len}"), 3, "a".repeat(len).into());
    }
    let nonhex = format!("{}g", "a".repeat(63));
    assert_eq!(nonhex.len(), 64);
    replace("nonhex digest", 3, nonhex.into());

    let typo = format!("{}b", TRUST.strip_suffix('a').unwrap());
    assert!(TrustAnchor::parse(&typo).is_err());
    replace("trust checksum", 5, typo.into());
    replace("unsigned mode", 5, "ownrmm-allow-unsigned-scripts".into());
    for len in [1024, 1025] {
        let padded = format!("{TRUST:0<len$}");
        assert_eq!(padded.len(), len);
        replace(&format!("malformed trust length {len}"), 5, padded.into());
    }
    replace("reserved variable", 7, "Path".into());
    replace("wrong case", 7, "OWNRMMTOKEN".into());
    replace("empty variable", 7, "".into());
    replace("unknown option", 6, "--unknown".into());

    let mut duplicate = base.clone();
    duplicate[6..].clone_from_slice(&base[..2]);
    assert_refusal("duplicate pair", &duplicate);
    for (case, extra) in [("extra option", "--unknown"), ("positional data", "extra")] {
        let mut args = base.to_vec();
        args.push(extra.into());
        assert_refusal(case, &args);
    }
}
