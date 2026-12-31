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

#[test]
fn pk_40_44_install_msi_refuses_incomplete_options_without_panic_or_echo() {
    for value in [OsString::from("invalid host"), OsString::from_wide(&[0xd800])] {
        // Deliberately incomplete, including the invalid UTF-16 case. No package, token or valid option set.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut child = Command::new(env!("CARGO_BIN_EXE_ownrmm-agent"))
            .args(["install-msi", "--server-host"])
            .arg(value)
            .env_clear()
            .env("SystemRoot", std::env::var_os("SystemRoot").expect("Windows system root"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start argument refusal test");
        if !matches!(refused(&mut child, deadline), Ok(true)) {
            let _ = child.kill();
            let reaped = exited(&mut child, Instant::now() + Duration::from_secs(2));
            assert!(matches!(reaped, Ok(Some(_))), "argument test child exit unconfirmed");
            panic!("argument refusal timed out or returned an unexpected result");
        }
    }
}
