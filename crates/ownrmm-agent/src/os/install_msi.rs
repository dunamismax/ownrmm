//! Local, signed-mode MSI deployment (PK-39–44). No network or agent job dispatch.
#![cfg_attr(not(windows), allow(dead_code))]
use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use ownrmm_agent_core::transport::AgentOrigin;
use ownrmm_agent_core::update::transaction::Process;
use ownrmm_proto::encoding::Sha256Hex;
use ownrmm_proto::enroll::TOKEN_PREFIX;
use ownrmm_proto::intent::TrustAnchor;
use ownrmm_proto::json::{self, Value};

pub(super) const VARIABLE: &str = "OwnRMMToken";
pub(super) const MSI_LIMIT: Duration = Duration::from_secs(720);
pub(super) const BUSY_PAUSE: Duration = Duration::from_secs(10);
pub(super) const RETRY_LIMIT: Duration = Duration::from_secs(300);
pub(super) const MAX_LOG: usize = 4 * 1024 * 1024;

pub(super) struct Options {
    pub host: AgentOrigin,
    pub digest: Sha256Hex,
    pub trust: TrustAnchor,
}

fn parse(args: &[String]) -> Option<Options> {
    if args.len() != 8 {
        return None;
    }
    let (mut host, mut digest, mut trust, mut variable) = (None, None, None, false);
    for [name, value] in args.as_chunks::<2>().0 {
        if value.len() > super::msi_setup::MAX_ENROLL_INPUT_BYTES
            || value.as_bytes().windows(TOKEN_PREFIX.len()).any(|s| s.eq_ignore_ascii_case(TOKEN_PREFIX.as_bytes()))
        {
            return None;
        }
        match name.as_str() {
            "--server-host" if host.is_none() => {
                if !value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
                    || value.ends_with('.')
                {
                    return None;
                }
                host = Some(AgentOrigin::new(value).ok()?);
            }
            "--sha256" if digest.is_none() && value.len() == 64 => {
                digest = Some(Sha256Hex::parse(&value.to_ascii_lowercase()).ok()?)
            }
            "--trust" if trust.is_none() => trust = Some(TrustAnchor::parse(value).ok()?),
            "--token-variable" if !variable && value == VARIABLE => variable = true,
            _ => return None,
        }
    }
    Some(Options { host: host?, digest: digest?, trust: trust? })
}

pub(crate) fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args = args.take(9).map(OsString::into_string).collect::<Result<Vec<_>, _>>();
    let options = args.as_deref().ok().and_then(parse);
    #[cfg(windows)]
    {
        if let Ok(args) = args {
            for arg in args {
                super::windows::handle::secure_zero(&mut arg.into_bytes());
            }
        }
        super::windows::install_msi::run(options)
    }
    #[cfg(not(windows))]
    {
        let _ = options;
        Report::refuse("platform").emit().0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Authenticated,
    Refused,
    Unknown,
}

pub(super) struct Report {
    pub msi: Option<u32>,
    pub uncertain: bool,
    pub cleanup: bool,
    pub category: &'static str,
    pub verdict: Verdict,
}

impl Report {
    pub fn refuse(category: &'static str) -> Self {
        Self { msi: None, uncertain: false, cleanup: false, category, verdict: Verdict::Unknown }
    }

    pub fn installed(&self) -> bool {
        matches!(self.msi, Some(0 | 3010)) && !self.uncertain
    }

    pub fn emit(&self) -> (ExitCode, bool) {
        let (out, err, code) = self.lines();
        let write = |stream: &mut dyn Write, text: &str| {
            stream.write_all(text.as_bytes()).and_then(|()| stream.flush()).is_ok()
        };
        let delivered = write(&mut std::io::stderr(), &err) & write(&mut std::io::stdout(), &out);
        (ExitCode::from(code), delivered)
    }

    fn lines(&self) -> (String, String, u8) {
        let (status, code) = if self.installed() {
            match self.verdict {
                Verdict::Authenticated => ("channel_authenticated", 0),
                Verdict::Refused => ("enrollment_refused", 2),
                Verdict::Unknown => ("installed_no_verdict", 3),
            }
        } else if self.uncertain {
            ("installation_uncertain", 1)
        } else {
            ("refused_or_failed", 1)
        };
        let msi = self.msi.map_or_else(|| "none".to_owned(), |n| n.to_string());
        let restart = if self.msi == Some(3010) { " restart=required" } else { "" };
        let cleanup = if self.cleanup { "clear" } else { "unconfirmed" };
        let out = format!("status={status} category={} msi={msi}{restart} cleanup={cleanup}\n", self.category);
        let mut err = String::new();
        if !self.cleanup {
            err.push_str("A token may remain. Revoke it and reconcile before another job.\n");
        }
        if self.uncertain || self.category == "reconcile" {
            err.push_str("Stop and reconcile setup before another job.\n");
        }
        (out, err, code)
    }
}

pub(super) fn package_size(size: u64) -> bool {
    (1..=64 * 1024 * 1024).contains(&size)
}

/// Unknown client exits, including a small non-MSI code from a terminated client, leave setup unresolved.
pub(super) fn completed(code: u32) -> bool {
    matches!(code, 0 | 1602 | 1603 | 1618 | 1625 | 3010)
}

pub(super) fn retry(code: u32, elapsed: Duration) -> bool {
    code == 1618 && elapsed.saturating_add(BUSY_PAUSE) < RETRY_LIMIT
}

/// Parse only complete records. An older process cannot supply even one of the two required events.
pub(super) fn observe(log: &[u8], current: Process) -> Option<Verdict> {
    if !log.is_empty() && !log.ends_with(b"\n") {
        return None;
    }
    let mut started = false;
    let mut seen = Verdict::Unknown;
    for line in log.split_inclusive(|b| *b == b'\n') {
        let Value::Object(record) = json::parse(line, 16 * 1024).ok()? else { return None };
        let Value::Str(event) = record.get("event")? else { return None };
        let Value::Int(ts) = record.get("ts_ms")? else { return None };
        if !matches!(event.as_str(), "store_loaded" | "channel_authenticated" | "enrollment_refused") {
            continue;
        }
        let matches = record.get("pid") == Some(&Value::Int(i64::from(current.pid)))
            && record.get("created") == Some(&Value::Str(current.created.to_string()));
        if !matches {
            if started {
                return None;
            }
            continue;
        }
        if u64::try_from(*ts).ok()? < current.created.checked_div(10000)?.checked_sub(11_644_473_600_000)? {
            return None;
        }
        match event.as_str() {
            "store_loaded" if !started => started = true,
            "channel_authenticated" if started && seen != Verdict::Refused => seen = Verdict::Authenticated,
            "enrollment_refused" if started && seen != Verdict::Authenticated => seen = Verdict::Refused,
            _ => return None,
        }
    }
    Some(seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownrmm_proto::{
        encoding::Id,
        sign::{KeyFamily, SigningKey},
    };

    fn arguments() -> Vec<String> {
        let root = SigningKey::from_seed(KeyFamily::TenantRoot, &[9; 32]).public_key();
        let line = TrustAnchor::new(Id::from_bytes([5; 16]), root, 1).unwrap().to_string();
        vec![
            "--trust".into(),
            line,
            "--token-variable".into(),
            VARIABLE.into(),
            "--sha256".into(),
            "AB".repeat(32),
            "--server-host".into(),
            "agent.example.test".into(),
        ]
    }

    #[test]
    fn pk_39_40_only_four_fixed_pairs_in_any_order() {
        let args = arguments();
        for index in (0..8).step_by(2) {
            let mut reordered = args.clone();
            reordered.rotate_left(index);
            let result = parse(&reordered).unwrap();
            assert_eq!(result.host.host(), "agent.example.test");
            assert_eq!(result.digest, Sha256Hex([0xab; 32]));
            assert_eq!(result.trust.to_string(), args[1]);
            assert!(parse(&reordered[2..]).is_none());
            reordered[0] = reordered[2].clone();
            reordered[1] = reordered[3].clone();
            assert!(parse(&reordered).is_none());
        }
        for extra in ["--server-host", "--allow-unsigned", "/qn", "--token", "--package", "--token-variable", ""] {
            let mut more = args.clone();
            more.push(extra.into());
            assert!(parse(&more).is_none());
        }
    }

    #[test]
    fn pk_40_bad_values_never_enter_setup() {
        let mut bad = arguments();
        for (index, values) in [
            (1, vec!["", "ownrmm-allow-unsigned-scripts", "bad", "ownrmm-trust-v1."]),
            (3, vec!["", "OWNRMMTOKEN", "ownrmmtoken", "Path", "TOKEN", "OwnRMMToken="]),
            (5, vec!["", "abcd", "xyz"]),
            (
                7,
                vec![
                    "",
                    "UPPER",
                    "agent_name",
                    "agent.",
                    "host:443",
                    "https://example.test",
                    "a b",
                    "a\n",
                    "agent --other",
                    "a\"",
                    "ownrmm-enroll-v1.example",
                    "127.0.0.1",
                ],
            ),
        ] {
            let keep = bad[index].clone();
            for value in values {
                bad[index] = value.to_owned();
                assert!(parse(&bad).is_none());
            }
            bad[index] = "x".repeat(1025);
            assert!(parse(&bad).is_none());
            bad[index] = keep;
        }
        for length in [63, 65] {
            let mut bad = arguments();
            bad[5] = "a".repeat(length);
            assert!(parse(&bad).is_none());
        }
        let mut typo = arguments();
        let c = typo[1].pop().unwrap();
        typo[1].push(if c == 'a' { 'b' } else { 'a' });
        assert!(parse(&typo).is_none());
        for (len, accepted) in [(1, true), (253, true), (254, false)] {
            let mut test = arguments();
            test[7] = if len == 1 {
                "a".into()
            } else {
                format!("{}{}", format!("{}.", "a".repeat(63)).repeat(3), "b".repeat(len - 192))
            };
            assert_eq!(test[7].len(), len);
            assert_eq!(parse(&test).is_some(), accepted);
        }
    }

    #[test]
    fn pk_41_43_inclusive_package_limit_and_strict_deadlines() {
        for known in [0, 1602, 1603, 1618, 1625, 3010] {
            assert!(completed(known));
        }
        for unknown in [1, 2, 259, 1641, 65535, 0xc0000005] {
            assert!(!completed(unknown));
        }
        let max = 64 * 1024 * 1024;
        assert!(!package_size(0));
        assert!(package_size(1));
        assert!(package_size(max));
        assert!(!package_size(max + 1));
        assert_eq!((MSI_LIMIT.as_secs(), BUSY_PAUSE.as_secs(), RETRY_LIMIT.as_secs()), (720, 10, 300));
        assert!(retry(1618, Duration::from_millis(289999)));
        assert!(!retry(1618, Duration::from_secs(290)));
        assert!(!retry(1618, Duration::MAX));
        for code in [0, 3010, 1603, 1602, 1625, 1641, u32::MAX] {
            assert!(!retry(code, Duration::ZERO));
        }
    }

    #[test]
    fn pk_44_installed_status_and_cleanup_are_independent() {
        for msi in [None, Some(0), Some(3010), Some(1625), Some(1618), Some(1641), Some(u32::MAX)] {
            for cleanup in [false, true] {
                for (verdict, expected) in [(Verdict::Authenticated, 0), (Verdict::Refused, 2), (Verdict::Unknown, 3)] {
                    let report = Report { msi, cleanup, verdict, ..Report::refuse("msi") };
                    let (out, err, code) = report.lines();
                    assert_eq!(code, if matches!(msi, Some(3010 | 0)) { expected } else { 1 });
                    assert_eq!(out.contains("restart=required"), msi == Some(3010));
                    assert_eq!(out.contains("cleanup=clear"), cleanup);
                    assert_eq!(err.contains("Revoke"), !cleanup);
                    assert!(out.len() + err.len() <= 4096);
                    let (out, _, code) = Report { uncertain: true, ..report }.lines();
                    assert_eq!(code, 1);
                    assert!(out.contains("installation_uncertain"));
                    assert!(!out.contains("channel_authenticated"));
                }
            }
        }
    }

    #[test]
    fn pk_44_evidence_belongs_to_the_latest_service_process() {
        let now = Process { pid: 12, created: 116_444_736_000_010_000 };
        let event = |name: &str, pid: u32, created: u64| {
            format!("{{\"ts_ms\":2,\"event\":\"{name}\",\"pid\":{pid},\"created\":\"{created}\"}}\n")
        };
        let start = event("store_loaded", now.pid, now.created);
        let old = event("store_loaded", now.pid, now.created - 1);
        let old_ok = event("channel_authenticated", now.pid, now.created - 1);
        let ok = event("channel_authenticated", now.pid, now.created);
        let refused = event("enrollment_refused", now.pid, now.created);
        assert_eq!(observe(format!("{old}{old_ok}{start}{refused}").as_bytes(), now), Some(Verdict::Refused));
        assert_eq!(observe(format!("{start}{ok}").as_bytes(), now), Some(Verdict::Authenticated));
        assert_eq!(observe(format!("{old}{old_ok}").as_bytes(), now), Some(Verdict::Unknown));
        assert_eq!(observe(start.as_bytes(), now), Some(Verdict::Unknown));
        for invalid in [
            format!("{old}{ok}"),
            format!("{start}{start}{ok}"),
            format!("{start}{ok}{old}"),
            format!("{start}{ok}{refused}"),
            format!("{start}{ok}{{"),
            format!("{start}{ok}{}\n", "x".repeat(16385)),
            format!("{start}{ok}{{}}\n"),
            format!("{start}{ok}{{\"event\":\"store_loaded\",\"ts_ms\":5}}\n"),
            format!("{start}{refused}{ok}"),
        ] {
            assert!(observe(invalid.as_bytes(), now).is_none());
        }
    }
}
