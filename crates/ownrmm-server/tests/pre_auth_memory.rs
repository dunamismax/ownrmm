//! Integration proof for `SR-002` / `TM-11` / `Q-301`: 512 concurrent unauthenticated `/v1/agent/channel`
//! WebSocket handshakes stalled after sending a 6-byte masked frame header declaring `payload_len = 4096`
//! plus 1 payload byte stay strictly bounded in per-connection memory.

#![expect(clippy::expect_used, reason = "integration test helpers fail by panicking")]

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use ownrmm_db::testing::run;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const AGENT_MARK: &str = "pre-auth-mem-agent-mark-0123456789abcdef0";
const OPERATOR_MARK: &str = "pre-auth-mem-operator-mark-0123456789abcd";
const NO_DATABASE: &str = "postgres://nobody:not-a-real-password@127.0.0.1:1/ownrmm";
const SEALING_KEYS: &str = "1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ENV_VARS: [&str; 13] = [
    "OWNRMM_DATABASE_URL",
    "OWNRMM_MIGRATION_DATABASE_URL",
    "OWNRMM_MIGRATE_LOCK_TIMEOUT_MS",
    "OWNRMM_DATABASE_POOL",
    "OWNRMM_AGENT_LISTEN",
    "OWNRMM_OPERATOR_LISTEN",
    "OWNRMM_AGENT_PROXY_SECRET",
    "OWNRMM_OPERATOR_PROXY_SECRET",
    "OWNRMM_OPERATOR_ORIGIN",
    "OWNRMM_AGENT_ORIGIN",
    "OWNRMM_SEALING_KEYS",
    "OWNRMM_STATE_DIR",
    "OWNRMM_RELEASE_DIR",
];

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_server() -> (ChildGuard, SocketAddr) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ownrmm-server"));
    for var in ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.arg("serve")
        .env("OWNRMM_DATABASE_URL", NO_DATABASE)
        .env("OWNRMM_AGENT_LISTEN", "127.0.0.1:0")
        .env("OWNRMM_OPERATOR_LISTEN", "127.0.0.1:0")
        .env("OWNRMM_AGENT_PROXY_SECRET", AGENT_MARK)
        .env("OWNRMM_OPERATOR_PROXY_SECRET", OPERATOR_MARK)
        .env("OWNRMM_OPERATOR_ORIGIN", "https://rmm.example.test")
        .env("OWNRMM_AGENT_ORIGIN", "rmm-agent.example.test")
        .env("OWNRMM_SEALING_KEYS", SEALING_KEYS)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn ownrmm-server");
    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut agent_addr: Option<SocketAddr> = None;
    let mut line = String::new();
    while reader.read_line(&mut line).expect("read log line") > 0 {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&line) {
            if json["event"] == "listening" && json["listener"] == "agent" {
                agent_addr = json["address"].as_str().and_then(|s| s.parse().ok());
            }
            if json["event"] == "started" {
                break;
            }
        }
        line.clear();
    }
    // Keep draining stderr in a background thread so the server never blocks on a full stderr pipe.
    std::thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).unwrap_or(0) > 0 {
            sink.clear();
        }
    });
    let addr = agent_addr.expect("agent listener address");
    (ChildGuard(child), addr)
}

fn rss_bytes(pid: u32) -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kib: usize = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kib * 1024);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = Command::new("ps").args(["-o", "rss=", "-p", &pid.to_string()]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let kib: usize = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
        Some(kib * 1024)
    }
}

async fn open_stalled_ws(addr: SocketAddr, ip_idx: usize) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let _ = stream.set_nodelay(true);
    let ip = format!("198.51.{}.{}", (ip_idx / 250) + 1, (ip_idx % 250) + 1);
    let req = format!(
        "GET /v1/agent/channel HTTP/1.1\r\n\
         host: rmm-agent.example.test\r\n\
         x-ownrmm-proxy: {AGENT_MARK}\r\n\
         x-ownrmm-client-address: {ip}\r\n\
         connection: Upgrade\r\n\
         upgrade: websocket\r\n\
         sec-websocket-version: 13\r\n\
         sec-websocket-key: {WS_KEY}\r\n\
         sec-websocket-protocol: ownrmm.agent.v1\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write upgrade");

    // Read until HTTP 101 headers complete plus at least the start of the `challenge` WebSocket frame.
    let mut buf = [0u8; 512];
    let mut got = Vec::with_capacity(256);
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("read 101 timeout")
            .expect("read 101");
        assert!(n > 0, "unexpected EOF during 101");
        got.extend_from_slice(&buf[..n]);
        if let Some(pos) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&got[..pos]).expect("utf8 head");
            assert!(head.starts_with("HTTP/1.1 101 "), "expected 101, got {head}");
            if got.len() > pos + 4 {
                break;
            }
        }
    }

    // Send worst-case 6-byte masked frame header claiming payload_len = 4096 + 1 byte, then stall.
    let mask = [0xaa, 0xbb, 0xcc, 0xdd];
    let mut partial = vec![0x81, 0x80 | 126, 0x10, 0x00];
    partial.extend_from_slice(&mask);
    partial.push(b'{' ^ mask[0]);
    stream.write_all(&partial).await.expect("write partial frame");
    stream
}

#[test]
fn tm_11_sr_002_q_301_512_unauthenticated_handshakes_stay_within_memory_budget() {
    run(async {
        let (server, addr) = spawn_server();
        let pid = server.0.id();

        // Warm up one-time allocator arenas, Tokio workers, and rate-limiter buckets.
        let mut warmup = Vec::with_capacity(16);
        for i in 0..16 {
            warmup.push(open_stalled_ws(addr, i).await);
        }
        drop(warmup);
        tokio::time::sleep(Duration::from_millis(150)).await;

        let before_rss = rss_bytes(pid);

        // Hold 512 unauthenticated connections stalled inside `run_handshake` with a 4096-byte frame header.
        const COUNT: usize = 512;
        let mut held = Vec::with_capacity(COUNT);
        for batch in 0..(COUNT / 32) {
            let mut futs = Vec::with_capacity(32);
            for j in 0..32 {
                let idx = 100 + batch * 32 + j;
                futs.push(open_stalled_ws(addr, idx));
            }
            for fut in futs {
                held.push(fut.await);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        #[cfg(unix)]
        {
            let before_rss = before_rss.expect("read baseline RSS");
            let after_rss = rss_bytes(pid).expect("read loaded RSS");
            let delta_bytes = after_rss.saturating_sub(before_rss);
            let per_conn_rss = delta_bytes / COUNT;
            eprintln!(
                "SR-002 / Q-301 (512 unauth WS handshakes): before_rss={} KiB, after_rss={} KiB, delta={} KiB, per_conn_rss={} B",
                before_rss / 1024,
                after_rss / 1024,
                delta_bytes / 1024,
                per_conn_rss,
            );
            assert!(
                per_conn_rss <= 16 * 1024,
                "SR-002 / Q-301: 512 unauthenticated handshakes grew server RSS by {per_conn_rss} B/conn (expected <= 16 KiB/conn)"
            );
        }
        #[cfg(not(unix))]
        {
            let _ = before_rss;
            eprintln!(
                "SR-002 / Q-301 (512 unauth WS handshakes): connected {COUNT} stalled peers (OS RSS probe is Unix-only)"
            );
        }

        drop(held);
        drop(server);
    });
}
