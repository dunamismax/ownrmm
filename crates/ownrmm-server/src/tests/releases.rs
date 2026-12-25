//! `GET /v1/agent/releases/{sha256}` on real sockets (`docs/spec/protocol.md`, `PR-210`, `PR-211`), and that a server which
//! can serve releases offers none. Every key here is a throwaway one (D-12).
//!
//! That the agent takes nothing from a server or a proxy that lies about a file is proved in `ownrmm-agent-core`,
//! `tests/update_hostile.rs`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use ownrmm_db::releases::{AddedRelease, ReleaseStore};
use ownrmm_proto::encoding::{Sha256Hex, Version};
use ownrmm_proto::json;
use ownrmm_proto::limits::RELEASE_FILE_BYTES;
use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest};
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey, SigningKey};
use ownrmm_proto::update::UpdateRecord;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::client::Payload;
use super::*;
use crate::ratelimit::Rule;
use crate::releases::PIECE_BYTES;

pub(super) const TARGET: &str = "x86_64-pc-windows-msvc";

pub(super) const fn v(major: u16, minor: u16) -> Version {
    Version::new(major, minor, 0)
}

fn release_key() -> SigningKey {
    SigningKey::from_seed(KeyFamily::Release, &[1; 32])
}

pub(super) fn release_keys() -> Vec<PublicKey> {
    vec![release_key().public_key()]
}

/// Bytes that no two places of a file have in common for long.
fn program(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// A release store in a folder of its own.
pub(super) struct Store {
    root: PathBuf,
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Store {
    pub(super) fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("ownrmm-served-{}-{number}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("store")).expect("a folder");
        Self { root }
    }

    pub(super) fn path(&self) -> PathBuf {
        self.root.join("store")
    }

    /// Signs a program and adds it as `ownrmm-cli` does. Gives its manifest.
    pub(super) fn add(&self, version: Version, min_version: Version, program: &[u8]) -> Envelope {
        let manifest = ReleaseManifest {
            format: 1,
            version,
            target_triple: TARGET.to_owned(),
            sha256: Sha256Hex::of(program),
            size_bytes: program.len() as u64,
            min_version,
            created_ms: 1_800_000_000_000,
            retired_keys: Vec::new(),
        };
        let envelope = sign_manifest(&release_key(), &manifest).expect("signs");
        let path = self.root.join("agent.exe");
        fs::write(&path, program).expect("a program");
        fs::write(self.root.join("agent.exe.manifest.json"), json::encode(&envelope, 16_384).expect("a manifest"))
            .expect("a manifest");
        let added = ReleaseStore::new(self.path()).add(&path, &release_keys()).expect("added");
        assert!(matches!(added, AddedRelease::Added(_)));
        envelope
    }

    fn file(&self, program: &[u8]) -> PathBuf {
        self.path().join(format!("{}.bin", Sha256Hex::of(program)))
    }

    /// A server on this store, once it has looked into it and found `count` releases.
    async fn serve(&self, bounds: Bounds, count: usize) -> TestServer {
        let config =
            Config { release_dir: Some(self.path()), release_keys: release_keys(), ..config(NO_DATABASE, POOL) };
        let server = TestServer::start_configured(&config, bounds, Vec::new(), Vec::new()).await;
        until("the look", || server.running.state.0.releases.count() == count).await;
        server
    }
}

pub(super) async fn until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(20), "{what} did not come");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn path_of(program: &[u8]) -> String {
    format!("/v1/agent/releases/{}", Sha256Hex::of(program))
}

/// Whether an answer brought all that it announced.
fn is_whole(reply: &Reply) -> bool {
    reply.header("content-length").expect("a length").parse() == Ok(reply.body.len())
}

/// A client that has asked for a release and read its answer's head, and reads on only when the test says so.
struct Slow {
    stream: TcpStream,
    read: Vec<u8>,
}

impl Slow {
    async fn ask(server: &TestServer, path: &str) -> Self {
        let mut stream = TcpStream::connect(server.address(Listener::Agent)).await.expect("a connection");
        stream.write_all(&get(path).mark(AGENT_MARK).from(CLIENT).bytes()).await.expect("asked");
        let mut read = vec![0; 1_024];
        let got = tokio::time::timeout(client::PATIENCE, stream.read(&mut read)).await.expect("in time").expect("read");
        read.truncate(got);
        assert!(read.starts_with(b"HTTP/1.1 200 "), "{}", String::from_utf8_lossy(&read));
        Self { stream, read }
    }

    /// Reads whatever still comes.
    async fn rest(mut self) -> Reply {
        let _ = tokio::time::timeout(client::PATIENCE, self.stream.read_to_end(&mut self.read)).await.expect("in time");
        client::parse(&self.read)
    }
}

#[test]
fn pr_211_the_exact_bytes_of_each_release_come_by_their_hash() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let sizes = [0, 1, PIECE_BYTES - 1, PIECE_BYTES, PIECE_BYTES + 1, 5 * PIECE_BYTES + 77];
        let programs: Vec<_> = (1_u16..).zip(sizes).map(|(minor, len)| (minor, program(minor.into(), len))).collect();
        for (minor, program) in &programs {
            store.add(v(1, *minor), v(0, 0), program);
        }
        let server = store.serve(quick_bounds(), sizes.len()).await;
        for (_, program) in &programs {
            let asked = get(&path_of(program)).header("range", "bytes=1-").header("accept-encoding", "gzip, br");
            let reply = server.via_proxy(Listener::Agent, asked).await;
            assert_eq!(reply.status, 200);
            assert_eq!(reply.body, *program, "{} bytes", program.len());
            assert_eq!(reply.header("content-length"), Some(program.len().to_string().as_str()));
            assert_eq!(reply.header("content-type"), Some("application/octet-stream"));
            for absent in ["location", "content-encoding", "transfer-encoding", "content-range", "set-cookie"] {
                assert_eq!(reply.header(absent), None, "{absent}");
            }
            assert_baseline_headers(&reply);
        }
        // `HEAD` tells the size.
        let (_, largest) = programs.last().expect("one");
        let head = server.via_proxy(Listener::Agent, request("HEAD", &path_of(largest))).await;
        assert_eq!((head.status, head.body.len()), (200, 0));
        assert_eq!(head.header("content-length"), Some(largest.len().to_string().as_str()));
        // The log names the route, and nothing of the request.
        let lines = server.logged("request");
        assert!(lines.iter().all(|line| line["route"] == "/v1/agent/releases/{sha256}"), "{lines:?}");
        assert!(server.stop().await);
    });
}

#[test]
fn pr_211_a_release_of_the_largest_size_comes_whole() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let largest = program(7, usize::try_from(RELEASE_FILE_BYTES).expect("64 MiB"));
        store.add(v(1, 5), v(0, 0), &largest);
        let server = store.serve(quick_bounds(), 1).await;
        let slow = Slow::ask(&server, &path_of(&largest)).await;
        let reply = slow.rest().await;
        assert!(reply.body == largest, "{} bytes came", reply.body.len());
        assert!(server.stop().await);
    });
}

#[test]
fn pr_211_tm_12_whatever_names_no_release_is_404_and_nothing_leads_elsewhere() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let held = program(1, 100);
        store.add(v(1, 5), v(0, 0), &held);
        // Files that lie in the store, or beside it, and are no release.
        fs::write(store.path().join("notes.txt"), "secret").expect("a file");
        let stray = program(2, 100);
        fs::write(store.file(&stray), &stray).expect("a program without a manifest");
        let server = store.serve(quick_bounds(), 1).await;
        let sha256 = Sha256Hex::of(&held).to_string();
        let shouted = sha256.to_uppercase();
        assert_ne!(shouted, sha256);
        for name in [
            Sha256Hex::of(b"unknown").to_string(),
            Sha256Hex::of(&stray).to_string(),
            shouted,
            sha256[1..].to_owned(),
            format!("{sha256}0"),
            format!("{sha256}.bin"),
            format!("{sha256}.manifest.json"),
            format!("{sha256}/"),
            format!("{sha256}/x"),
            format!("/{sha256}"),
            format!("./{sha256}"),
            format!("%2e%2e/{sha256}"),
            format!("..%2fstore%2f{sha256}"),
            format!("{sha256}%00"),
            format!("%20{sha256}"),
            "notes.txt".to_owned(),
            "..%2fagent.exe".to_owned(),
            "../../../../etc/hosts".to_owned(),
            "%ff".to_owned(),
            String::new(),
        ] {
            let reply = server.via_proxy(Listener::Agent, get(&format!("/v1/agent/releases/{name}"))).await;
            assert_eq!((reply.status, reply.text().as_str()), (404, r#"{"error":"not_found"}"#), "{name:?}");
            assert_eq!(reply.header("location"), None, "{name:?}");
            assert_baseline_headers(&reply);
        }
        // Each character of the hash counts.
        for at in [0, 31, 63] {
            let mut other = sha256.clone().into_bytes();
            other[at] = if other[at] == b'0' { b'1' } else { b'0' };
            let other = String::from_utf8(other).expect("text");
            assert_eq!(
                server.via_proxy(Listener::Agent, get(&format!("/v1/agent/releases/{other}"))).await.status,
                404
            );
        }
        // No other method, no body that anybody reads, and nothing without the proxy's mark.
        let right = path_of(&held);
        for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
            let asked = request(method, &right).payload(Payload::Sized(b"x".to_vec()));
            assert_eq!(server.via_proxy(Listener::Agent, asked).await.status, 405, "{method}");
        }
        assert_eq!(server.send(Listener::Agent, &get(&right).from(CLIENT)).await.status, 403);
        // The operator's listener has no such route, with either mark (D-16).
        assert_eq!(server.via_proxy(Listener::Operator, get(&right).origin(ORIGIN)).await.status, 404);
        assert_eq!(server.send(Listener::Operator, &get(&right).mark(AGENT_MARK).from(CLIENT)).await.status, 403);
        // And the control.
        assert_eq!(server.via_proxy(Listener::Agent, get(&right)).await.body, held);
        assert!(server.stop().await);
    });
}

#[test]
fn pr_210_a_server_without_a_store_or_without_a_key_serves_nothing() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let held = program(1, 100);
        store.add(v(1, 5), v(0, 0), &held);
        for (release_dir, release_keys, warned) in [
            (None, release_keys(), 0),
            (Some(store.path()), Vec::new(), 1),
            (Some(store.path()), vec![SigningKey::from_seed(KeyFamily::Release, &[9; 32]).public_key()], 0),
        ] {
            let has_another_key = !release_keys.is_empty() && release_dir.is_some();
            let config = Config { release_dir, release_keys, ..config(NO_DATABASE, POOL) };
            let server = TestServer::start_configured(&config, quick_bounds(), Vec::new(), Vec::new()).await;
            if has_another_key {
                until("the look", || !server.logged("release_passed_over").is_empty()).await;
                assert_eq!(server.logged("release_passed_over")[0]["problem"], "manifest");
            }
            assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&held))).await.status, 404);
            until("the warning", || server.logged("releases_off").len() == warned).await;
            assert!(server.stop().await);
        }
    });
}

#[test]
fn pr_211_a_file_that_was_changed_is_never_sent_to_its_end() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let good = program(1, 3 * PIECE_BYTES + 10);
        store.add(v(1, 5), v(0, 0), &good);
        // Only the start and what a download finds make this server look by itself.
        let bounds = Bounds { release_look_interval: Duration::from_secs(3_600), ..quick_bounds() };
        let server = store.serve(bounds, 1).await;
        let path = store.file(&good);
        let time = fs::metadata(&path).and_then(|found| found.modified()).expect("a time");
        let releases = &server.running.state.0.releases;
        // A download that finds the file wrong makes the server look at once. The test waits for that look, and then looks itself.
        let looked = async |looks: u64| until("the look", || releases.looks() > looks).await;
        for at in [0, PIECE_BYTES, good.len() - 1] {
            // The same size and the same time: only the content tells.
            let mut bad = good.clone();
            bad[at] ^= 1;
            fs::write(&path, &bad).expect("changed");
            fs::File::options().write(true).open(&path).and_then(|file| file.set_modified(time)).expect("a time");
            let looks = releases.looks();
            let reply = server.via_proxy(Listener::Agent, get(&path_of(&good))).await;
            assert_eq!(reply.status, 200);
            assert!(!is_whole(&reply), "byte {at}");
            // The last piece, which is ten bytes, was held back.
            assert!(reply.body.len() <= 3 * PIECE_BYTES, "byte {at}: {} came", reply.body.len());
            looked(looks).await;
            // It does not count any more, and a look reads it although its size and time are the old ones.
            assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&good))).await.status, 404);
            assert_eq!(releases.look().expect("a look").len(), 1);
            assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&good))).await.status, 404);

            fs::write(&path, &good).expect("as it was");
            assert_eq!(releases.look().expect("a look").len(), 0);
            assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&good))).await.body, good);
        }
        assert_eq!(server.logged("release_not_served").len(), 3);
        assert!(server.logged("release_not_served").iter().all(|line| line["problem"] == "changed"));

        // Another size is seen before a byte is sent, and so is a file that is gone.
        for change in [Some([good.as_slice(), b"x"].concat()), None] {
            let (before, looks) = (server.logged("release_not_served").len(), releases.looks());
            match change {
                Some(longer) => fs::write(&path, longer).expect("changed"),
                None => fs::remove_file(&path).expect("removed"),
            }
            assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&good))).await.status, 404);
            assert_eq!(server.logged("release_not_served").len(), before + 1);
            looked(looks).await;
            fs::write(&path, &good).expect("as it was");
            assert_eq!(releases.look().expect("a look").len(), 0);
        }
        #[cfg(unix)]
        {
            // One that may not be read counts again when it may be.
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("a mode");
            mode(0o000);
            // Whoever runs the tests as root can read it all the same.
            if fs::File::open(&path).is_err() {
                let looks = releases.looks();
                assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&good))).await.status, 404);
                assert_eq!(server.logged("release_not_served").last().expect("a line")["problem"], "unreadable");
                looked(looks).await;
            }
            mode(0o644);
            assert_eq!(releases.look().expect("a look").len(), 0);
            assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&good))).await.body, good);
        }
        // A store that is gone has no release (PR-210, item 5).
        fs::rename(store.path(), store.root.join("elsewhere")).expect("moved");
        assert!(releases.look().is_err());
        assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&good))).await.status, 404);
        assert!(server.stop().await);
    });
}

#[test]
fn pr_211_a_file_that_shrinks_or_grows_under_a_download_cuts_it_off() {
    ownrmm_db::testing::run(async {
        // Far more than the sockets hold, so that the server is in the middle of it.
        let good = program(3, 12 * 1024 * 1024);
        for shrinks in [true, false] {
            let store = Store::new();
            store.add(v(1, 5), v(0, 0), &good);
            let server = store.serve(quick_bounds(), 1).await;
            let slow = Slow::ask(&server, &path_of(&good)).await;
            let mut file = fs::File::options().append(true).open(store.file(&good)).expect("a file");
            if shrinks {
                file.set_len(good.len() as u64 - 100).expect("shorter");
            } else {
                std::io::Write::write_all(&mut file, b"x").expect("longer");
            }
            let reply = slow.rest().await;
            assert!(!is_whole(&reply) && good.starts_with(&reply.body), "{shrinks}: {}", reply.body.len());
            assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&good))).await.status, 404);
            assert!(server.stop().await);
        }
    });
}

#[test]
fn pr_211_a_client_that_takes_nothing_or_takes_too_long_is_cut_off() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let large = program(4, 12 * 1024 * 1024);
        store.add(v(1, 5), v(0, 0), &large);
        let quick = Bounds { release_downloads_at_once: 1, ..quick_bounds() };

        // It takes nothing. Its place is free again without a word from it.
        let server = store.serve(Bounds { release_idle: Duration::from_millis(400), ..quick }, 1).await;
        let slow = Slow::ask(&server, &path_of(&large)).await;
        let started = Instant::now();
        loop {
            let reply = Slow::ask_any(&server, &path_of(&large)).await;
            if reply == 200 {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(10), "the place never came back");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!is_whole(&slow.rest().await));
        assert!(server.stop().await);

        // It takes a little all the time, and never all.
        let bounds =
            Bounds { release_time: Duration::from_millis(900), release_idle: Duration::from_secs(60), ..quick };
        let server = store.serve(bounds, 1).await;
        let mut slow = Slow::ask(&server, &path_of(&large)).await;
        let started = Instant::now();
        let mut piece = vec![0; 64 * 1024];
        while let Ok(got) = slow.stream.read(&mut piece).await
            && got > 0
        {
            slow.read.extend_from_slice(&piece[..got]);
            assert!(started.elapsed() < Duration::from_secs(20), "nothing ended it");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let reply = client::parse(&slow.read);
        assert!(!is_whole(&reply) && large.starts_with(&reply.body));
        assert!(started.elapsed() >= Duration::from_millis(700), "{:?}", started.elapsed());
        assert!(server.stop().await);
    });
}

impl Slow {
    /// Asks, and gives the status alone. The connection is dropped with the answer unread.
    async fn ask_any(server: &TestServer, path: &str) -> u16 {
        let mut stream = TcpStream::connect(server.address(Listener::Agent)).await.expect("a connection");
        stream.write_all(&get(path).mark(AGENT_MARK).from(CLIENT).bytes()).await.expect("asked");
        let mut head = [0; 12];
        tokio::time::timeout(client::PATIENCE, stream.read_exact(&mut head)).await.expect("in time").expect("a head");
        std::str::from_utf8(&head[9..]).expect("text").parse().expect("a status")
    }
}

#[test]
fn pr_211_downloads_are_bounded_and_one_that_runs_is_left_alone() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let large = program(5, 12 * 1024 * 1024);
        store.add(v(1, 5), v(0, 0), &large);
        let bounds = Bounds {
            release_downloads_at_once: 2,
            release_downloads: Rule { limit: 6, window_ms: 600_000 },
            ..quick_bounds()
        };
        let server = store.serve(bounds, 1).await;
        let running = [Slow::ask(&server, &path_of(&large)).await, Slow::ask(&server, &path_of(&large)).await];
        for _ in 0..3 {
            let refused = server.via_proxy(Listener::Agent, get(&path_of(&large))).await;
            assert_eq!((refused.status, refused.text().as_str()), (503, r#"{"error":"unavailable"}"#));
        }
        // An unknown one counts as well. The seventh request of one address in the window is too many.
        assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(b"unknown"))).await.status, 404);
        let limited = server.via_proxy(Listener::Agent, get(&path_of(&large))).await;
        assert_eq!(limited.status, 429);
        assert!(limited.header("retry-after").expect("a time").parse::<u64>().expect("seconds") > 0);
        // None of it has ended the two that run.
        for slow in running {
            assert!(slow.rest().await.body == large);
        }
        // Another address has its own count, and the places are free again.
        let elsewhere = get(&path_of(&large)).mark(AGENT_MARK).from("203.0.113.99");
        assert!(server.send(Listener::Agent, &elsewhere).await.body == large);
        assert!(server.stop().await);

        // One address does not get all of them.
        let bounds = Bounds { release_downloads_of_one_address: 1, ..quick_bounds() };
        let server = store.serve(bounds, 1).await;
        let running = Slow::ask(&server, &path_of(&large)).await;
        assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&large))).await.status, 503);
        assert!(server.send(Listener::Agent, &elsewhere).await.body == large);
        assert!(running.rest().await.body == large);
        assert!(server.stop().await);
    });
}

#[test]
fn pr_211_a_connection_that_carried_a_download_serves_the_next_request_in_its_own_time() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let file = program(6, 300_000);
        store.add(v(1, 5), v(0, 0), &file);
        let server = store.serve(Bounds { release_idle: Duration::from_secs(1), ..quick_bounds() }, 1).await;
        // As the reverse proxy does: one connection for many requests.
        let mut stream = TcpStream::connect(server.address(Listener::Agent)).await.expect("a connection");
        for (path, status, waits_ms) in [
            (path_of(&file), "200", 0),
            (path_of(b"unknown"), "404", 1_600),
            (path_of(&file), "200", 0),
            (path_of(&file), "200", 0),
        ] {
            let asked = format!(
                "GET {path} HTTP/1.1\r\nhost: a\r\nx-ownrmm-proxy: {AGENT_MARK}\r\nx-ownrmm-client-address: {CLIENT}\r\n\r\n"
            );
            stream.write_all(asked.as_bytes()).await.expect("the connection is open");
            let mut read = Vec::new();
            loop {
                let mut piece = vec![0; 64 * 1024];
                let got = tokio::time::timeout(client::PATIENCE, stream.read(&mut piece)).await.expect("in time");
                let got = got.expect("read");
                assert!(got > 0, "the connection ended");
                read.extend_from_slice(&piece[..got]);
                if read.windows(4).any(|window| window == b"\r\n\r\n") && is_whole(&client::parse(&read)) {
                    break;
                }
            }
            assert!(read.starts_with(format!("HTTP/1.1 {status} ").as_bytes()));
            if status == "200" {
                assert!(client::parse(&read).body == file);
            }
            // Longer than a download may stand still. The time of the one before is over.
            tokio::time::sleep(Duration::from_millis(waits_ms)).await;
        }
        assert!(server.stop().await);
    });
}

#[test]
fn pr_210_a_release_that_is_added_later_is_found_and_one_that_is_taken_away_is_gone() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let (first, second) = (program(1, 1_000), program(2, 1_000));
        store.add(v(1, 5), v(0, 0), &first);
        let bounds = Bounds { release_look_interval: Duration::from_millis(50), ..quick_bounds() };
        let server = store.serve(bounds, 1).await;
        let releases = &server.running.state.0.releases;
        assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&second))).await.status, 404);
        store.add(v(1, 6), v(0, 0), &second);
        until("the second one", || releases.count() == 2).await;
        assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&second))).await.body, second);
        fs::remove_file(store.path().join(format!("{}.manifest.json", Sha256Hex::of(&first)))).expect("removed");
        until("the first one's end", || releases.count() == 1).await;
        assert_eq!(server.via_proxy(Listener::Agent, get(&path_of(&first))).await.status, 404);
        // Each state of the store is one line in the log, and not one for each look.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let counts: Vec<_> = server.logged("releases").iter().map(|line| line["count"].as_u64()).collect();
        assert_eq!(counts, [Some(1), Some(2), Some(1)]);
        assert!(server.stop().await);
    });
}

#[test]
fn pr_100_pr_151_a_pc_that_is_too_old_comes_to_the_newest_by_the_one_in_between() {
    ownrmm_db::testing::run(async {
        let store = Store::new();
        let (middle, newest) = (program(20, 100_000), program(30, 100_000));
        let offers = [store.add(v(2, 0), v(0, 0), &middle), store.add(v(3, 0), v(2, 0), &newest)];
        let server = store.serve(quick_bounds(), 2).await;
        // The PC, by the code that judges an offer there.
        let record = UpdateRecord::default();
        let judge = |installed, offer| record.check(offer, &release_keys(), installed, TARGET);
        let refused = judge(v(1, 0), &offers[1]).expect_err("too old");
        assert_eq!((refused.version, refused.reason), (v(3, 0), "min_version"));

        let mut installed = v(1, 0);
        for (offer, program) in offers.iter().zip([&middle, &newest]) {
            let manifest = judge(installed, offer).expect("it takes it");
            let path = format!("/v1/agent/releases/{}", manifest.sha256);
            let reply = server.via_proxy(Listener::Agent, get(&path)).await;
            assert_eq!((reply.body.len() as u64, Sha256Hex::of(&reply.body)), (manifest.size_bytes, manifest.sha256));
            assert_eq!(&reply.body, program);
            installed = manifest.version;
        }
        assert_eq!(installed, v(3, 0));
        assert_eq!(judge(installed, &offers[0]).expect_err("never back").reason, "not_newer");
        assert!(server.stop().await);
    });
}

/// `P4.5d` builds the rollout and takes this test away. Until then no code of the server may make an offer, whatever it
/// announces.
#[test]
fn pr_209_no_code_of_this_server_makes_an_offer() {
    fn sources(folder: &std::path::Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(folder).expect("a folder") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                sources(&path, found);
            } else {
                found.push(path);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    let naming: Vec<_> = files
        .iter()
        .filter(|path| !path.starts_with(root.join("tests")))
        .filter(|path| fs::read_to_string(path).expect("a source").contains("UpdateOffer"))
        .map(|path| path.file_name().and_then(|name| name.to_str()).expect("a name"))
        .collect();
    // It names the frame once, to say that it is no reply.
    assert_eq!(naming, ["registry.rs"]);
    let registry = fs::read_to_string(root.join("registry.rs")).expect("a source");
    assert_eq!(registry.matches("UpdateOffer").count(), 1);
    assert!(registry.contains("| ServerFrame::UpdateOffer(_)\n"));
}
