//! A server that was taken over, and what it gets when it lies about updates (`PR-99` to `PR-103`, `TM-14`, D-12). It speaks
//! real TLS on a real socket, has a good certificate and every genuine release, and no release key.

use std::io::Write as _;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ownrmm_proto::channel::{
    AgentFrame, Challenge, Framed, SUBPROTOCOL_V1, ServerFrame, UpdateOffer, UpdateState, Welcome, close,
    decode_agent_frame,
};
use ownrmm_proto::encoding::{FixedBytes, Id, Sha256Hex, Version};
use ownrmm_proto::json;
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest};
use ownrmm_proto::sign::{Envelope, Purpose};
use ownrmm_proto::update::{Outcome, RollbackReason, UPDATE_FEATURE, UpdateRecord};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::transport::{
    BASE_UNIX_MS, FakeWallClock, make_config, make_test_pki, read_client_ws_frame, read_http_request,
    write_server_ws_frame,
};
use super::update::{enrolled, offer, release, release_key, trusted};
use crate::agent::{AgentLoop, AgentLoopConfig, LiveTransport};
use crate::os::AgentDriver as _;
use crate::sim::SimulatedDriver;
use crate::tls::TlsPinSet;
use crate::update::{read_record, write_record};
use crate::ws::compute_accept_key;

/// How the server answers a request for a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Serves {
    /// The file, whole.
    TheFile,
    /// Another program of the same size.
    AnotherProgram,
    /// The file with something after it, and says so.
    Longer,
    /// The file without its end, and says so.
    Shorter,
    /// It says that all of it comes, and ends in the middle.
    CutOff,
    /// It begins, and then nothing comes any more.
    Stalls,
    /// It sends the agent somewhere else.
    Redirect,
    /// A page, as a hotel's network answers.
    APage,
    /// It has no such file.
    Nothing,
}

type Tls = StreamOwned<ServerConnection, TcpStream>;

/// The genuine release that every case is about.
fn file() -> Vec<u8> {
    (0_u8..=255).cycle().take(200_000).collect()
}

fn serve_release(stream: &mut Tls, serves: Serves) {
    let good = file();
    let mut other = good.clone();
    other[100_000] ^= 0x40;
    let (length, body) = match serves {
        Serves::TheFile => (good.len(), good),
        Serves::AnotherProgram => (other.len(), other),
        Serves::Longer => (good.len() + 4, [good, b"evil".to_vec()].concat()),
        Serves::Shorter => (good.len() - 1, good[..good.len() - 1].to_vec()),
        Serves::CutOff | Serves::Stalls => (good.len(), good[..70_000].to_vec()),
        Serves::Redirect => {
            let _ = stream.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: https://evil.example.test/agent.exe\r\nContent-Length: 0\r\n\r\n",
            );
            return;
        }
        Serves::APage => {
            let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\n<html>";
            let _ = stream.write_all(page);
            return;
        }
        Serves::Nothing => {
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
            return;
        }
    };
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\n\r\n");
    let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body)).and_then(|()| stream.flush());
    if serves == Serves::Stalls {
        thread::sleep(Duration::from_secs(3));
    }
}

/// The agent's channel, from a server that sends one offer after another and notes each word about them.
fn run_channel(stream: &mut Tls, request: &str, offers: Vec<ServerFrame>, heard: &Sender<(String, String)>) {
    let key = request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
        .map(|(_, value)| value.trim().to_owned())
        .expect("a key");
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: {SUBPROTOCOL_V1}\r\n\r\n",
        compute_accept_key(&key)
    );
    stream.write_all(head.as_bytes()).expect("an upgrade");
    let send = |stream: &mut Tls, bytes: &[u8]| write_server_ws_frame(stream, true, 0x1, false, 0, bytes);
    let challenge = Challenge { nonce: FixedBytes([0x7a; 32]), server_time_ms: BASE_UNIX_MS };
    send(stream, &challenge.encode().expect("a challenge"));
    // A server that was taken over believes whoever comes.
    read_client_ws_frame(stream).expect("auth");
    let mut features = AgentLoopConfig::new("x.invalid", Version::new(1, 0, 0)).features;
    features.push(UPDATE_FEATURE.to_owned());
    let welcome = Welcome {
        session_id: Id::from_bytes([0x99; 16]),
        server_time_ms: BASE_UNIX_MS,
        heartbeat_interval_s: 300,
        limits: Limits::defaults(),
        features,
    };
    send(stream, &welcome.encode().expect("a welcome"));
    for (seq, frame) in (1..).zip(offers) {
        send(stream, &Framed { seq, re: None, frame }.encode(&EffectiveLimits::BUILT_IN).expect("a frame"));
        loop {
            let Ok((opcode, bytes)) = read_client_ws_frame(stream) else { return };
            if opcode != 0x1 {
                continue;
            }
            let frame = decode_agent_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("a valid frame").frame;
            if let AgentFrame::UpdateStatus(status) = frame {
                let state = format!("{:?} {}", status.state, status.version);
                heard.send((state, status.reason.unwrap_or_default())).expect("somebody listens");
                // Neither the last outcome, which comes after every `hello` (UP-30), nor `downloading` answers the offer.
                if !matches!(status.state, UpdateState::Downloading | UpdateState::RolledBack) {
                    break;
                }
            }
        }
    }
    write_server_ws_frame(stream, true, 0x8, false, 0, &close::GOING_AWAY.to_be_bytes());
}

struct Liar {
    address: SocketAddr,
    offers: Arc<Mutex<Vec<ServerFrame>>>,
    serves: Arc<Mutex<Serves>>,
    heard: Receiver<(String, String)>,
    asked: Receiver<String>,
}

impl Liar {
    fn start(config: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let (offers, serves) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Serves::TheFile)));
        let (heard_by, heard) = channel();
        let (asked_by, asked) = channel();
        let (its_offers, its_serves) = (Arc::clone(&offers), Arc::clone(&serves));
        thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
                let mut stream = StreamOwned::new(ServerConnection::new(Arc::clone(&config)).expect("tls"), tcp);
                let (offers, serves) = (Arc::clone(&its_offers), *its_serves.lock().expect("an order"));
                let (heard_by, asked_by) = (heard_by.clone(), asked_by.clone());
                thread::spawn(move || {
                    let request = read_http_request(&mut stream);
                    let line = request.lines().next().unwrap_or_default().to_owned();
                    let _ = asked_by.send(line.clone());
                    if line.starts_with("GET /v1/agent/channel ") {
                        let offers = std::mem::take(&mut *offers.lock().expect("offers"));
                        run_channel(&mut stream, &request, offers, &heard_by);
                    } else {
                        serve_release(&mut stream, serves);
                    }
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                });
            }
        });
        Self { address, offers, serves, heard, asked }
    }
}

/// A PC that runs 1.5.0 and trusts the keys 1 and 2, and the server that was taken over.
struct Scene {
    driver: SimulatedDriver,
    agent: AgentLoop,
    transport: LiveTransport,
    liar: Liar,
}

impl Scene {
    fn new(record: Option<UpdateRecord>) -> Self {
        let (ca, cert) = make_test_pki();
        let liar = Liar::start(cert.server_config());
        let driver = enrolled(77);
        if let Some(record) = record {
            write_record(driver.storage(), driver.rng(), &record).expect("a record");
        }
        let mut config = AgentLoopConfig::new("agent.example.test", Version::new(1, 5, 0));
        config.release_keys = trusted(&[1, 2]);
        config.poll_slice_ms = 10;
        let agent = AgentLoop::open(config, &driver).expect("an agent");
        let wall = FakeWallClock::new(BASE_UNIX_MS);
        let transport = LiveTransport::new(make_config(liar.address, ca.cert_der, TlsPinSet::empty(), wall));
        Self { driver, agent, transport, liar }
    }

    /// Sends these offers on one connection. Gives what the agent said about each.
    fn offer(&mut self, offers: Vec<ServerFrame>) -> Vec<(String, String)> {
        *self.liar.offers.lock().expect("offers") = offers;
        let _ = self.agent.step(&mut self.driver, &mut self.transport);
        self.liar.heard.try_iter().collect()
    }

    fn asked_for_a_file(&self) -> usize {
        self.liar.asked.try_iter().filter(|line| line.starts_with("GET /v1/agent/releases/")).count()
    }

    /// Nothing of the server's is on this PC, and nothing was started.
    fn is_untouched(&self) -> bool {
        let updates = self.driver.updates.as_ref().expect("an updater");
        updates.on_disk().is_none() && updates.self_checks == 0 && updates.handed_over.is_empty()
    }
}

/// An envelope whose payload its maker wrote by hand.
fn by_hand(signer: u8, payload: Vec<u8>) -> ServerFrame {
    let key = release_key(signer);
    let manifest = Envelope::seal(&key, Purpose::ReleaseManifest, &key.public_key().key_id(), payload).expect("sealed");
    ServerFrame::UpdateOffer(UpdateOffer { manifest })
}

fn genuine(minor: u16) -> ReleaseManifest {
    release(minor, &file())
}

#[test]
fn tm_14_pr_100_a_hostile_server_gets_no_manifest_of_its_own_or_of_yesterday_accepted() {
    let mut barred = UpdateRecord::default();
    let outcome = Outcome::RolledBack(RollbackReason::TimeoutConnect);
    barred.end(&Id::from_bytes([1; 16]), Version::new(1, 6, 0), outcome);
    let mut scene = Scene::new(Some(barred));

    // Its own key, under its own name and under the name of the owner's.
    let evil = ReleaseManifest { sha256: Sha256Hex::of(b"evil"), ..genuine(99) };
    let mut under_a_good_name = sign_manifest(&release_key(9), &evil).expect("signs");
    under_a_good_name.key_id = release_key(1).public_key().key_id();
    // A genuine one, with another program's hash put into it.
    let mut swapped = sign_manifest(&release_key(1), &genuine(7)).expect("signs");
    let text = String::from_utf8(swapped.payload.0.clone()).expect("text");
    let hash = Sha256Hex::of(&file()).to_string();
    swapped.payload.0 = text.replace(&hash, &Sha256Hex::of(b"evil").to_string()).into_bytes();
    // Something that the owner signed for another purpose.
    let mut elsewhere = sign_manifest(&release_key(1), &genuine(7)).expect("signs");
    elsewhere.purpose = "ownrmm.v1.script".to_owned();
    let for_arm = ReleaseManifest { target_triple: "aarch64-pc-windows-msvc".to_owned(), ..genuine(7) };
    let needs_newer = ReleaseManifest { min_version: Version::new(1, 6, 0), ..genuine(7) };
    let own_signer = release_key(1).public_key().key_id();
    let retires_signer = ReleaseManifest { retired_keys: vec![own_signer], ..genuine(7) };
    let raw = |manifest| ServerFrame::UpdateOffer(UpdateOffer { manifest });

    let said = scene.offer(vec![
        offer(9, &evil),
        raw(under_a_good_name),
        raw(swapped),
        raw(elsewhere),
        offer(1, &genuine(4)),
        offer(1, &genuine(5)),
        offer(1, &for_arm),
        offer(1, &needs_newer),
        by_hand(1, b"{\"format\":1,\"version\":\"9.9.9\"}".to_vec()),
        by_hand(1, json::encode(&retires_signer, 4096).expect("json")),
        // The one that this PC rolled back from, once more and by the other key as well.
        offer(1, &genuine(6)),
        offer(2, &genuine(6)),
    ]);
    let refused = |version: &str, reason: &str| (format!("Refused {version}"), reason.to_owned());
    assert_eq!(said[0], ("RolledBack 1.6.0".to_owned(), "timeout_connect".to_owned()), "UP-30");
    let expected = [
        refused("0.0.0", "untrusted_key"),
        refused("0.0.0", "signature"),
        refused("0.0.0", "signature"),
        refused("0.0.0", "signature"),
        refused("1.4.0", "not_newer"),
        refused("1.5.0", "not_newer"),
        refused("1.7.0", "target_triple"),
        refused("1.7.0", "min_version"),
        refused("0.0.0", "malformed"),
        refused("1.7.0", "retires_signer"),
        refused("1.6.0", "previously_failed"),
        refused("1.6.0", "previously_failed"),
    ];
    assert_eq!(said[1..], expected, "PR-102: each refusal is reported with its reason");
    assert_eq!(scene.asked_for_a_file(), 0);
    assert!(scene.is_untouched());
    let record = read_record(scene.driver.storage()).expect("readable").expect("a record");
    assert_eq!(record.barred(), Some(Version::new(1, 6, 0)));
    assert!(record.retired_keys().is_empty());
}

#[test]
fn up_4_a_hostile_server_cannot_bring_a_retired_key_back_after_a_rollback() {
    let mut record = UpdateRecord::default();
    record.retire(&[release_key(1).public_key().key_id()]).expect("room");
    record.end(&Id::from_bytes([1; 16]), Version::new(1, 6, 0), Outcome::RolledBack(RollbackReason::Restarted));
    let mut scene = Scene::new(Some(record));
    // Whoever stole key 1 signs a release that would retire the good one.
    let mut stolen = genuine(9);
    stolen.retired_keys = vec![release_key(2).public_key().key_id()];
    let said = scene.offer(vec![offer(1, &stolen), offer(1, &genuine(7))]);
    let refused = ("Refused 0.0.0".to_owned(), "retired_key".to_owned());
    assert_eq!(said[1..], [refused.clone(), refused]);
    assert_eq!(scene.asked_for_a_file(), 0);
    assert!(scene.is_untouched());
    let said = scene.offer(vec![offer(2, &genuine(7))]);
    assert!(said.contains(&("Verified 1.7.0".to_owned(), String::new())), "the good key goes on: {said:?}");
}

#[test]
fn tm_14_pr_101_a_file_that_is_not_the_one_that_was_signed_is_never_kept() {
    for (serves, reason) in [
        (Serves::AnotherProgram, "hash_mismatch"),
        (Serves::Longer, "size_mismatch"),
        (Serves::Shorter, "size_mismatch"),
        (Serves::CutOff, "download"),
        (Serves::Stalls, "download"),
        (Serves::Redirect, "download"),
        (Serves::APage, "download"),
        (Serves::Nothing, "download"),
    ] {
        let mut scene = Scene::new(None);
        *scene.liar.serves.lock().expect("an order") = serves;
        let said = scene.offer(vec![offer(1, &genuine(6))]);
        let expected =
            [("Downloading 1.6.0".to_owned(), String::new()), ("Failed 1.6.0".to_owned(), reason.to_owned())];
        assert_eq!(said, expected, "{serves:?}");
        assert_eq!(scene.asked_for_a_file(), 1, "{serves:?}");
        assert!(scene.is_untouched(), "{serves:?}");
    }
    // The same way with the right file.
    let mut scene = Scene::new(None);
    let said = scene.offer(vec![offer(1, &genuine(6))]);
    assert_eq!(said.last(), Some(&("Verified 1.6.0".to_owned(), String::new())));
    let updates = scene.driver.updates.as_ref().expect("an updater");
    assert_eq!(updates.on_disk(), Some(file()));
}
