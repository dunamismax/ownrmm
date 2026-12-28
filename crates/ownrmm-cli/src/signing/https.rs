//! Asking the server (`SI-45`): one request at a time, over TLS 1.3, to the address the operator entered and to no
//! other. No redirect is followed, and nothing the server says about an error is passed on.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ownrmm_proto::api::ApiError;
use ownrmm_proto::json;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const CONNECT: Duration = Duration::from_secs(10);
/// The whole exchange, connect and handshake included: a slow peer or connect setup does not hold the tool open past
/// 60 seconds (`SI-50`, item 4; `SI-110`, item 4).
pub(super) const WHOLE: Duration = Duration::from_secs(60);
const HEAD_BYTES: usize = 32 * 1024;

/// The address of a server, as the operator typed it: `https://rmm.example.org`, with a port or without.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    host: String,
    port: u16,
    tls: bool,
}

impl Address {
    /// Reads an address. Plain `http` is for this same PC alone.
    pub fn parse(text: &str) -> Option<Self> {
        let (tls, rest) = match text.split_once("://")? {
            ("https", rest) => (true, rest),
            ("http", rest) => (false, rest),
            _ => return None,
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = match rest.split_once(':') {
            Some((host, port)) if !port.starts_with(['0', '+']) => (host, port.parse().ok()?),
            Some(_) => return None,
            None => (rest, if tls { 443 } else { 80 }),
        };
        let letters = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-');
        let valid = (1..=253).contains(&host.len()) && host.bytes().all(letters) && !host.starts_with(['.', '-']);
        let here = matches!(host, "localhost" | "127.0.0.1");
        (valid && (tls || here)).then(|| Self { host: host.to_owned(), port, tls })
    }

    /// `rmm.example.org`, or with the port when it is not the usual one.
    fn authority(&self) -> String {
        let usual = if self.tls { 443 } else { 80 };
        if self.port == usual { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", if self.tls { "https" } else { "http" }, self.authority())
    }
}

/// What came of a request that was not answered with a success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Nobody answered at the address.
    Unreachable,
    /// The server's certificate is not one this tool trusts, or it does not speak TLS 1.3.
    Tls,
    /// The certificates that the operator gave cannot be read.
    BadCa,
    /// The connection broke off, or what came is no answer.
    NoAnswer,
    /// The server refused, with this code. It is matched and never shown.
    Refused(String),
}

/// The certificates of a PEM text, or `None` when it holds none that can be read.
fn certificates(pem: &str) -> Option<Vec<CertificateDer<'static>>> {
    let found: Vec<_> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<_, _>>().ok()?;
    (!found.is_empty()).then_some(found)
}

/// Whether a PEM text holds at least one certificate.
pub fn is_ca(pem: &str) -> bool {
    let mut roots = RootCertStore::empty();
    certificates(pem).is_some_and(|found| found.into_iter().all(|one| roots.add(one).is_ok()))
}

fn tls_config(ca: Option<&str>) -> Result<Arc<ClientConfig>, Failure> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca {
        for certificate in certificates(pem).ok_or(Failure::BadCa)? {
            roots.add(certificate).map_err(|_| Failure::BadCa)?;
        }
    }
    let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Failure::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// A connection that ends at one moment, whatever comes in between.
struct Until {
    stream: TcpStream,
    ends: Instant,
}

impl Until {
    fn left(&self) -> io::Result<Duration> {
        let left = self.ends.saturating_duration_since(Instant::now());
        if left.is_zero() { Err(ErrorKind::TimedOut.into()) } else { Ok(left) }
    }
}

impl Read for Until {
    fn read(&mut self, piece: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(piece)
    }
}

impl Write for Until {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(piece)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn connect(address: &Address, ends: Instant) -> Result<TcpStream, Failure> {
    if ends.saturating_duration_since(Instant::now()).is_zero() {
        return Err(Failure::Unreachable);
    }
    let found = (address.host.as_str(), address.port).to_socket_addrs().map_err(|_| Failure::Unreachable)?;
    connect_candidates(found, ends)
}

fn connect_candidates(found: impl Iterator<Item = std::net::SocketAddr>, ends: Instant) -> Result<TcpStream, Failure> {
    for candidate in found.take(4) {
        let left = ends.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Failure::Unreachable);
        }
        if let Ok(stream) = TcpStream::connect_timeout(&candidate, CONNECT.min(left)) {
            return Ok(stream);
        }
    }
    Err(Failure::Unreachable)
}

/// Sends a `POST` and returns the body of a success, of at most `most` bytes.
#[allow(dead_code, reason = "entry point used by default 60s callers and tests")]
pub fn post(address: &Address, ca: Option<&str>, path: &str, body: &[u8], most: usize) -> Result<Vec<u8>, Failure> {
    post_within(WHOLE, address, ca, path, body, most)
}

pub(super) fn post_within(
    whole: Duration,
    address: &Address,
    ca: Option<&str>,
    path: &str,
    body: &[u8],
    most: usize,
) -> Result<Vec<u8>, Failure> {
    post_with_connect(whole, address, ca, path, body, most, connect)
}

fn post_with_connect(
    whole: Duration,
    address: &Address,
    ca: Option<&str>,
    path: &str,
    body: &[u8],
    most: usize,
    connect_fn: impl FnOnce(&Address, Instant) -> Result<TcpStream, Failure>,
) -> Result<Vec<u8>, Failure> {
    let ends = Instant::now() + whole;
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: {}\r\norigin: {address}\r\ncontent-type: application/json\r\n\
         content-length: {}\r\naccept: application/json\r\nuser-agent: ownrmm-cli\r\nconnection: close\r\n\r\n",
        address.authority(),
        body.len(),
    );
    let stream = Until { stream: connect_fn(address, ends)?, ends };
    let answer = if address.tls {
        let name = ServerName::try_from(address.host.clone()).map_err(|_| Failure::Tls)?;
        let mut connection = ClientConnection::new(tls_config(ca)?, name).map_err(|_| Failure::Tls)?;
        let mut stream = stream;
        // The handshake by itself, so that a certificate that is not trusted is told from a server that is silent.
        while connection.is_handshaking() {
            if let Err(error) = connection.complete_io(&mut stream) {
                return Err(if error.kind() == ErrorKind::InvalidData { Failure::Tls } else { Failure::NoAnswer });
            }
        }
        exchange(StreamOwned::new(connection, stream), &head, body, most)
    } else {
        exchange(stream, &head, body, most)
    }?;
    match answer {
        (200..=299, body) => Ok(body),
        (_, body) => {
            let code = json::decode::<ApiError>(&body, 16 * 1024).map(|error| error.error).unwrap_or_default();
            Err(Failure::Refused(code))
        }
    }
}

fn exchange(mut stream: impl Read + Write, head: &str, body: &[u8], most: usize) -> Result<(u16, Vec<u8>), Failure> {
    // A server may answer and close before it has read the whole body, so a failed write is no failure yet.
    let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(body)).and_then(|()| stream.flush());
    // Twice the body, for the sizes of its chunks, is more than any honest answer takes.
    let limit = HEAD_BYTES + most.saturating_mul(2);
    let mut raw = Vec::new();
    let mut piece = [0_u8; 16 * 1024];
    loop {
        match stream.read(&mut piece) {
            Ok(0) => break,
            Ok(count) => raw.extend_from_slice(piece.get(..count).unwrap_or_default()),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            // A peer that leaves without closing TLS properly: what came is judged by its own length below.
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => break,
            Err(_) if raw.is_empty() => return Err(Failure::NoAnswer),
            Err(_) => break,
        }
        if raw.len() > limit {
            return Err(Failure::NoAnswer);
        }
        if let Some(answer) = answer_of(&raw, most, false)? {
            return Ok(answer);
        }
    }
    answer_of(&raw, most, true)?.ok_or(Failure::NoAnswer)
}

/// The answer in `raw`, or `None` when more has to come. `ended` says that nothing more will.
fn answer_of(raw: &[u8], most: usize, ended: bool) -> Result<Option<(u16, Vec<u8>)>, Failure> {
    let bad = Failure::NoAnswer;
    let Some(end) = raw.windows(4).position(|four| four == b"\r\n\r\n") else {
        return if ended || raw.len() > HEAD_BYTES { Err(bad) } else { Ok(None) };
    };
    let head = std::str::from_utf8(raw.get(..end).unwrap_or_default()).map_err(|_| bad.clone())?;
    let rest = raw.get(end + 4..).unwrap_or_default();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().splitn(3, ' ');
    let (Some("HTTP/1.1" | "HTTP/1.0"), Some(status)) = (first.next(), first.next()) else { return Err(bad) };
    let status: u16 = status.parse().map_err(|_| bad.clone())?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(|| bad.clone())?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let number: usize = value.parse().map_err(|_| bad.clone())?;
            if length.replace(number).is_some_and(|before| before != number) {
                return Err(bad);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(bad);
            }
            chunked = true;
        }
    }
    let body = match (chunked, length) {
        (true, Some(_)) => return Err(bad),
        (true, None) => match unchunk(rest, most)? {
            Some(body) => body,
            None if ended => return Err(bad),
            None => return Ok(None),
        },
        (false, _) if status == 204 => Vec::new(),
        (false, Some(length)) if length > most => return Err(bad),
        (false, Some(length)) => match rest.get(..length) {
            Some(body) => body.to_vec(),
            None if ended => return Err(bad),
            None => return Ok(None),
        },
        (false, None) if ended && rest.len() <= most => rest.to_vec(),
        (false, None) if ended => return Err(bad),
        (false, None) => return Ok(None),
    };
    Ok(Some((status, body)))
}

/// The body of a chunked answer, or `None` when its last chunk has not come.
fn unchunk(mut rest: &[u8], most: usize) -> Result<Option<Vec<u8>>, Failure> {
    let bad = Failure::NoAnswer;
    let mut body = Vec::new();
    loop {
        let Some(end) = rest.windows(2).position(|two| two == b"\r\n") else {
            return if rest.len() > 1024 { Err(bad) } else { Ok(None) };
        };
        let line = std::str::from_utf8(rest.get(..end).unwrap_or_default()).map_err(|_| bad.clone())?;
        let size = line.split(';').next().unwrap_or_default().trim();
        if size.is_empty() || !size.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(bad);
        }
        let size = usize::from_str_radix(size, 16).map_err(|_| bad.clone())?;
        rest = rest.get(end + 2..).unwrap_or_default();
        if size == 0 {
            return Ok(Some(body));
        }
        if body.len().saturating_add(size) > most {
            return Err(bad);
        }
        let (Some(piece), Some(line_end)) = (rest.get(..size), rest.get(size..size + 2)) else { return Ok(None) };
        if line_end != b"\r\n" {
            return Err(bad);
        }
        body.extend_from_slice(piece);
        rest = rest.get(size + 2..).unwrap_or_default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn si_45_an_address_is_https_and_nothing_else_but_on_this_pc() {
        for (text, shown) in [
            ("https://rmm.example.org", "https://rmm.example.org"),
            ("https://rmm.example.org/", "https://rmm.example.org"),
            ("https://rmm.example.org:8443", "https://rmm.example.org:8443"),
            ("https://rmm.example.org:443", "https://rmm.example.org"),
            ("http://localhost:4197", "http://localhost:4197"),
            ("http://127.0.0.1:4197", "http://127.0.0.1:4197"),
        ] {
            assert_eq!(Address::parse(text).map(|found| found.to_string()).as_deref(), Some(shown), "{text}");
        }
        for text in [
            "rmm.example.org",
            "http://rmm.example.org",
            "http://localhost.example.org",
            "https://",
            "https://rmm.example.org/path",
            "https://user@rmm.example.org",
            "https://rmm.example.org:0",
            "https://rmm.example.org:99999",
            "https://rmm.example.org:+443",
            "https://RMM.example.org",
            "https://rmm.example.org\r\nx: y",
            "https://[::1]",
            "ftp://rmm.example.org",
        ] {
            assert_eq!(Address::parse(text), None, "{text}");
        }
    }

    #[test]
    fn si_45_a_server_that_drips_does_not_hold_the_tool_open() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            // A byte every 50 ms, for as long as anybody listens.
            for byte in b"HTTP/1.1 200 OK\r\nx: ".iter().chain(std::iter::repeat(&b'y')) {
                if stream.write_all(&[*byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let address = Address::parse(&format!("http://127.0.0.1:{port}")).expect("an address");
        let began = Instant::now();
        let answer = post_within(Duration::from_millis(400), &address, None, "/", b"{}", 100);
        assert_eq!(answer, Err(Failure::NoAnswer));
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    }

    #[test]
    fn si_50_si_110_zero_budget_stops_before_tcp_connect() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("an address").port();
        let address = Address::parse(&format!("http://127.0.0.1:{port}")).expect("an address");
        let answer = post_within(Duration::ZERO, &address, None, "/", b"{}", 100);
        assert_eq!(answer, Err(Failure::Unreachable), "budget must govern connect setup");
        assert!(listener.accept().is_err(), "connect must not run once the exchange budget is exhausted");
    }

    #[test]
    fn si_50_si_110_connect_time_counts_against_whole_exchange_budget() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else { return };
                std::thread::sleep(Duration::from_millis(250));
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
            }
        });
        let address = Address::parse(&format!("http://127.0.0.1:{port}")).expect("an address");

        // Connect uses 250 ms of a 400 ms budget, leaving ~150 ms; server waits 250 ms -> must time out as NoAnswer.
        let began = Instant::now();
        let slow = post_with_connect(Duration::from_millis(400), &address, None, "/", b"{}", 100, |addr, ends| {
            std::thread::sleep(Duration::from_millis(250));
            connect(addr, ends)
        });
        assert_eq!(slow, Err(Failure::NoAnswer));
        assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());

        // Control: ample 2 s budget succeeds despite the 250 ms response delay.
        let ok = post_within(Duration::from_secs(2), &address, None, "/", b"{}", 100);
        assert_eq!(ok, Ok(b"ok".to_vec()));
    }

    #[test]
    fn an_answer_is_read_whole_or_not_at_all() {
        let read = |raw: &str, ended| answer_of(raw.as_bytes(), 10, ended);
        let whole = "HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabc";
        assert_eq!(read(whole, false), Ok(Some((200, b"abc".to_vec()))));
        for cut in 0..whole.len() {
            assert_eq!(read(&whole[..cut], false), Ok(None), "{cut}");
            assert_eq!(read(&whole[..cut], true), Err(Failure::NoAnswer), "{cut}");
        }
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1;x=y\r\nc\r\n0\r\n\r\n";
        assert_eq!(read(chunked, false), Ok(Some((200, b"abc".to_vec()))));
        assert_eq!(read("HTTP/1.1 204 No Content\r\n\r\n", false), Ok(Some((204, Vec::new()))));
        assert_eq!(read("HTTP/1.1 200 OK\r\n\r\nabc", true), Ok(Some((200, b"abc".to_vec()))));
        for bad in [
            "HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\nabcdefghijk",
            "HTTP/1.1 200 OK\r\ncontent-length: 1\r\ncontent-length: 2\r\n\r\nab",
            "HTTP/1.1 200 OK\r\ncontent-length: 3\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nb\r\nabcdefghijk\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n-1\r\n",
            "HTTP/2 200 OK\r\n\r\n",
            "hello\r\n\r\n",
        ] {
            assert_eq!(read(bad, true), Err(Failure::NoAnswer), "{bad}");
        }
    }
}
