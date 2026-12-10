//! A small HTTP/1.1 client for the tests: it writes exactly the bytes a test asks for, on a real socket, and
//! reads the answer to the end of the connection.
//!
//! The tests use this and not a client library because what they prove is what the server does with requests
//! no library would send: a header twice, a declared length with no body, a request that stops half-way.
//! `tests/program.rs` includes this file too, so the program is asked in the same way.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long a test waits for a whole response.
pub const PATIENCE: Duration = Duration::from_secs(20);

/// What a request sends after its headers.
#[derive(Debug, Clone)]
pub enum Payload {
    /// Nothing.
    None,
    /// A body with its length declared.
    Sized(Vec<u8>),
    /// A declared length, and no body at all.
    DeclaredOnly(u64),
    /// A body in pieces, with no length declared.
    Chunked(Vec<Vec<u8>>),
}

/// One request.
#[derive(Debug, Clone)]
pub struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    payload: Payload,
}

/// A request with no header but `host` and `connection: close`.
pub fn request(method: &str, path: &str) -> Request {
    Request { method: method.to_owned(), path: path.to_owned(), headers: Vec::new(), payload: Payload::None }
}

impl Request {
    /// Adds a header. Adding a name twice sends it twice.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Adds the proxy's mark.
    pub fn mark(self, mark: &str) -> Self {
        self.header("x-ownrmm-proxy", mark)
    }

    /// Adds the client address, as the proxy writes it.
    pub fn from(self, address: &str) -> Self {
        self.header("x-ownrmm-client-address", address)
    }

    /// Adds `Origin`.
    pub fn origin(self, origin: &str) -> Self {
        self.header("origin", origin)
    }

    /// Adds every header of another request, in its order.
    pub fn merge_headers(mut self, other: &Self) -> Self {
        self.headers.extend(other.headers.iter().cloned());
        self
    }

    /// Sets what follows the headers.
    pub fn payload(mut self, payload: Payload) -> Self {
        self.payload = payload;
        self
    }

    /// The request's bytes.
    pub fn bytes(&self) -> Vec<u8> {
        let mut head = format!("{} {} HTTP/1.1\r\nhost: test.invalid\r\nconnection: close\r\n", self.method, self.path);
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        let mut body = Vec::new();
        match &self.payload {
            Payload::None => {}
            Payload::Sized(bytes) => {
                head.push_str(&format!("content-length: {}\r\n", bytes.len()));
                body.extend_from_slice(bytes);
            }
            Payload::DeclaredOnly(length) => head.push_str(&format!("content-length: {length}\r\n")),
            Payload::Chunked(pieces) => {
                head.push_str("transfer-encoding: chunked\r\n");
                for piece in pieces {
                    body.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                    body.extend_from_slice(piece);
                    body.extend_from_slice(b"\r\n");
                }
                body.extend_from_slice(b"0\r\n\r\n");
            }
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(&body);
        bytes
    }
}

/// One response.
#[derive(Debug, Clone)]
pub struct Reply {
    /// The status code.
    pub status: u16,
    /// Every header, its name in lower case, in the order sent.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Reply {
    /// Every value sent under a header's name.
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(have, _)| have == name).map(|(_, value)| value.as_str()).collect()
    }

    /// A header's value. Panics if it was sent more than once, since no test expects that.
    pub fn header(&self, name: &str) -> Option<&str> {
        let values = self.all(name);
        assert!(values.len() <= 1, "{name} was sent {} times", values.len());
        values.first().copied()
    }

    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8(self.body.clone()).expect("a text body")
    }
}

/// Reads a response's bytes: a status line, headers, and a body that runs to the end of the connection.
pub fn parse(bytes: &[u8]) -> Reply {
    let split = bytes.windows(4).position(|window| window == b"\r\n\r\n").expect("a response head");
    let head = std::str::from_utf8(&bytes[..split]).expect("a text head");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("a status line");
    let mut words = status_line.split(' ');
    assert_eq!(words.next(), Some("HTTP/1.1"), "{status_line}");
    let status = words.next().expect("a status").parse().expect("a number");
    let headers = lines
        .map(|line| {
            let (name, value) = line.split_once(':').expect("a header line");
            (name.to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    Reply { status, headers, body: bytes[split + 4..].to_vec() }
}

/// Sends bytes on a new connection and reads everything the server sends until it closes.
pub async fn exchange(address: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let exchange = async {
        let mut stream = TcpStream::connect(address).await.expect("a connection");
        // A server that answers before it has read everything may close while the request is still being
        // written, and reset the connection as it does; what arrived before that is the answer.
        let _ = stream.write_all(bytes).await;
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer).await;
        answer
    };
    tokio::time::timeout(PATIENCE, exchange).await.expect("the server answers in time")
}

/// Sends one request on a new connection and reads its response.
pub async fn send(address: SocketAddr, request: &Request) -> Reply {
    parse(&exchange(address, &request.bytes()).await)
}
