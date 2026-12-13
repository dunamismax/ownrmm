//! A small HTTP/1.1 client for the tests: it writes exactly the bytes a test asks for, on a real socket, and
//! reads the answer to the end of the connection.
//!
//! The tests use this and not a client library because what they prove is what the server does with requests
//! no library would send: a header twice, a declared length with no body, a request that stops half-way.
//! `tests/program.rs` includes this file too, so the program is asked in the same way.
//!
//! **The transport's time.** One header of every response is not written by the server's code: hyper adds
//! `Date` from the system clock as it writes the response, and nothing in the server sets it or can. Two
//! answers that the server means to be the same therefore differ in that one value whenever a second ends
//! between them, and a test that compares them "byte for byte" fails or passes by the clock. The client
//! takes that header over, and only that one. [`send`] notes the seconds between which a request went out
//! and its answer came back. [`Reply::stamped`] then checks that the answer carries exactly one `Date`, in
//! the one form HTTP writes, naming a second inside that span, and puts the fixture's own time,
//! [`FIXTURE_DATE`], in its place. Every other header, the order of them all, the status and the body stay
//! as the server sent them, so [`same_answer`] is still a comparison of bytes.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// The seconds of the system clock between which a request was sent and its answer had arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// The second in which the client began to connect.
    pub from: u64,
    /// The second in which the client had read the whole answer.
    pub to: u64,
}

/// One response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The status code.
    pub status: u16,
    /// Every header, its name in lower case, in the order sent.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// When it was asked for and answered, if this client did the asking. [`parse`] alone knows no time.
    pub window: Option<Window>,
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

    /// The second the transport says it wrote this response in.
    ///
    /// # Errors
    ///
    /// Says what is wrong when the response does not carry exactly one `Date`, when its value is not the one
    /// form HTTP writes, when this client did not time the exchange, or when the second it names is outside
    /// the exchange: before the request was sent, or after its answer had arrived.
    pub fn date(&self) -> Result<u64, String> {
        let [value] = self.all("date")[..] else {
            return Err(format!("date was sent {} times", self.all("date").len()));
        };
        let seconds = parse_http_date(value)?;
        let window = self.window.ok_or("the exchange was not timed, so its date cannot be checked")?;
        if seconds < window.from || seconds > window.to {
            return Err(format!("date {value:?} is outside the exchange, {} to {}", window.from, window.to));
        }
        Ok(seconds)
    }

    /// This response as the transport would have written it at [`FIXTURE_DATE`]: its `Date` checked as
    /// [`Reply::date`] checks it and then replaced, in place, and nothing else touched.
    ///
    /// # Errors
    ///
    /// Whatever [`Reply::date`] refuses.
    pub fn stamped(&self) -> Result<Self, String> {
        self.date()?;
        let mut stamped = self.clone();
        for (name, value) in &mut stamped.headers {
            if name == "date" {
                *value = http_date(FIXTURE_DATE);
            }
        }
        stamped.window = None;
        Ok(stamped)
    }
}

/// The time the fixture gives every response it compares: the example in RFC 9110, section 5.6.7.
pub const FIXTURE_DATE: u64 = 784_111_777;

/// Whether two responses are the same answer: the same status, the same headers with the same values in
/// the same order, and the same body, byte for byte, once each has been [`Reply::stamped`].
///
/// # Errors
///
/// The first difference, or what [`Reply::stamped`] refused in either.
pub fn same_answer(one: &Reply, other: &Reply) -> Result<(), String> {
    let (one, other) = (one.stamped()?, other.stamped()?);
    if one.status != other.status {
        return Err(format!("status {} against {}", one.status, other.status));
    }
    if one.headers != other.headers {
        return Err(format!("headers {:?} against {:?}", one.headers, other.headers));
    }
    if one.body != other.body {
        return Err(format!("body {:?} against {:?}", one.text(), other.text()));
    }
    Ok(())
}

const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAY: u64 = 86_400;
/// The days from 1 March of year 0 to 1 January 1970, in the calendar every year of which begins in March:
/// there a leap day is a year's last day, and no month's length depends on the year.
const EPOCH_DAYS: u64 = 719_468;
/// The days in 400 years.
const ERA_DAYS: u64 = 146_097;

/// A time as HTTP writes it (RFC 9110, section 5.6.7, IMF-fixdate): `Sun, 06 Nov 1994 08:49:37 GMT`.
/// `seconds` are since 1970, and are before the year 10000.
pub fn http_date(seconds: u64) -> String {
    let (days, rest) = (seconds / DAY, seconds % DAY);
    let (era, day_of_era) = ((days + EPOCH_DAYS) / ERA_DAYS, (days + EPOCH_DAYS) % ERA_DAYS);
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Months counted from March.
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let year = era * 400 + year_of_era + u64::from(month >= 10);
    format!(
        "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[usize::try_from(days % 7).expect("under seven")],
        MONTHS[usize::try_from((month + 2) % 12).expect("under twelve")],
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// Reads a time HTTP wrote, in seconds since 1970, and accepts one form only: the value must be, byte for
/// byte, what [`http_date`] writes for the time it names. A wrong weekday, a day its month does not have,
/// another zone's name, a missing zero and the two obsolete forms are all refused by that one rule.
///
/// # Errors
///
/// The value, when it is not that form.
pub fn parse_http_date(value: &str) -> Result<u64, String> {
    let refused = || format!("{value:?} is not a date as HTTP writes one");
    if value.len() != 29 || !value.is_ascii() {
        return Err(refused());
    }
    let number = |from: usize, to: usize| value[from..to].parse::<u64>().map_err(|_| refused());
    let (day, year) = (number(5, 7)?, number(12, 16)?);
    let (hour, minute, second) = (number(17, 19)?, number(20, 22)?, number(23, 25)?);
    let named = MONTHS.iter().position(|month| *month == &value[8..11]).ok_or_else(refused)?;
    if !(1..=31).contains(&day) || !(1970..=9999).contains(&year) || hour > 23 || minute > 59 || second > 59 {
        return Err(refused());
    }
    // Months counted from March, in a year that began in March.
    let month = (u64::try_from(named).map_err(|_| refused())? + 10) % 12;
    let year = year - u64::from(month >= 10);
    let (era, year_of_era) = (year / 400, year % 400);
    let day_of_era = 365 * year_of_era + year_of_era / 4 - year_of_era / 100 + (153 * month + 2) / 5 + day - 1;
    let days = (era * ERA_DAYS + day_of_era).checked_sub(EPOCH_DAYS).ok_or_else(refused)?;
    let seconds = days * DAY + hour * 3_600 + minute * 60 + second;
    if http_date(seconds) == value { Ok(seconds) } else { Err(refused()) }
}

/// The system clock's second: what the transport's `Date` is read from.
pub fn clock_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("a clock set after 1970").as_secs()
}

/// Waits until the system clock shows a second after `after`, and returns the second it shows then. A
/// response sent after this returns cannot carry the `Date` of one that was answered in `after`.
pub async fn second_after(after: u64) -> u64 {
    let waited = async {
        loop {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("a clock set after 1970");
            if now.as_secs() > after {
                return now.as_secs();
            }
            // To the end of this second, and a little into the next. The clock is asked again: it may be set
            // while the test waits, and a sleep measures another clock.
            let left = Duration::from_secs(1).saturating_sub(Duration::from_nanos(u64::from(now.subsec_nanos())));
            tokio::time::sleep(left + Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(PATIENCE, waited).await.expect("the clock reaches the next second")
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
    Reply { status, headers, body: bytes[split + 4..].to_vec(), window: None }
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

/// Sends one request on a new connection and reads its response, noting the seconds it took place in.
pub async fn send(address: SocketAddr, request: &Request) -> Reply {
    let from = clock_seconds();
    let answer = exchange(address, &request.bytes()).await;
    Reply { window: Some(Window { from, to: clock_seconds() }), ..parse(&answer) }
}

/// Requests the server has all but the last byte of, each on a connection of its own.
#[derive(Debug)]
pub struct Held {
    /// Each connection, the byte it has not been sent, and the second in which it was opened.
    open: Vec<(TcpStream, u8, u64)>,
}

/// Sends several requests, each on a connection of its own, all but the last byte of each. The server can
/// finish none of them, so when this returns it holds them all. A request must have a body the server
/// reads to the end, or its last byte is not one the server waits for.
pub async fn hold(address: SocketAddr, requests: &[Request]) -> Held {
    let held = async {
        let mut open = Vec::new();
        for request in requests {
            let bytes = request.bytes();
            let (last, first) = bytes.split_last().expect("a request has bytes");
            let from = clock_seconds();
            let mut stream = TcpStream::connect(address).await.expect("a connection");
            stream.write_all(first).await.expect("the request is written");
            open.push((stream, *last, from));
        }
        Held { open }
    };
    tokio::time::timeout(PATIENCE, held).await.expect("the server accepts in time")
}

impl Held {
    /// Sends every request its last byte, so that the server is answering all of them at once, and reads
    /// their responses, in the order the requests were given.
    pub async fn release(mut self) -> Vec<Reply> {
        let released = async {
            for (stream, last, _) in &mut self.open {
                stream.write_all(&[*last]).await.expect("the last byte is written");
            }
            let mut replies = Vec::new();
            for (mut stream, _, from) in self.open {
                let mut answer = Vec::new();
                // As in `exchange`: what arrived before the server closed is the answer.
                let _ = stream.read_to_end(&mut answer).await;
                replies.push(Reply { window: Some(Window { from, to: clock_seconds() }), ..parse(&answer) });
            }
            replies
        };
        tokio::time::timeout(PATIENCE, released).await.expect("the server answers in time")
    }
}
