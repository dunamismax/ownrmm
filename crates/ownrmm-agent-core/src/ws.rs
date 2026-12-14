//! Minimal, bounded RFC 6455 WebSocket client (`PR-9`, `PR-42`, `PR-43`, `PR-64`, `PR-118`, `PR-126`,
//! `PR-127`).
//!
//! No extensions are negotiated (`PR-126`), binary frames are protocol errors (`PR-9`), incoming message size
//! limits are enforced before reading each fragment, and deadline-aware reads (`recv_until`) enforce one
//! wall-time deadline across slow fragments, interleaved `Ping`/`Pong` frames, and `EINTR`.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use sha1::{Digest, Sha1};

use crate::clock::{RandomError, RandomSource};

/// RFC 6455 §1.3 WebSocket handshake GUID.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum fragments permitted in a single fragmented text message (prevents zero-byte continuation floods).
const MAX_FRAGMENTS_PER_MESSAGE: usize = 1024;

/// Maximum payload length of an RFC 6455 control frame.
const MAX_CONTROL_PAYLOAD: usize = 125;

/// Standard Base64 alphabet (RFC 4648 §4, with `=` padding) for RFC 6455 `Sec-WebSocket-Key` / `Accept`.
const STD_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A `Read + Write` stream whose socket I/O deadlines can be updated before each operation (`PR-127`, `PR-62`).
pub trait DeadlineIo: Read + Write {
    /// Sets both read and write deadlines on the underlying socket (`None` clears them).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if updating socket timeouts fails.
    fn set_io_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl DeadlineIo for TcpStream {
    fn set_io_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)?;
        self.set_write_timeout(timeout)
    }
}

/// Encodes `bytes` using standard Base64 with `=` padding (RFC 4648 §4).
#[must_use]
pub(crate) fn std_b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let s0 = b0 >> 2;
        let s1 = ((b0 & 0x03) << 4) | (b1 >> 4);
        let s2 = ((b1 & 0x0f) << 2) | (b2 >> 6);
        let s3 = b2 & 0x3f;
        out.push(char::from(STD_B64[usize::from(s0)]));
        out.push(char::from(STD_B64[usize::from(s1)]));
        if chunk.len() > 1 {
            out.push(char::from(STD_B64[usize::from(s2)]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(STD_B64[usize::from(s3)]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Generates a fresh RFC 6455 `Sec-WebSocket-Key` (16 random bytes, standard Base64).
///
/// # Errors
///
/// Returns [`RandomError`] if the random source fails.
pub(crate) fn make_client_key(rng: &dyn RandomSource) -> Result<String, RandomError> {
    let mut nonce = [0u8; 16];
    rng.fill_bytes(&mut nonce)?;
    Ok(std_b64_encode(&nonce))
}

/// Computes the expected RFC 6455 `Sec-WebSocket-Accept` value for `client_key`.
#[must_use]
pub fn compute_accept_key(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    let digest: [u8; 20] = hasher.finalize().into();
    std_b64_encode(&digest)
}

/// Whether `code` is a valid wire close status code per RFC 6455 §7.4.1.
#[must_use]
pub const fn is_valid_wire_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// A message returned by [`WsStream::recv`] or [`WsStream::recv_until`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    /// Complete UTF-8 text message (a single protocol frame, `PR-9`).
    Text(Vec<u8>),
    /// Peer sent a WebSocket Close frame (`PR-118`).
    Closed {
        /// Optional close code (`1000`–`4999`, validated per RFC 6455 §7.4.1).
        code: Option<u16>,
        /// Close reason text (UTF-8, at most 123 bytes).
        reason: String,
    },
}

/// Failure on a WebSocket connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsError {
    /// Outgoing or incoming frame exceeded the active byte limit (`PR-43`, `PR-126`, `4413`).
    MessageTooLarge,
    /// Peer sent a WebSocket binary frame, which is a protocol error in v1 (`PR-9`, `4400`).
    BinaryNotAllowed,
    /// Peer violated RFC 6455 framing (reserved bits set, server-masked frame, non-minimal length,
    /// invalid close code, invalid continuation, etc.).
    ProtocolError,
    /// Text frame or close reason was not valid UTF-8.
    InvalidUtf8,
    /// Random source failed while generating a client masking key.
    Random,
    /// Underlying read or write exceeded its deadline (`PR-127`, `PR-131`, `PR-62`).
    Timeout,
    /// Connection ended before a complete frame or close frame arrived.
    UnexpectedEof,
    /// Underlying I/O error.
    Io(io::ErrorKind),
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MessageTooLarge => "WebSocket message exceeded size limit",
            Self::BinaryNotAllowed => "WebSocket binary frames are not permitted in protocol v1",
            Self::ProtocolError => "WebSocket protocol framing error",
            Self::InvalidUtf8 => "WebSocket text payload was not valid UTF-8",
            Self::Random => "failed to draw WebSocket masking key",
            Self::Timeout => "WebSocket I/O timed out",
            Self::UnexpectedEof => "WebSocket connection closed unexpectedly",
            Self::Io(_) => "WebSocket I/O error",
        })
    }
}

impl std::error::Error for WsError {}

impl From<RandomError> for WsError {
    fn from(_: RandomError) -> Self {
        Self::Random
    }
}

fn map_io_error(err: &io::Error) -> WsError {
    match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => WsError::Timeout,
        io::ErrorKind::UnexpectedEof => WsError::UnexpectedEof,
        kind => WsError::Io(kind),
    }
}

/// Client-side RFC 6455 WebSocket stream over any [`DeadlineIo`] transport.
#[derive(Debug)]
pub struct WsStream<S> {
    stream: S,
    leftover: Vec<u8>,
    leftover_pos: usize,
    max_recv_bytes: usize,
    max_send_bytes: usize,
    close_sent: bool,
}

impl<S> WsStream<S> {
    /// Wraps `stream` with any bytes already read after the HTTP `101` header terminator.
    #[must_use]
    pub fn new(stream: S, leftover: Vec<u8>, max_recv_bytes: usize, max_send_bytes: usize) -> Self {
        Self { stream, leftover, leftover_pos: 0, max_recv_bytes, max_send_bytes, close_sent: false }
    }

    /// Updates the maximum incoming and outgoing message sizes (for example, raising them from
    /// `HANDSHAKE_FRAME_BYTES` to `EffectiveLimits` after `welcome`, `PR-43`, `PR-140`).
    pub fn set_limits(&mut self, max_recv_bytes: usize, max_send_bytes: usize) {
        self.max_recv_bytes = max_recv_bytes;
        self.max_send_bytes = max_send_bytes;
    }

    /// Returns a shared reference to the underlying stream.
    #[must_use]
    pub const fn stream(&self) -> &S {
        &self.stream
    }

    /// Returns a mutable reference to the underlying stream (for adjusting socket deadlines).
    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }
}

impl<S: DeadlineIo> WsStream<S> {
    /// Sends one UTF-8 text message as a masked client frame (`PR-9`).
    ///
    /// # Errors
    ///
    /// Returns [`WsError::MessageTooLarge`], [`WsError::InvalidUtf8`], or a transport error.
    pub fn send_text(&mut self, text: &[u8], rng: &dyn RandomSource) -> Result<(), WsError> {
        self.send_text_until(text, None, rng)
    }

    /// Sends one UTF-8 text message bounded by an optional absolute `deadline` (`PR-9`, `PR-127`).
    ///
    /// # Errors
    ///
    /// Returns [`WsError::MessageTooLarge`], [`WsError::InvalidUtf8`], [`WsError::Timeout`], or a
    /// transport error.
    pub fn send_text_until(
        &mut self,
        text: &[u8],
        deadline: Option<Instant>,
        rng: &dyn RandomSource,
    ) -> Result<(), WsError> {
        if text.len() > self.max_send_bytes {
            return Err(WsError::MessageTooLarge);
        }
        if std::str::from_utf8(text).is_err() {
            return Err(WsError::InvalidUtf8);
        }
        self.write_frame_until(0x1, text, deadline, rng)
    }

    /// Sends a WebSocket Ping control frame (`PR-64`).
    ///
    /// # Errors
    ///
    /// Returns [`WsError::MessageTooLarge`] if `payload.len() > 125`, or a transport error.
    pub fn send_ping(&mut self, payload: &[u8], rng: &dyn RandomSource) -> Result<(), WsError> {
        if payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(WsError::MessageTooLarge);
        }
        self.write_frame_until(0x9, payload, None, rng)
    }

    /// Sends a WebSocket Pong control frame (`PR-64`), bounded by an optional `deadline`.
    ///
    /// # Errors
    ///
    /// Returns [`WsError::MessageTooLarge`] if `payload.len() > 125`, [`WsError::Timeout`], or a
    /// transport error.
    pub fn send_pong_until(
        &mut self,
        payload: &[u8],
        deadline: Option<Instant>,
        rng: &dyn RandomSource,
    ) -> Result<(), WsError> {
        if payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(WsError::MessageTooLarge);
        }
        self.write_frame_until(0xA, payload, deadline, rng)
    }

    /// Sends a WebSocket Close control frame (`PR-118`, `PR-119`).
    ///
    /// # Errors
    ///
    /// Returns [`WsError::MessageTooLarge`] if `2 + reason.len() > 125`, or a transport error.
    pub fn send_close(&mut self, code: u16, reason: &str, rng: &dyn RandomSource) -> Result<(), WsError> {
        self.send_close_until(code, reason, None, rng)
    }

    fn send_close_until(
        &mut self,
        code: u16,
        reason: &str,
        deadline: Option<Instant>,
        rng: &dyn RandomSource,
    ) -> Result<(), WsError> {
        let total = 2usize.saturating_add(reason.len());
        if total > MAX_CONTROL_PAYLOAD {
            return Err(WsError::MessageTooLarge);
        }
        let mut payload = Vec::with_capacity(total);
        payload.extend_from_slice(&code.to_be_bytes());
        payload.extend_from_slice(reason.as_bytes());
        self.close_sent = true;
        self.write_frame_until(0x8, &payload, deadline, rng)
    }

    /// Reads the next complete text message or close frame without an overall deadline.
    ///
    /// # Errors
    ///
    /// Returns [`WsError`] on protocol violation, oversized frame, invalid UTF-8, timeout, or I/O error.
    pub fn recv(&mut self, rng: &dyn RandomSource) -> Result<WsMessage, WsError> {
        self.recv_until(None, rng)
    }

    /// Reads the next complete text message or close frame under one absolute wall-time `deadline`
    /// (`PR-127`, `PR-62`, `PR-64`, `PR-126`).
    ///
    /// Incoming WebSocket Pings are answered immediately with Pongs (`PR-64`) without resetting `deadline`,
    /// so neither slow fragment drips nor continuous Ping/Pong floods can hold the agent past `deadline`.
    /// Message size limits are enforced before reading each fragment (`PR-126`).
    ///
    /// # Errors
    ///
    /// Returns [`WsError`] on protocol violation, oversized frame, invalid UTF-8, deadline expiry, or I/O
    /// error.
    pub fn recv_until(&mut self, deadline: Option<Instant>, rng: &dyn RandomSource) -> Result<WsMessage, WsError> {
        let mut in_fragment = false;
        let mut fragments = 0usize;
        let mut assembled = Vec::new();

        loop {
            let mut header = [0u8; 2];
            self.read_exact_until(&mut header, deadline)?;
            let fin = (header[0] & 0x80) != 0;
            let rsv = header[0] & 0x70;
            let opcode = header[0] & 0x0f;
            let masked = (header[1] & 0x80) != 0;
            let len7 = header[1] & 0x7f;

            // PR-126: no WebSocket extensions; RSV bits must be 0.
            // RFC 6455 §5.1: server-to-client frames must NOT be masked.
            if rsv != 0 || masked {
                let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                return Err(WsError::ProtocolError);
            }

            let payload_len = match len7 {
                0..=125 => usize::from(len7),
                126 => {
                    let mut ext = [0u8; 2];
                    self.read_exact_until(&mut ext, deadline)?;
                    let len = usize::from(u16::from_be_bytes(ext));
                    // RFC 6455 §5.2: payload length MUST use minimal encoding.
                    if len < 126 {
                        let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                        return Err(WsError::ProtocolError);
                    }
                    len
                }
                127 => {
                    let mut ext = [0u8; 8];
                    self.read_exact_until(&mut ext, deadline)?;
                    let raw = u64::from_be_bytes(ext);
                    if (raw & (1u64 << 63)) != 0 || raw <= u64::from(u16::MAX) {
                        let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                        return Err(WsError::ProtocolError);
                    }
                    usize::try_from(raw).map_err(|_| {
                        let _ = self.send_close_until(4413, "too large", deadline, rng);
                        WsError::MessageTooLarge
                    })?
                }
                _ => unreachable!("len7 is masked to 7 bits"),
            };

            // Control frames (opcodes 8..=15) may be interleaved between fragments, must not be fragmented,
            // and must carry at most 125 bytes.
            if opcode >= 0x8 {
                if !fin || payload_len > MAX_CONTROL_PAYLOAD {
                    let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                    return Err(WsError::ProtocolError);
                }
                let mut payload = vec![0u8; payload_len];
                if payload_len > 0 {
                    self.read_exact_until(&mut payload, deadline)?;
                }
                match opcode {
                    0x9 => {
                        // PR-64: answer Ping with Pong carrying identical payload; does not reset deadline.
                        self.send_pong_until(&payload, deadline, rng)?;
                        continue;
                    }
                    0xA => {
                        // Unsolicited or solicited Pong; ignore without resetting deadline.
                        continue;
                    }
                    0x8 => {
                        if payload.len() == 1 {
                            let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                            return Err(WsError::ProtocolError);
                        }
                        let (code, reason) = if let Some((code_bytes, rest)) = payload.split_at_checked(2) {
                            let code = u16::from_be_bytes([code_bytes[0], code_bytes[1]]);
                            if !is_valid_wire_close_code(code) {
                                let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                                return Err(WsError::ProtocolError);
                            }
                            let Ok(reason_str) = std::str::from_utf8(rest) else {
                                let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                                return Err(WsError::InvalidUtf8);
                            };
                            (Some(code), reason_str.to_owned())
                        } else {
                            (None, String::new())
                        };
                        if !self.close_sent {
                            if let Some(c) = code {
                                let _ = self.send_close_until(c, "", deadline, rng);
                            } else {
                                self.close_sent = true;
                                let _ = self.write_frame_until(0x8, &[], deadline, rng);
                            }
                        }
                        return Ok(WsMessage::Closed { code, reason });
                    }
                    _ => {
                        let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                        return Err(WsError::ProtocolError);
                    }
                }
            }

            // Data frames (opcodes 0..=7).
            match opcode {
                0x2 => {
                    // PR-9: binary message is a protocol error in v1.
                    let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                    return Err(WsError::BinaryNotAllowed);
                }
                0x1 => {
                    if in_fragment {
                        let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                        return Err(WsError::ProtocolError);
                    }
                    in_fragment = !fin;
                }
                0x0 => {
                    if !in_fragment {
                        let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                        return Err(WsError::ProtocolError);
                    }
                    in_fragment = !fin;
                }
                _ => {
                    let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                    return Err(WsError::ProtocolError);
                }
            }

            fragments = fragments.saturating_add(1);
            if fragments > MAX_FRAGMENTS_PER_MESSAGE {
                let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                return Err(WsError::ProtocolError);
            }

            // PR-126: enforce message size limit BEFORE buffering this fragment.
            let new_len = assembled.len().checked_add(payload_len);
            if new_len.is_none_or(|n| n > self.max_recv_bytes) {
                let _ = self.send_close_until(4413, "too large", deadline, rng);
                return Err(WsError::MessageTooLarge);
            }

            let start = assembled.len();
            assembled.resize(start + payload_len, 0);
            if payload_len > 0 {
                self.read_exact_until(&mut assembled[start..], deadline)?;
            }

            if fin {
                if std::str::from_utf8(&assembled).is_err() {
                    let _ = self.send_close_until(4400, "protocol error", deadline, rng);
                    return Err(WsError::InvalidUtf8);
                }
                return Ok(WsMessage::Text(assembled));
            }
        }
    }

    fn apply_deadline(&self, deadline: Option<Instant>) -> Result<(), WsError> {
        if let Some(d) = deadline {
            let remaining = d.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(WsError::Timeout);
            }
            self.stream.set_io_timeout(Some(remaining)).map_err(|e| map_io_error(&e))?;
        }
        Ok(())
    }

    fn write_frame_until(
        &mut self,
        opcode: u8,
        payload: &[u8],
        deadline: Option<Instant>,
        rng: &dyn RandomSource,
    ) -> Result<(), WsError> {
        let mut mask = [0u8; 4];
        rng.fill_bytes(&mut mask)?;

        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0f)); // FIN = 1, RSV = 0
        if payload.len() <= 125 {
            #[expect(clippy::cast_possible_truncation, reason = "payload.len() <= 125 fits in u8")]
            frame.push(0x80 | (payload.len() as u8));
        } else if let Ok(len16) = u16::try_from(payload.len()) {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&len16.to_be_bytes());
        } else {
            let len64 = u64::try_from(payload.len()).map_err(|_| WsError::MessageTooLarge)?;
            frame.push(0x80 | 127);
            frame.extend_from_slice(&len64.to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (idx, &byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[idx & 3]);
        }

        let mut written = 0usize;
        while written < frame.len() {
            self.apply_deadline(deadline)?;
            match self.stream.write(&frame[written..]) {
                Ok(0) => return Err(WsError::UnexpectedEof),
                Ok(n) => written += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(map_io_error(&err)),
            }
        }
        loop {
            self.apply_deadline(deadline)?;
            match self.stream.flush() {
                Ok(()) => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(map_io_error(&err)),
            }
        }
        Ok(())
    }

    fn read_exact_until(&mut self, mut dst: &mut [u8], deadline: Option<Instant>) -> Result<(), WsError> {
        if self.leftover_pos < self.leftover.len() {
            let avail = &self.leftover[self.leftover_pos..];
            let take = avail.len().min(dst.len());
            dst[..take].copy_from_slice(&avail[..take]);
            self.leftover_pos += take;
            if self.leftover_pos == self.leftover.len() {
                self.leftover.clear();
                self.leftover_pos = 0;
            }
            dst = &mut dst[take..];
        }
        while !dst.is_empty() {
            self.apply_deadline(deadline)?;
            match self.stream.read(dst) {
                Ok(0) => return Err(WsError::UnexpectedEof),
                Ok(n) => dst = &mut dst[n..],
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(map_io_error(&err)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6455 §1.3 worked example for `Sec-WebSocket-Accept`.
    #[test]
    fn rfc_6455_accept_key_vector() {
        assert_eq!(compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn rfc_6455_close_code_validation() {
        for valid in [1000, 1001, 1002, 1003, 1007, 1012, 3000, 4400, 4401, 4403, 4429, 4999] {
            assert!(is_valid_wire_close_code(valid), "{valid} should be valid");
        }
        for invalid in [0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, u16::MAX] {
            assert!(!is_valid_wire_close_code(invalid), "{invalid} should be invalid");
        }
    }
}
