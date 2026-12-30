//! Minimal, bounded async RFC 6455 server WebSocket codec (`PR-9`, `PR-42`, `PR-43`, `PR-64`, `PR-118`,
//! `PR-119`, `PR-126`, `PR-127`).
//!
//! Server-to-client frames are unmasked and client-to-server frames must be masked (RFC 6455 §5.1). No
//! WebSocket extensions are negotiated (`PR-126`), binary frames are protocol errors (`PR-9`), and incoming
//! message size limits are enforced **before** buffering each fragment (`PR-126`).
//!
//! [`ServerWs::recv`] holds all partial frame state inside the struct and never writes to the stream, so it
//! is cancellation-safe across `tokio::select!` arms.

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// RFC 6455 §1.3 WebSocket handshake GUID.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum fragments permitted in a single fragmented text message (prevents zero-byte continuation floods).
const MAX_FRAGMENTS_PER_MESSAGE: usize = 1024;

/// Maximum payload length of an RFC 6455 control frame.
const MAX_CONTROL_PAYLOAD: usize = 125;

/// Initial pre-auth read buffer size: keeps unauthenticated per-connection memory strictly within protocol
/// §16's 16 KiB bound (`1 KiB` initial read buffer, growing to `4 KiB` only after authentication; `SR-002`).
const INITIAL_READ_BUF_BYTES: usize = 1024;

/// Post-auth read buffer size once the connection is established and limits are raised.
const ESTABLISHED_READ_BUF_BYTES: usize = 4096;

/// Standard Base64 alphabet (RFC 4648 §4, with `=` padding) for RFC 6455 `Sec-WebSocket-Key` / `Accept`.
const STD_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn std_b64_encode(bytes: &[u8]) -> String {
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

fn std_b64_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Validates that `key` is a canonical standard Base64 encoding of a 16-byte `Sec-WebSocket-Key`
/// (RFC 6455 §4.1: 24 bytes ending in `==` with zero unused trailing bits).
#[must_use]
pub fn validate_client_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() != 24 || bytes[22] != b'=' || bytes[23] != b'=' {
        return false;
    }
    let Some(last_digit) = std_b64_digit(bytes[21]) else {
        return false;
    };
    // 16 bytes = 128 bits; 22 base64 chars carry 132 bits, so the trailing 4 bits must be 0.
    if (last_digit & 0x0f) != 0 {
        return false;
    }
    bytes[..21].iter().all(|&b| std_b64_digit(b).is_some())
}

/// Computes RFC 6455 §1.3 `Sec-WebSocket-Accept` for a validated `client_key`.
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

/// An event returned by [`ServerWs::recv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsEvent {
    /// Complete UTF-8 text message (one protocol frame, `PR-9`).
    Text(Vec<u8>),
    /// Incoming WebSocket Ping control frame (`PR-64`).
    Ping(Vec<u8>),
    /// Incoming WebSocket Pong control frame (`PR-64`, `PR-51`).
    Pong(Vec<u8>),
    /// Peer sent a WebSocket Close frame (`PR-118`).
    Closed {
        /// Optional validated close code.
        code: Option<u16>,
        /// UTF-8 close reason text.
        reason: String,
    },
}

/// Result of a non-blocking check for unexpected early frames before `challenge` or `welcome` (`PR-127`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlyFrame {
    /// No unexpected frames are buffered or immediately readable.
    None,
    /// Peer sent an early non-control frame (or malformed/reserved framing) out of place.
    UnexpectedData,
    /// Peer closed the connection or sent a Close frame.
    Eof,
}

/// Failure on a server-side WebSocket stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsError {
    /// Outgoing or incoming frame exceeded the active byte limit (`PR-43`, `PR-126`, `4413`).
    MessageTooLarge,
    /// Peer sent a WebSocket binary frame, which is a protocol error in v1 (`PR-9`, `4400`).
    BinaryNotAllowed,
    /// Peer violated RFC 6455 framing (unmasked client frame, reserved bits, non-minimal length,
    /// invalid close code, invalid continuation, excessive fragment count, etc., `4400`).
    ProtocolError,
    /// Text frame or close reason was not valid UTF-8 (`4400`).
    InvalidUtf8,
    /// Write operation timed out on a stalled socket.
    WriteTimeout,
    /// Peer closed the connection before a complete frame or close frame arrived.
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
            Self::WriteTimeout => "WebSocket write timed out",
            Self::UnexpectedEof => "WebSocket connection closed unexpectedly",
            Self::Io(_) => "WebSocket I/O error",
        })
    }
}

impl std::error::Error for WsError {}

#[derive(Debug)]
enum FramePhase {
    Header { buf: [u8; 2], read: usize },
    ExtLen { fin: bool, opcode: u8, buf: [u8; 8], need: usize, read: usize },
    MaskKey { fin: bool, opcode: u8, payload_len: usize, buf: [u8; 4], read: usize },
    ControlPayload { opcode: u8, mask: [u8; 4], payload: Vec<u8>, need: usize, read: usize },
    DataPayload { fin: bool, mask: [u8; 4], start: usize, need: usize, read: usize },
}

impl Default for FramePhase {
    fn default() -> Self {
        Self::Header { buf: [0u8; 2], read: 0 }
    }
}

#[derive(Debug, Default)]
struct RecvState {
    max_recv_bytes: usize,
    reject_client_data: bool,
    in_fragment: bool,
    fragments: usize,
    assembled: Vec<u8>,
    phase: FramePhase,
}

impl RecvState {
    fn new(max_recv_bytes: usize) -> Self {
        Self { max_recv_bytes, ..Self::default() }
    }

    fn reset_all(&mut self) {
        self.in_fragment = false;
        self.fragments = 0;
        self.assembled = Vec::new();
        self.phase = FramePhase::default();
    }

    /// Validates opcode, fragmentation, and size limits **before** allocating payload memory (`PR-126`).
    fn begin_mask_phase(&mut self, fin: bool, opcode: u8, payload_len: usize) -> Result<(), WsError> {
        if opcode >= 0x8 {
            if !fin || payload_len > MAX_CONTROL_PAYLOAD || !matches!(opcode, 0x8..=0xA) {
                self.reset_all();
                return Err(WsError::ProtocolError);
            }
            self.phase = FramePhase::MaskKey { fin, opcode, payload_len, buf: [0u8; 4], read: 0 };
            return Ok(());
        }

        match opcode {
            0x2 => {
                self.reset_all();
                // MT-112: on read-only operator streams, oversized client frames (> max_recv_bytes)
                // report MessageTooLarge (4413) even when binary; agent channel keeps PR-9 BinaryNotAllowed.
                if self.reject_client_data && payload_len > self.max_recv_bytes {
                    return Err(WsError::MessageTooLarge);
                }
                // PR-9: binary frame is a protocol error in v1.
                return Err(WsError::BinaryNotAllowed);
            }
            0x1 => {
                if self.in_fragment {
                    self.reset_all();
                    return Err(WsError::ProtocolError);
                }
                self.in_fragment = !fin;
            }
            0x0 => {
                if !self.in_fragment {
                    self.reset_all();
                    return Err(WsError::ProtocolError);
                }
                self.in_fragment = !fin;
            }
            _ => {
                self.reset_all();
                return Err(WsError::ProtocolError);
            }
        }

        self.fragments = self.fragments.saturating_add(1);
        if self.fragments > MAX_FRAGMENTS_PER_MESSAGE {
            self.reset_all();
            return Err(WsError::ProtocolError);
        }

        // PR-126: enforce message size limit BEFORE buffering this fragment.
        if self.assembled.len().checked_add(payload_len).is_none_or(|n| n > self.max_recv_bytes) {
            self.reset_all();
            return Err(WsError::MessageTooLarge);
        }

        // MT-112: on a strictly read-only stream, reject any client data frame (including `FIN=0`
        // fragments) immediately on its header rather than waiting for continuations.
        if self.reject_client_data {
            self.reset_all();
            return Err(WsError::ProtocolError);
        }

        self.phase = FramePhase::MaskKey { fin, opcode, payload_len, buf: [0u8; 4], read: 0 };
        Ok(())
    }

    fn begin_payload_phase(&mut self, fin: bool, opcode: u8, payload_len: usize, mask: [u8; 4]) {
        if opcode >= 0x8 {
            self.phase = FramePhase::ControlPayload { opcode, mask, payload: Vec::new(), need: payload_len, read: 0 };
            return;
        }
        // SR-002 / TM-11: grow `assembled` lazily as payload bytes actually arrive instead of allocating
        // `payload_len` bytes upfront on a 6-byte frame header.
        let start = self.assembled.len();
        self.phase = FramePhase::DataPayload { fin, mask, start, need: payload_len, read: 0 };
    }
}

struct WsIo<S> {
    stream: S,
    read_buf: Box<[u8]>,
    read_pos: usize,
    read_len: usize,
    max_send_bytes: usize,
    close_sent: bool,
    /// The peer's Close frame has been read, so nothing more can come from it.
    close_received: bool,
    /// A framing error was read, so the bytes after it can no longer be told apart into frames.
    framing_lost: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsIo<S> {
    fn has_buffered(&self) -> bool {
        self.read_pos < self.read_len
    }

    fn peek_byte(&self) -> Option<u8> {
        if self.read_pos < self.read_len { Some(self.read_buf[self.read_pos]) } else { None }
    }

    /// Non-blocking single read poll: returns `Ok(true)` if new bytes arrived, `Ok(false)` if pending,
    /// `Err(())` on EOF or I/O error.
    async fn try_fill_nonblocking(&mut self) -> Result<bool, ()> {
        if self.has_buffered() {
            return Ok(true);
        }
        let result = poll_fn(|cx| {
            let mut buf = ReadBuf::new(&mut self.read_buf);
            match Pin::new(&mut self.stream).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Some(Ok(buf.filled().len()))),
                Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
                Poll::Pending => Poll::Ready(None),
            }
        })
        .await;
        match result {
            None => Ok(false),
            Some(Ok(0)) | Some(Err(_)) => Err(()),
            Some(Ok(n)) => {
                self.read_pos = 0;
                self.read_len = n;
                Ok(true)
            }
        }
    }

    async fn read_exact_resumable(&mut self, dst: &mut [u8], read_so_far: &mut usize) -> Result<(), WsError> {
        while *read_so_far < dst.len() {
            if self.read_pos < self.read_len {
                let avail = &self.read_buf[self.read_pos..self.read_len];
                let take = avail.len().min(dst.len() - *read_so_far);
                dst[*read_so_far..*read_so_far + take].copy_from_slice(&avail[..take]);
                self.read_pos += take;
                *read_so_far += take;
                continue;
            }
            let n = self.stream.read(&mut self.read_buf).await.map_err(|err| WsError::Io(err.kind()))?;
            if n == 0 {
                return Err(WsError::UnexpectedEof);
            }
            self.read_pos = 0;
            self.read_len = n;
        }
        Ok(())
    }

    async fn read_append_resumable(
        &mut self,
        dst: &mut Vec<u8>,
        need: usize,
        read_so_far: &mut usize,
    ) -> Result<(), WsError> {
        while *read_so_far < need {
            if self.read_pos < self.read_len {
                let avail = &self.read_buf[self.read_pos..self.read_len];
                let take = avail.len().min(need - *read_so_far);
                dst.extend_from_slice(&avail[..take]);
                self.read_pos += take;
                *read_so_far += take;
                continue;
            }
            let n = self.stream.read(&mut self.read_buf).await.map_err(|err| WsError::Io(err.kind()))?;
            if n == 0 {
                return Err(WsError::UnexpectedEof);
            }
            self.read_pos = 0;
            self.read_len = n;
        }
        Ok(())
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8], timeout: Duration) -> Result<(), WsError> {
        let mut header = [0u8; 10];
        header[0] = 0x80 | (opcode & 0x0f); // FIN = 1, RSV = 0
        let header_len = if payload.len() <= 125 {
            #[expect(clippy::cast_possible_truncation, reason = "payload.len() <= 125 fits in u8")]
            {
                header[1] = payload.len() as u8;
            }
            2
        } else if let Ok(len16) = u16::try_from(payload.len()) {
            header[1] = 126;
            header[2..4].copy_from_slice(&len16.to_be_bytes());
            4
        } else {
            let len64 = u64::try_from(payload.len()).map_err(|_| WsError::MessageTooLarge)?;
            header[1] = 127;
            header[2..10].copy_from_slice(&len64.to_be_bytes());
            10
        };

        let write_fut = async {
            self.stream.write_all(&header[..header_len]).await.map_err(|e| WsError::Io(e.kind()))?;
            if !payload.is_empty() {
                self.stream.write_all(payload).await.map_err(|e| WsError::Io(e.kind()))?;
            }
            self.stream.flush().await.map_err(|e| WsError::Io(e.kind()))?;
            Ok(())
        };
        tokio::time::timeout(timeout, write_fut).await.map_err(|_| WsError::WriteTimeout)?
    }
}

/// Async server-side RFC 6455 WebSocket stream over any `AsyncRead + AsyncWrite + Unpin` transport.
pub struct ServerWs<S> {
    io: WsIo<S>,
    recv_state: RecvState,
}

impl<S> fmt::Debug for ServerWs<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerWs")
            .field("max_recv_bytes", &self.recv_state.max_recv_bytes)
            .field("max_send_bytes", &self.io.max_send_bytes)
            .field("close_sent", &self.io.close_sent)
            .finish_non_exhaustive()
    }
}

impl<S> ServerWs<S> {
    /// Creates a new server WebSocket stream with the given initial message size limits.
    #[must_use]
    pub fn new(stream: S, max_recv_bytes: usize, max_send_bytes: usize) -> Self {
        Self {
            io: WsIo {
                stream,
                read_buf: vec![0u8; INITIAL_READ_BUF_BYTES].into_boxed_slice(),
                read_pos: 0,
                read_len: 0,
                max_send_bytes,
                close_sent: false,
                close_received: false,
                framing_lost: false,
            },
            recv_state: RecvState::new(max_recv_bytes),
        }
    }

    /// Updates maximum incoming and outgoing message sizes (for example, raising them from
    /// `HANDSHAKE_FRAME_BYTES` to `EffectiveLimits` after `welcome`, `PR-43`, `PR-140`).
    pub fn set_limits(&mut self, max_recv_bytes: usize, max_send_bytes: usize) {
        self.recv_state.max_recv_bytes = max_recv_bytes;
        self.io.max_send_bytes = max_send_bytes;
        if max_recv_bytes > self.io.read_buf.len() && self.io.read_buf.len() < ESTABLISHED_READ_BUF_BYTES {
            let unread = self.io.read_len.saturating_sub(self.io.read_pos);
            let mut grown = vec![0u8; ESTABLISHED_READ_BUF_BYTES].into_boxed_slice();
            if unread > 0 {
                grown[..unread].copy_from_slice(&self.io.read_buf[self.io.read_pos..self.io.read_len]);
            }
            self.io.read_buf = grown;
            self.io.read_pos = 0;
            self.io.read_len = unread;
        }
    }

    /// Configures whether incoming client text data frames (including `FIN=0` fragments) are rejected
    /// immediately on header receipt with [`WsError::ProtocolError`] (`MT-112`, read-only operator streams).
    pub const fn set_reject_client_data(&mut self, reject: bool) {
        self.recv_state.reject_client_data = reject;
    }

    /// Whether a Close control frame has already been written.
    #[must_use]
    pub const fn close_sent(&self) -> bool {
        self.io.close_sent
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ServerWs<S> {
    /// Non-blocking check for unexpected early frames before `challenge` or `welcome` (`PR-127`).
    ///
    /// Drains and answers any leading valid WebSocket control frames (`Ping` -> `Pong`, `Pong` -> ignored,
    /// `Close` -> echo close and return [`EarlyFrame::Eof`]), and returns [`EarlyFrame::UnexpectedData`] as
    /// soon as any non-control frame, reserved bit, or malformed framing is found.
    pub async fn check_early_frames(&mut self, write_timeout: Duration) -> EarlyFrame {
        const MAX_EARLY_CONTROLS: usize = 8;
        let mut controls_handled = 0usize;
        loop {
            match self.io.try_fill_nonblocking().await {
                Ok(false) => return EarlyFrame::None,
                Err(()) => return EarlyFrame::Eof,
                Ok(true) => {}
            }
            if let Some(first) = self.io.peek_byte() {
                let fin = (first & 0x80) != 0;
                let rsv = first & 0x70;
                let opcode = first & 0x0f;
                if rsv != 0 || !fin || !matches!(opcode, 0x8..=0xA) {
                    return EarlyFrame::UnexpectedData;
                }
            }
            if controls_handled >= MAX_EARLY_CONTROLS {
                return EarlyFrame::UnexpectedData;
            }
            controls_handled += 1;
            match tokio::time::timeout(Duration::from_millis(50), self.recv()).await {
                Ok(Ok(WsEvent::Ping(payload))) => {
                    if self.send_pong(&payload, write_timeout).await.is_err() {
                        return EarlyFrame::Eof;
                    }
                }
                Ok(Ok(WsEvent::Pong(_))) => {}
                Ok(Ok(WsEvent::Closed { code, .. })) => {
                    if let Some(c) = code {
                        let _ = self.send_close(c, "", write_timeout).await;
                    } else {
                        let _ = self.send_empty_close(write_timeout).await;
                    }
                    return EarlyFrame::Eof;
                }
                Ok(Err(WsError::UnexpectedEof | WsError::Io(_))) => return EarlyFrame::Eof,
                Ok(Ok(WsEvent::Text(_))) | Ok(Err(_)) | Err(_) => return EarlyFrame::UnexpectedData,
            }
        }
    }

    /// Reads the next complete WebSocket event (text message, ping, pong, or close).
    ///
    /// Strictly cancellation-safe: every phase mutates `self.recv_state` in place across `.await` points so
    /// dropping this future inside `tokio::select!` never loses partial headers, masks, or fragments. Does
    /// not write to the stream on error; the caller sends the appropriate close frame.
    ///
    /// # Errors
    ///
    /// Returns [`WsError`] on framing violations, oversized messages, binary frames, invalid UTF-8, EOF, or
    /// I/O failure.
    pub async fn recv(&mut self) -> Result<WsEvent, WsError> {
        let event = self.recv_event().await;
        match event {
            Ok(WsEvent::Closed { .. }) => self.io.close_received = true,
            Ok(_) | Err(WsError::UnexpectedEof | WsError::Io(_) | WsError::WriteTimeout) => {}
            Err(
                WsError::MessageTooLarge | WsError::BinaryNotAllowed | WsError::ProtocolError | WsError::InvalidUtf8,
            ) => self.io.framing_lost = true,
        }
        event
    }

    async fn recv_event(&mut self) -> Result<WsEvent, WsError> {
        let Self { io, recv_state } = self;
        loop {
            match &mut recv_state.phase {
                FramePhase::Header { buf, read } => {
                    io.read_exact_resumable(buf, read).await?;
                    let header = *buf;
                    let fin = (header[0] & 0x80) != 0;
                    let rsv = header[0] & 0x70;
                    let opcode = header[0] & 0x0f;
                    let masked = (header[1] & 0x80) != 0;
                    let len7 = header[1] & 0x7f;

                    // PR-126: no WebSocket extensions (RSV must be 0).
                    // RFC 6455 §5.1: every client-to-server frame MUST be masked.
                    if rsv != 0 || !masked {
                        recv_state.reset_all();
                        return Err(WsError::ProtocolError);
                    }

                    match len7 {
                        0..=125 => {
                            recv_state.begin_mask_phase(fin, opcode, usize::from(len7))?;
                        }
                        126 => {
                            recv_state.phase = FramePhase::ExtLen { fin, opcode, buf: [0u8; 8], need: 2, read: 0 };
                        }
                        127 => {
                            recv_state.phase = FramePhase::ExtLen { fin, opcode, buf: [0u8; 8], need: 8, read: 0 };
                        }
                        _ => unreachable!("len7 is masked to 7 bits"),
                    }
                }
                FramePhase::ExtLen { fin, opcode, buf, need, read } => {
                    let need_val = *need;
                    io.read_exact_resumable(&mut buf[..need_val], read).await?;
                    let (fin_val, opcode_val, raw_buf) = (*fin, *opcode, *buf);

                    let payload_len = if need_val == 2 {
                        let len = usize::from(u16::from_be_bytes([raw_buf[0], raw_buf[1]]));
                        // RFC 6455 §5.2: payload length must use minimal encoding.
                        if len < 126 {
                            recv_state.reset_all();
                            return Err(WsError::ProtocolError);
                        }
                        len
                    } else {
                        let raw = u64::from_be_bytes(raw_buf);
                        if (raw & (1u64 << 63)) != 0 || raw <= u64::from(u16::MAX) {
                            recv_state.reset_all();
                            return Err(WsError::ProtocolError);
                        }
                        match usize::try_from(raw) {
                            Ok(len) => len,
                            Err(_) => {
                                recv_state.reset_all();
                                return Err(WsError::MessageTooLarge);
                            }
                        }
                    };
                    recv_state.begin_mask_phase(fin_val, opcode_val, payload_len)?;
                }
                FramePhase::MaskKey { fin, opcode, payload_len, buf, read } => {
                    io.read_exact_resumable(buf, read).await?;
                    let (fin_val, opcode_val, len_val, mask) = (*fin, *opcode, *payload_len, *buf);
                    recv_state.begin_payload_phase(fin_val, opcode_val, len_val, mask);
                }
                FramePhase::ControlPayload { payload, need, read, .. } => {
                    io.read_append_resumable(payload, *need, read).await?;
                    let FramePhase::ControlPayload { opcode, mask, mut payload, .. } =
                        std::mem::take(&mut recv_state.phase)
                    else {
                        unreachable!();
                    };
                    unmask(&mut payload, mask);
                    match opcode {
                        0x9 => return Ok(WsEvent::Ping(payload)),
                        0xA => return Ok(WsEvent::Pong(payload)),
                        0x8 => {
                            recv_state.reset_all();
                            if payload.len() == 1 {
                                return Err(WsError::ProtocolError);
                            }
                            let (code, reason) = if let Some((code_bytes, rest)) = payload.split_at_checked(2) {
                                let code = u16::from_be_bytes([code_bytes[0], code_bytes[1]]);
                                if !is_valid_wire_close_code(code) {
                                    return Err(WsError::ProtocolError);
                                }
                                let Ok(reason_str) = std::str::from_utf8(rest) else {
                                    return Err(WsError::InvalidUtf8);
                                };
                                (Some(code), reason_str.to_owned())
                            } else {
                                (None, String::new())
                            };
                            return Ok(WsEvent::Closed { code, reason });
                        }
                        _ => {
                            recv_state.reset_all();
                            return Err(WsError::ProtocolError);
                        }
                    }
                }
                FramePhase::DataPayload { need, read, .. } => {
                    io.read_append_resumable(&mut recv_state.assembled, *need, read).await?;
                    let FramePhase::DataPayload { fin, mask, start, need, .. } = std::mem::take(&mut recv_state.phase)
                    else {
                        unreachable!();
                    };
                    unmask(&mut recv_state.assembled[start..start + need], mask);
                    if fin {
                        recv_state.in_fragment = false;
                        recv_state.fragments = 0;
                        let assembled = std::mem::take(&mut recv_state.assembled);
                        if std::str::from_utf8(&assembled).is_err() {
                            return Err(WsError::InvalidUtf8);
                        }
                        return Ok(WsEvent::Text(assembled));
                    }
                }
            }
        }
    }

    /// Sends one unmasked UTF-8 text message (`PR-9`), bounded by `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`WsError::MessageTooLarge`], [`WsError::InvalidUtf8`], [`WsError::WriteTimeout`], or I/O
    /// error.
    pub async fn send_text(&mut self, text: &[u8], timeout: Duration) -> Result<(), WsError> {
        if text.len() > self.io.max_send_bytes {
            return Err(WsError::MessageTooLarge);
        }
        if std::str::from_utf8(text).is_err() {
            return Err(WsError::InvalidUtf8);
        }
        self.io.write_frame(0x1, text, timeout).await
    }

    /// Sends an unmasked WebSocket Ping control frame (`PR-51`, `PR-64`).
    ///
    /// # Errors
    ///
    /// Returns [`WsError::MessageTooLarge`] if `payload.len() > 125`, [`WsError::WriteTimeout`], or I/O error.
    pub async fn send_ping(&mut self, payload: &[u8], timeout: Duration) -> Result<(), WsError> {
        if payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(WsError::MessageTooLarge);
        }
        self.io.write_frame(0x9, payload, timeout).await
    }

    /// Sends an unmasked WebSocket Pong control frame (`PR-64`).
    ///
    /// # Errors
    ///
    /// Returns [`WsError::MessageTooLarge`] if `payload.len() > 125`, [`WsError::WriteTimeout`], or I/O error.
    pub async fn send_pong(&mut self, payload: &[u8], timeout: Duration) -> Result<(), WsError> {
        if payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(WsError::MessageTooLarge);
        }
        self.io.write_frame(0xA, payload, timeout).await
    }

    /// Sends an unmasked WebSocket Close control frame (`PR-118`, `PR-119`), at most once per connection.
    ///
    /// # Errors
    ///
    /// Returns [`WsError::MessageTooLarge`] if `2 + reason.len() > 125`, [`WsError::WriteTimeout`], or I/O
    /// error.
    pub async fn send_close(&mut self, code: u16, reason: &str, timeout: Duration) -> Result<(), WsError> {
        if self.io.close_sent {
            return Ok(());
        }
        let total = 2usize.saturating_add(reason.len());
        if total > MAX_CONTROL_PAYLOAD {
            return Err(WsError::MessageTooLarge);
        }
        let mut payload = Vec::with_capacity(total);
        payload.extend_from_slice(&code.to_be_bytes());
        payload.extend_from_slice(reason.as_bytes());
        self.io.close_sent = true;
        self.io.write_frame(0x8, &payload, timeout).await
    }

    /// Sends an empty Close frame (for echoing a peer's codeless Close frame), at most once.
    ///
    /// # Errors
    ///
    /// Returns [`WsError::WriteTimeout`] or I/O error.
    pub async fn send_empty_close(&mut self, timeout: Duration) -> Result<(), WsError> {
        if self.io.close_sent {
            return Ok(());
        }
        self.io.close_sent = true;
        self.io.write_frame(0x8, &[], timeout).await
    }

    /// After a Close frame was sent, reads and discards what the peer still sends until it answers with its own
    /// Close, ends the connection, or `timeout` passes (RFC 6455 section 7.1.1). Returns at once if no Close was
    /// sent or the peer's has been read already.
    ///
    /// Dropping a socket while bytes of the peer's lie unread in it makes the operating system reset the
    /// connection, and a reset can destroy the Close frame before the peer has read it. The peer would then
    /// see a network error where it was told, for example, that it is revoked (`PR-110`, `PR-112`).
    pub async fn finish_close(&mut self, timeout: Duration) {
        if !self.io.close_sent || self.io.close_received {
            return;
        }
        let answered = async {
            while !self.io.framing_lost {
                match self.recv().await {
                    Ok(WsEvent::Closed { .. }) | Err(WsError::UnexpectedEof | WsError::Io(_)) => return,
                    Ok(_) | Err(_) => {}
                }
            }
            while matches!(self.io.stream.read(&mut self.io.read_buf).await, Ok(n) if n > 0) {}
        };
        let _ = tokio::time::timeout(timeout, answered).await;
    }
}

fn unmask(bytes: &mut [u8], mask: [u8; 4]) {
    for (idx, byte) in bytes.iter_mut().enumerate() {
        *byte ^= mask[idx & 3];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked_client_frame(fin: bool, opcode: u8, mask: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0f));
        if payload.len() <= 125 {
            out.push(0x80 | u8::try_from(payload.len()).expect("<= 125"));
        } else if let Ok(len16) = u16::try_from(payload.len()) {
            out.push(0x80 | 126);
            out.extend_from_slice(&len16.to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    #[test]
    fn rfc_6455_key_validation_and_accept_vector() {
        assert!(validate_client_key("dGhlIHNhbXBsZSBub25jZQ=="));
        assert_eq!(compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        for bad in [
            "",
            "short==",
            "dGhlIHNhbXBsZSBub25jZR==", // non-zero trailing 4 bits ('R' = 17, 17 & 0x0f = 1)
            "dGhlIHNhbXBsZSBub25jZQ=",  // missing second '='
            "dGhlIHNhbXBsZSBub25jZQ==x",
            "dGhlIHNhbXBsZSBub25j!Q==",
        ] {
            assert!(!validate_client_key(bad), "{bad:?} should be invalid");
        }
    }

    #[test]
    fn pr_9_pr_126_server_ws_enforces_masking_fragment_limits_and_binary_refusal() {
        ownrmm_db::testing::run(async {
            // Valid fragmented text with interleaved Ping.
            let (mut client, server) = tokio::io::duplex(4096);
            let mut ws = ServerWs::new(server, 16, 64);
            let mut wire = Vec::new();
            wire.extend_from_slice(&masked_client_frame(false, 0x1, [1, 2, 3, 4], b"hello "));
            wire.extend_from_slice(&masked_client_frame(true, 0x9, [5, 6, 7, 8], b"ping"));
            wire.extend_from_slice(&masked_client_frame(true, 0x0, [9, 10, 11, 12], b"world"));
            client.write_all(&wire).await.expect("write");

            assert_eq!(ws.recv().await, Ok(WsEvent::Ping(b"ping".to_vec())));
            assert_eq!(ws.recv().await, Ok(WsEvent::Text(b"hello world".to_vec())));

            // PR-126: fragmented message exceeding max_recv_bytes is rejected before reading the overflowing fragment.
            let mut overflow = Vec::new();
            overflow.extend_from_slice(&masked_client_frame(false, 0x1, [1, 1, 1, 1], b"0123456789"));
            // Second fragment declares 7 bytes (10 + 7 = 17 > 16); send only header + length, no payload!
            overflow.push(0x80); // FIN=1, opcode=0 (continuation)
            overflow.push(0x80 | 7); // MASK=1, len=7
            client.write_all(&overflow).await.expect("write overflow");
            assert_eq!(ws.recv().await, Err(WsError::MessageTooLarge));

            // Unmasked client frame is a protocol error (RFC 6455 §5.1).
            let (mut client2, server2) = tokio::io::duplex(256);
            let mut ws2 = ServerWs::new(server2, 64, 64);
            client2.write_all(&[0x81, 0x02, b'h', b'i']).await.expect("write");
            assert_eq!(ws2.recv().await, Err(WsError::ProtocolError));

            // PR-9: binary frame is refused.
            let (mut client3, server3) = tokio::io::duplex(256);
            let mut ws3 = ServerWs::new(server3, 64, 64);
            client3.write_all(&masked_client_frame(true, 0x2, [1, 2, 3, 4], b"bin")).await.expect("write");
            assert_eq!(ws3.recv().await, Err(WsError::BinaryNotAllowed));
        });
    }

    /// PR-110, PR-112 (`P1.11`): after its Close the server keeps reading until the peer answers, whatever the
    /// peer sends first, and never past its deadline.
    #[test]
    fn pr_112_finish_close_reads_until_the_peer_answers_or_the_deadline() {
        const LONG: Duration = Duration::from_secs(3_600);
        const WRITE: Duration = Duration::from_secs(1);
        let frame = |opcode, payload: &[u8]| masked_client_frame(true, opcode, [1, 2, 3, 4], payload);
        ownrmm_db::testing::run(async move {
            // Text, a ping and then the answer: all of it is read. More than the pipe holds, so that a server
            // that stopped reading early would leave the client's write unfinished.
            let (mut client, server) = tokio::io::duplex(64);
            let mut ws = ServerWs::new(server, 1024, 1024);
            ws.send_close(4403, "revoked", WRITE).await.expect("close");
            let mut wire = frame(0x1, &[b'a'; 500]);
            wire.extend(frame(0x9, b"ping"));
            wire.extend(frame(0x8, &4403u16.to_be_bytes()));
            let ((), written) = tokio::join!(ws.finish_close(LONG), client.write_all(&wire));
            written.expect("the server read everything");
            // The answer has been read: there is nothing left to wait for.
            ws.finish_close(LONG).await;

            // After a framing error the rest cannot be parsed, and is still read, until the peer ends.
            let (mut client, server) = tokio::io::duplex(64);
            let mut ws = ServerWs::new(server, 64, 64);
            client.write_all(&frame(0x2, b"binary")).await.expect("write");
            assert_eq!(ws.recv().await, Err(WsError::BinaryNotAllowed));
            ws.send_close(4400, "protocol error", WRITE).await.expect("close");
            let rest = async move {
                client.write_all(&[0xff; 500]).await.expect("the server read everything");
            };
            tokio::join!(ws.finish_close(LONG), rest);

            // A peer that says nothing is given up on; without a Close of our own there is nothing to finish.
            let (_client, server) = tokio::io::duplex(64);
            let mut ws = ServerWs::new(server, 64, 64);
            ws.finish_close(LONG).await;
            ws.send_close(4403, "revoked", WRITE).await.expect("close");
            ws.finish_close(Duration::from_millis(20)).await;
        });
    }

    #[test]
    fn server_ws_recv_is_cancellation_safe_byte_by_byte_across_select() {
        ownrmm_db::testing::run(async {
            let (mut client, server) = tokio::io::duplex(4096);
            let mut ws = ServerWs::new(server, 1024, 1024);

            // Fragmented text using 16-bit ExtLen (>= 126 bytes), interleaved Ping, and continuation fragment.
            let part1 = vec![b'a'; 140];
            let part2 = b"-tail-fragment";
            let mut expected = part1.clone();
            expected.extend_from_slice(part2);

            let mut wire = Vec::new();
            wire.extend_from_slice(&masked_client_frame(false, 0x1, [0x11, 0x22, 0x33, 0x44], &part1));
            wire.extend_from_slice(&masked_client_frame(true, 0x9, [0x55, 0x66, 0x77, 0x88], b"mid-ping"));
            wire.extend_from_slice(&masked_client_frame(true, 0x0, [0x99, 0xaa, 0xbb, 0xcc], part2));

            let (tick_tx, mut tick_rx) = tokio::sync::mpsc::channel::<()>(1);
            let writer = tokio::spawn(async move {
                for &byte in &wire {
                    client.write_all(&[byte]).await.expect("write 1 byte");
                    let _ = tick_tx.send(()).await;
                    tokio::task::yield_now().await;
                }
                client
            });

            let mut events = Vec::new();
            while events.len() < 2 {
                tokio::select! {
                    biased;
                    Some(()) = tick_rx.recv() => {
                        // Cancel ws.recv() intentionally between bytes to prove partial state survives!
                    }
                    event = ws.recv() => {
                        events.push(event.expect("clean frame after cancellations"));
                    }
                }
            }
            let _client = writer.await.expect("writer");
            assert_eq!(events[0], WsEvent::Ping(b"mid-ping".to_vec()));
            assert_eq!(events[1], WsEvent::Text(expected));
        });
    }

    #[test]
    fn tm_11_sr_002_ws_buffers_grow_lazily_on_stalled_frame_header() {
        ownrmm_db::testing::run(async {
            let (mut client, server) = tokio::io::duplex(8192);
            let mut ws = ServerWs::new(server, 4096, 4096);
            assert!(
                ws.io.read_buf.len() <= 1024,
                "SR-002: pre-auth read_buf must be <= 1024 B, got {}",
                ws.io.read_buf.len()
            );

            // Send a 6-byte masked header declaring payload_len = 4096 plus 1 payload byte, then stall.
            let mask = [0x12, 0x34, 0x56, 0x78];
            let mut partial = vec![0x81, 0x80 | 126, 0x10, 0x00]; // FIN=1 text, MASK=1, len=4096
            partial.extend_from_slice(&mask);
            partial.push(b'x' ^ mask[0]);
            client.write_all(&partial).await.expect("write partial frame");

            let timed = tokio::time::timeout(Duration::from_millis(20), ws.recv()).await;
            assert!(timed.is_err(), "recv must still be waiting for the remaining 4095 bytes");
            assert!(
                ws.recv_state.assembled.capacity() < 4096,
                "SR-002: assembled must grow lazily as payload arrives, not allocate {} B upfront",
                ws.recv_state.assembled.capacity()
            );

            // Send the remaining 4095 masked bytes and verify the full frame arrives intact.
            let rest: Vec<u8> = (1..4096).map(|i| b'x' ^ mask[i & 3]).collect();
            client.write_all(&rest).await.expect("write rest");
            assert_eq!(ws.recv().await, Ok(WsEvent::Text(vec![b'x'; 4096])));

            // Raising limits after authentication grows the read buffer to 4096 B.
            ws.set_limits(256 * 1024, 1024 * 1024);
            assert_eq!(ws.io.read_buf.len(), 4096);
        });
    }
}
