//! The interactive terminal between the server and an agent (`docs/spec/terminal.md`, `RT-n`;
//! `docs/spec/protocol.md`, `PR-196` to `PR-199`): the bodies of the `terminal.*` frames, the lease, the two
//! byte windows and the limits of time.
//!
//! Pure and deterministic: every time is passed in. No `Debug` output here shows a byte that was typed or printed: the
//! bytes are a [`Bytes`], which prints only its length.

use serde::{Deserialize, Serialize};

use crate::encoding::{Bytes, Id, require};
use crate::error::DecodeError;
use crate::json::{self, MAX_INT, Value};

/// The optional feature that carries the `terminal.*` frames (`PR-122`, `PR-196`).
pub const TERMINAL_FEATURE: &str = "terminal.v1";

/// Input bytes in one `terminal.input` (`RT-20`).
pub const TERMINAL_INPUT_BYTES: usize = 4_096;
/// Input bytes that were sent and that the agent has not confirmed (`RT-22`).
pub const TERMINAL_INPUT_WINDOW_BYTES: u64 = 16_384;
/// Output bytes in one `terminal.output` (`RT-20`).
pub const TERMINAL_OUTPUT_BYTES: usize = 16_384;
/// Output bytes that were sent and that the browser has not confirmed (`RT-23`).
pub const TERMINAL_OUTPUT_WINDOW_BYTES: u64 = 65_536;
/// `terminal.output` frames of one terminal that were sent and that the server has not confirmed (`RT-21`).
pub const TERMINAL_OUTPUT_FRAMES: u64 = 8;
/// Terminals one agent holds, those that are starting or being torn down included (`RT-26`).
pub const TERMINALS_PER_DEVICE: usize = 2;
/// How far ahead of the judgement of authority a lease reaches (`RT-13`).
pub const TERMINAL_LEASE_MS: u64 = 30_000;
/// The furthest ahead of its own estimate an agent lets a lease reach (`RT-13`).
pub const TERMINAL_LEASE_MAX_MS: u64 = 60_000;
/// The longest time without an act of the operator that an agent accepts, in seconds (`RT-27`).
pub const TERMINAL_IDLE_MAX_S: u32 = 900;
/// The longest life of a terminal that an agent accepts, in seconds: four hours (`RT-27`).
pub const TERMINAL_LIFE_MAX_S: u32 = 14_400;

const MAX_INT_U64: u64 = MAX_INT as u64;

/// Whether a connection carries the terminal: both peers announced [`TERMINAL_FEATURE`] (`PR-196`).
#[must_use]
pub fn terminal_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == TERMINAL_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// The shells of version 1 (`RT-31`). The name selects a program from a fixed list on the machine; it is
/// never a path or a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TerminalShell {
    /// Windows PowerShell 5.1.
    Powershell,
    /// `cmd.exe`.
    Cmd,
}

/// A window's size in characters (`RT-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TerminalSize {
    cols: u16,
    rows: u16,
}

impl TerminalSize {
    /// 20 to 500 columns and 5 to 200 rows.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] outside those bounds.
    pub fn new(cols: u16, rows: u16) -> Result<Self, DecodeError> {
        require((20..=500).contains(&cols) && (5..=200).contains(&rows))?;
        Ok(Self { cols, rows })
    }

    /// The width.
    #[must_use]
    pub const fn cols(self) -> u16 {
        self.cols
    }

    /// The height.
    #[must_use]
    pub const fn rows(self) -> u16 {
        self.rows
    }
}

fn in_range(number: u64) -> Result<(), DecodeError> {
    require(number <= MAX_INT_U64)
}

fn piece(offset: u64, len: usize, max: usize) -> Result<(), DecodeError> {
    require(len <= max)?;
    in_range(offset.checked_add(len as u64).ok_or(DecodeError::Invalid)?)
}

/// The two halves of every body: an explicit check of the bounds, and a reader that runs it.
macro_rules! frame_body {
    ($name:ident) => {
        impl $name {
            /// Reads the body from the members of its frame. Members it does not know are ignored (`PR-12`).
            ///
            /// # Errors
            ///
            /// [`DecodeError::Invalid`] when a member is missing, malformed or over its bound.
            pub fn from_value(value: Value) -> Result<Self, DecodeError> {
                let body: Self = json::from_value(value)?;
                body.validate()?;
                Ok(body)
            }
        }
    };
}

/// `terminal.open`: start one shell (`PR-197`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalOpen {
    /// The terminal, named by the server and never reused.
    pub terminal_id: Id,
    /// Which shell.
    pub shell: TerminalShell,
    /// The first width.
    pub cols: u16,
    /// The first height.
    pub rows: u16,
    /// The first lease. An agent whose estimate has reached it starts nothing (`RT-14`).
    pub lease_until_ms: u64,
    /// The idle limit in seconds: 60 to [`TERMINAL_IDLE_MAX_S`].
    pub idle_s: u32,
    /// The longest life in seconds: 60 to [`TERMINAL_LIFE_MAX_S`].
    pub life_s: u32,
}
frame_body!(TerminalOpen);

impl TerminalOpen {
    /// Checks the bounds of `PR-197`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if one is broken.
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.size()?;
        in_range(self.lease_until_ms)?;
        require((60..=TERMINAL_IDLE_MAX_S).contains(&self.idle_s))?;
        require((60..=TERMINAL_LIFE_MAX_S).contains(&self.life_s))
    }

    /// The first size.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if it is out of bounds.
    pub fn size(&self) -> Result<TerminalSize, DecodeError> {
        TerminalSize::new(self.cols, self.rows)
    }
}

/// `terminal.opened` and `terminal.close`: a frame that names a terminal and nothing else (`PR-197`,
/// `PR-198`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalRef {
    /// The terminal.
    pub terminal_id: Id,
}

impl TerminalRef {
    /// Reads the body from the members of its frame.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when the identifier is missing or malformed.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        json::from_value(value)
    }
}

/// Why an agent started no shell (`RT-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalRefusal {
    /// The machine is in signed-script mode (`PR-152`).
    SignedMode,
    /// The machine has no pseudo-terminal, or not this shell.
    Unsupported,
    /// The agent is stopping or being uninstalled.
    Stopping,
    /// An install, a restart or an agent update holds the machine (`RT-38`).
    MachineBusy,
    /// The agent holds [`TERMINALS_PER_DEVICE`] terminals, or already holds this one.
    Busy,
    /// The first lease has ended, or the agent has no estimate of the server's time.
    Expired,
    /// The shell or its pseudo-terminal could not be created.
    FailedToStart,
}

/// `terminal.refused`: no shell was started (`PR-197`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalRefused {
    /// The terminal.
    pub terminal_id: Id,
    /// Why.
    pub reason: TerminalRefusal,
}

impl TerminalRefused {
    /// Reads the body from the members of its frame.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when a member is missing or malformed.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        json::from_value(value)
    }
}

/// `terminal.input`: bytes for the shell (`PR-198`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalInput {
    /// The terminal.
    pub terminal_id: Id,
    /// How many input bytes were sent before these.
    pub offset: u64,
    /// Whether the operator did something: a key, a paste or a press of *Keep open*. `false` for an answer
    /// that the terminal in the browser gave by itself (`RT-28`).
    pub active: bool,
    /// At most [`TERMINAL_INPUT_BYTES`] bytes. Empty only when `active`.
    pub data: Bytes,
}
frame_body!(TerminalInput);

impl TerminalInput {
    /// Checks the bounds of `PR-198`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if one is broken.
    pub fn validate(&self) -> Result<(), DecodeError> {
        piece(self.offset, self.data.0.len(), TERMINAL_INPUT_BYTES)?;
        require(self.active || !self.data.0.is_empty())
    }
}

/// `terminal.lease`: the authority still stands, and this much output was read (`PR-198`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalLeaseFrame {
    /// The terminal.
    pub terminal_id: Id,
    /// When the lease ends, by the server's clock.
    pub lease_until_ms: u64,
    /// How many output bytes the browser has confirmed.
    pub output_received: u64,
    /// How many `terminal.output` frames of this terminal the server has read (`RT-21`).
    pub frames_received: u64,
}
frame_body!(TerminalLeaseFrame);

impl TerminalLeaseFrame {
    /// Checks the bounds of `PR-198`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if one is broken.
    pub fn validate(&self) -> Result<(), DecodeError> {
        in_range(self.lease_until_ms)?;
        in_range(self.output_received)?;
        in_range(self.frames_received)
    }
}

/// `terminal.resize`: the browser's window has another size (`PR-198`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalResize {
    /// The terminal.
    pub terminal_id: Id,
    /// The width.
    pub cols: u16,
    /// The height.
    pub rows: u16,
}
frame_body!(TerminalResize);

impl TerminalResize {
    /// Checks the bounds of `RT-24`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if one is broken.
    pub fn validate(&self) -> Result<(), DecodeError> {
        TerminalSize::new(self.cols, self.rows).map(|_| ())
    }
}

/// `terminal.output`: bytes from the shell, and how much input was taken (`PR-198`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalOutput {
    /// The terminal.
    pub terminal_id: Id,
    /// How many output bytes were sent before these.
    pub offset: u64,
    /// At most [`TERMINAL_OUTPUT_BYTES`] bytes. Empty when the frame only confirms input.
    pub data: Bytes,
    /// How many input bytes the shell's pseudo-terminal has taken.
    pub input_received: u64,
}
frame_body!(TerminalOutput);

impl TerminalOutput {
    /// Checks the bounds of `PR-198`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if one is broken.
    pub fn validate(&self) -> Result<(), DecodeError> {
        piece(self.offset, self.data.0.len(), TERMINAL_OUTPUT_BYTES)?;
        in_range(self.input_received)
    }
}

/// Why a terminal ended, as its agent saw it (`RT-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalEnd {
    /// The shell exited by itself.
    Exited,
    /// The server sent `terminal.close`.
    Closed,
    /// The lease ended, or the agent lost its estimate of the server's time.
    LeaseExpired,
    /// The operator did nothing for the idle limit.
    Idle,
    /// The longest life was reached.
    LifeOver,
    /// The pseudo-terminal broke, or the agent failed.
    Failed,
    /// The server broke a rule of the windows or the offsets.
    Protocol,
    /// The agent is stopping.
    Stopping,
    /// The machine is about to sleep, or has just woken (`RT-49`).
    Suspended,
}

/// `terminal.closed`: the last frame about a terminal (`PR-199`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalClosed {
    /// The terminal.
    pub terminal_id: Id,
    /// Why it ended.
    pub reason: TerminalEnd,
    /// How the shell exited. Only with [`TerminalEnd::Exited`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    /// Whether the agent saw every process of the tree end within the time of `RT-34`.
    pub tree_ended: bool,
    /// Whether output was thrown away.
    pub output_dropped: bool,
}
frame_body!(TerminalClosed);

impl TerminalClosed {
    /// Checks the bounds of `PR-199`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if one is broken.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(self.exit_code.is_none() || self.reason == TerminalEnd::Exited)?;
        require(self.exit_code.is_none_or(|code| (-2_147_483_648..=4_294_967_295).contains(&code)))
    }
}

/// What an agent holds of a terminal's authority (`RT-13`): a time of the server after which nothing more may
/// happen in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalLease {
    until_ms: u64,
}

impl TerminalLease {
    /// The first lease, from `terminal.open`. `estimate_ms` is the agent's estimate of the server's time
    /// (`PR-53`). `None` when there is no estimate or the lease has ended: the agent then starts nothing.
    #[must_use]
    pub fn open(until_ms: u64, estimate_ms: Option<u64>) -> Option<Self> {
        let now = estimate_ms?;
        let lease = Self { until_ms: until_ms.min(now.saturating_add(TERMINAL_LEASE_MAX_MS)) };
        lease.is_live(estimate_ms).then_some(lease)
    }

    /// Its end, a time of the server's clock.
    #[must_use]
    pub const fn until_ms(self) -> u64 {
        self.until_ms
    }

    /// Whether anything may still happen in the terminal. At the end of the lease itself it may not, and
    /// without an estimate it may not.
    #[must_use]
    pub fn is_live(self, estimate_ms: Option<u64>) -> bool {
        estimate_ms.is_some_and(|now| now < self.until_ms)
    }

    /// Takes a later end from a `terminal.lease`. An earlier one changes nothing, and a lease that has ended
    /// stays ended: a frame that waited in a socket while the machine slept brings nothing back.
    pub fn renew(&mut self, until_ms: u64, estimate_ms: Option<u64>) {
        if let Some(now) = estimate_ms
            && self.is_live(estimate_ms)
        {
            self.until_ms = self.until_ms.max(until_ms.min(now.saturating_add(TERMINAL_LEASE_MAX_MS)));
        }
    }
}

/// The sender's side of one direction (`RT-22`, `RT-23`): what was sent and what the other end confirmed. The
/// same count serves for the frames of `RT-21`, one for each frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SendWindow {
    sent: u64,
    confirmed: u64,
}

impl SendWindow {
    /// The offset of the next byte.
    #[must_use]
    pub const fn offset(self) -> u64 {
        self.sent
    }

    /// How many bytes may be sent now under `window`.
    #[must_use]
    pub const fn room(self, window: u64) -> u64 {
        window.saturating_sub(self.sent.saturating_sub(self.confirmed))
    }

    /// Records `len` bytes as sent.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`], and nothing is recorded, when `window` has no room for them.
    pub fn send(&mut self, len: usize, window: u64) -> Result<(), DecodeError> {
        require(len as u64 <= self.room(window))?;
        self.sent = self.sent.checked_add(len as u64).ok_or(DecodeError::Invalid)?;
        Ok(())
    }

    /// Takes a confirmation: the number of bytes received in all.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`], and nothing is recorded, when it is lower than an earlier one or higher than
    /// what was sent. The terminal then ends (`RT-25`).
    pub fn confirm(&mut self, received: u64) -> Result<(), DecodeError> {
        require((self.confirmed..=self.sent).contains(&received))?;
        self.confirmed = received;
        Ok(())
    }
}

/// The receiver's side of one direction: what arrived and what was passed on (`RT-22`, `RT-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReceiveWindow {
    received: u64,
    taken: u64,
}

impl ReceiveWindow {
    /// Accepts a piece of `len` bytes that says it begins at `offset`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`], and nothing is recorded, when bytes are missing or repeated, or when the
    /// sender passed `window`. The terminal then ends (`RT-25`).
    pub fn accept(&mut self, offset: u64, len: usize, window: u64) -> Result<(), DecodeError> {
        require(offset == self.received)?;
        let received = self.received.checked_add(len as u64).ok_or(DecodeError::Invalid)?;
        require(received.saturating_sub(self.taken) <= window)?;
        self.received = received;
        Ok(())
    }

    /// Records that `len` more bytes left the buffer, and gives the number to confirm.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`], and nothing is recorded, when that is more than has arrived.
    pub fn take(&mut self, len: usize) -> Result<u64, DecodeError> {
        let taken = self.taken.checked_add(len as u64).ok_or(DecodeError::Invalid)?;
        require(taken <= self.received)?;
        self.taken = taken;
        Ok(taken)
    }
}

/// Which limit of time a terminal has reached at `now_ms`, on a clock that never goes back (`RT-27`). A limit
/// is reached at equality.
///
/// The timer runs on a thread of its own, so a terminal or an act can be dated a moment after the timer read
/// the clock. It has just begun or just happened then, and no time has passed since.
#[must_use]
pub fn terminal_time_is_up(
    opened_ms: u64,
    active_ms: u64,
    now_ms: u64,
    idle_s: u32,
    life_s: u32,
) -> Option<TerminalEnd> {
    let over = |passed: u64, limit_s: u32| passed >= u64::from(limit_s).saturating_mul(1_000);
    if over(now_ms.saturating_sub(opened_ms), life_s) {
        Some(TerminalEnd::LifeOver)
    } else if over(now_ms.saturating_sub(active_ms), idle_s) {
        Some(TerminalEnd::Idle)
    } else {
        None
    }
}

/// Whether `data` is one of the answers that a terminal in a browser may give by itself (`RT-28`): a cursor
/// position (`ESC [ row ; column R`), its attributes (`ESC [ ? … c`, `ESC [ > … c`), or its status
/// (`ESC [ 0 n`). Each holds only digits and semicolons, so nothing that an endpoint printed can come back as
/// text that was typed.
#[must_use]
pub fn is_terminal_answer(data: &[u8]) -> bool {
    let Some(body) = data.strip_prefix(b"\x1b[") else { return false };
    let Some((last, digits)) = body.split_last() else { return false };
    let (digits, wanted) = match last {
        b'R' => (digits, 2..=2),
        b'c' => match digits.split_first() {
            Some((b'?' | b'>', rest)) => (rest, 1..=8),
            _ => return false,
        },
        b'n' => return digits == b"0",
        _ => return false,
    };
    let fields: Vec<&[u8]> = digits.split(|byte| *byte == b';').take(9).collect();
    wanted.contains(&fields.len())
        && fields.iter().all(|field| (1..=5).contains(&field.len()) && field.iter().all(u8::is_ascii_digit))
}
