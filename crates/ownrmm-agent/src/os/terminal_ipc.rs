//! Portable framing and validation for the per-terminal ConPTY helper (`docs/spec/terminal.md`, `RT-64`; `Q-205`).
//!
//! Pure, zero-`unsafe`, OS-independent codec shared between the Windows parent (`ConPtyHost`/`ConPty`) and the
//! `ownrmm-agent terminal-host` helper process, tested on Linux, macOS, and Windows in CI.

#![cfg_attr(not(windows), allow(dead_code))]

use ownrmm_proto::terminal::{TerminalShell, TerminalSize};

use crate::os::process_env::{ProcessEnvError, format_terminal_command_line};

/// Magic header identifying versioned `ownrmm-agent terminal-host` IPC frames (`RT-64`, item 3).
pub const MAGIC: [u8; 4] = *b"OPTY";
/// Current wire version of the helper control protocol.
pub const VERSION: u8 = 1;
/// Explicit buffer size requested for the parent->helper control pipe (`RT-64`, item 3).
pub const REQ_PIPE_BUFFER_BYTES: u32 = 16_384;
/// Maximum accepted folder path length in UTF-8 bytes inside [`StartRequest`].
pub const MAX_FOLDER_BYTES: usize = 4_096;
/// Fixed header size of [`StartRequest`] before the variable-length UTF-8 folder path.
pub const START_HEADER_BYTES: usize = 54;
/// Fixed encoded size of [`StartReply`].
pub const START_REPLY_BYTES: usize = 12;
/// Fixed encoded size of [`HostCommand`].
pub const HOST_COMMAND_BYTES: usize = 5;

const SHELL_CMD: u8 = 0;
const SHELL_POWERSHELL: u8 = 1;

const REPLY_STARTED: u8 = 0;
const REPLY_FAILED: u8 = 1;

const OP_RESIZE: u8 = 1;
const OP_CLOSE: u8 = 2;

/// One-shot startup request sent from parent to `terminal-host` over `req_write` -> `req_read` (`RT-64`, item 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRequest {
    /// Fixed shell enum (`cmd` or `powershell`).
    pub shell: TerminalShell,
    /// Initial terminal dimensions (`RT-24`).
    pub size: TerminalSize,
    /// Duplicated `resp_write` handle value in the helper process.
    pub resp_write: u64,
    /// Duplicated pseudoconsole input-pipe read handle value in the helper process.
    pub their_input: u64,
    /// Duplicated pseudoconsole output-pipe write handle value in the helper process.
    pub their_output: u64,
    /// Duplicated `shell_job` handle value in the helper process.
    pub shell_job: u64,
    /// Duplicated `host_job` handle value in the helper process.
    pub host_job: u64,
    /// Protected per-terminal directory path (`RT-32`).
    pub folder: String,
}

impl StartRequest {
    /// Encodes the request into a length-bounded versioned byte buffer, returning `None` if `folder` is empty,
    /// oversized, or contains embedded NUL bytes.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let folder_bytes = self.folder.as_bytes();
        if folder_bytes.is_empty() || folder_bytes.len() > MAX_FOLDER_BYTES || folder_bytes.contains(&0) {
            return None;
        }
        let folder_len = u16::try_from(folder_bytes.len()).ok()?;
        let shell_byte = match self.shell {
            TerminalShell::Cmd => SHELL_CMD,
            TerminalShell::Powershell => SHELL_POWERSHELL,
        };
        let mut out = Vec::with_capacity(START_HEADER_BYTES + folder_bytes.len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(shell_byte);
        out.extend_from_slice(&self.size.cols().to_le_bytes());
        out.extend_from_slice(&self.size.rows().to_le_bytes());
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(&self.resp_write.to_le_bytes());
        out.extend_from_slice(&self.their_input.to_le_bytes());
        out.extend_from_slice(&self.their_output.to_le_bytes());
        out.extend_from_slice(&self.shell_job.to_le_bytes());
        out.extend_from_slice(&self.host_job.to_le_bytes());
        out.extend_from_slice(&folder_len.to_le_bytes());
        out.extend_from_slice(folder_bytes);
        debug_assert_eq!(out.len(), START_HEADER_BYTES + folder_bytes.len());
        Some(out)
    }

    /// Parses the fixed 54-byte header, returning the decoded fields and exact `folder_len` to read next.
    #[must_use]
    pub fn decode_header(header: &[u8; START_HEADER_BYTES]) -> Option<(StartHeader, usize)> {
        if header[0..4] != MAGIC || header[4] != VERSION {
            return None;
        }
        let shell = match header[5] {
            SHELL_CMD => TerminalShell::Cmd,
            SHELL_POWERSHELL => TerminalShell::Powershell,
            _ => return None,
        };
        let cols = u16::from_le_bytes([header[6], header[7]]);
        let rows = u16::from_le_bytes([header[8], header[9]]);
        let size = TerminalSize::new(cols, rows).ok()?;
        if header[10] != 0 || header[11] != 0 {
            return None;
        }
        let resp_write = u64::from_le_bytes(header[12..20].try_into().ok()?);
        let their_input = u64::from_le_bytes(header[20..28].try_into().ok()?);
        let their_output = u64::from_le_bytes(header[28..36].try_into().ok()?);
        let shell_job = u64::from_le_bytes(header[36..44].try_into().ok()?);
        let host_job = u64::from_le_bytes(header[44..52].try_into().ok()?);
        let folder_len = usize::from(u16::from_le_bytes([header[52], header[53]]));
        if folder_len == 0 || folder_len > MAX_FOLDER_BYTES {
            return None;
        }
        Some((StartHeader { shell, size, resp_write, their_input, their_output, shell_job, host_job }, folder_len))
    }

    /// Finishes decoding from a validated [`StartHeader`] and its exact `folder_bytes`.
    #[must_use]
    pub fn from_parts(header: StartHeader, folder_bytes: &[u8]) -> Option<Self> {
        if folder_bytes.is_empty() || folder_bytes.len() > MAX_FOLDER_BYTES || folder_bytes.contains(&0) {
            return None;
        }
        let folder = std::str::from_utf8(folder_bytes).ok()?.to_owned();
        Some(Self {
            shell: header.shell,
            size: header.size,
            resp_write: header.resp_write,
            their_input: header.their_input,
            their_output: header.their_output,
            shell_job: header.shell_job,
            host_job: header.host_job,
            folder,
        })
    }
}

/// Decoded fixed header of [`StartRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartHeader {
    pub shell: TerminalShell,
    pub size: TerminalSize,
    pub resp_write: u64,
    pub their_input: u64,
    pub their_output: u64,
    pub shell_job: u64,
    pub host_job: u64,
}

/// One-shot startup reply sent from `terminal-host` back to the parent over `resp_write` (`RT-64`, item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartReply {
    /// Pseudoconsole, `conhost.exe` job assignment, and shell process creation all succeeded (`shell_pid != 0`).
    Started { shell_pid: u32 },
    /// Startup failed; the helper is exiting immediately.
    Failed,
}

impl StartReply {
    /// Encodes the reply into a fixed 12-byte frame. `Started { shell_pid: 0 }` encodes as `Failed`.
    #[must_use]
    pub fn encode(self) -> [u8; START_REPLY_BYTES] {
        let mut out = [0u8; START_REPLY_BYTES];
        out[0..4].copy_from_slice(&MAGIC);
        match self {
            Self::Started { shell_pid } if shell_pid != 0 => {
                out[4] = REPLY_STARTED;
                out[8..12].copy_from_slice(&shell_pid.to_le_bytes());
            }
            Self::Started { .. } | Self::Failed => {
                out[4] = REPLY_FAILED;
            }
        }
        out
    }

    /// Decodes a fixed 12-byte reply frame, rejecting wrong magic, non-zero reserved bytes, unknown status,
    /// or `Started` with `shell_pid == 0`.
    #[must_use]
    pub fn decode(bytes: &[u8; START_REPLY_BYTES]) -> Option<Self> {
        if bytes[0..4] != MAGIC || bytes[5..8] != [0, 0, 0] {
            return None;
        }
        let pid = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        match bytes[4] {
            REPLY_STARTED if pid != 0 => Some(Self::Started { shell_pid: pid }),
            REPLY_FAILED if pid == 0 => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Fixed-size post-startup command sent from parent to `terminal-host` (`RT-64`, item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCommand {
    /// Resize the pseudoconsole (`ResizePseudoConsole`).
    Resize(TerminalSize),
    /// Close the pseudoconsole (`ClosePseudoConsole`) and exit so Windows reclaims the handle table.
    Close,
}

impl HostCommand {
    /// Encodes one command into 5 bytes.
    #[must_use]
    pub fn encode(self) -> [u8; HOST_COMMAND_BYTES] {
        match self {
            Self::Resize(size) => {
                let cols = size.cols().to_le_bytes();
                let rows = size.rows().to_le_bytes();
                [OP_RESIZE, cols[0], cols[1], rows[0], rows[1]]
            }
            Self::Close => [OP_CLOSE, 0, 0, 0, 0],
        }
    }

    /// Decodes one 5-byte command, returning `None` for unknown opcodes, invalid sizes, or non-zero padding.
    #[must_use]
    pub fn decode(bytes: &[u8; HOST_COMMAND_BYTES]) -> Option<Self> {
        match bytes[0] {
            OP_RESIZE => {
                let cols = u16::from_le_bytes([bytes[1], bytes[2]]);
                let rows = u16::from_le_bytes([bytes[3], bytes[4]]);
                TerminalSize::new(cols, rows).ok().map(Self::Resize)
            }
            OP_CLOSE if bytes[1..5] == [0, 0, 0, 0] => Some(Self::Close),
            _ => None,
        }
    }
}

/// Coalesced action computed from a batch of bytes drained from `req_read` (`RT-64`, item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchAction {
    /// No complete frames were supplied.
    None,
    /// Apply only the final resize in the batch.
    Resize(TerminalSize),
    /// `Close` or any malformed/truncated frame appeared; skip all queued resizes and close immediately.
    Close,
}

/// Coalesces one or more complete [`HostCommand`] frames drained from `req_read`.
///
/// If `Close`, a trailing partial frame, or any malformed frame appears anywhere in `batch`, returns
/// [`BatchAction::Close`] immediately so teardown never stalls behind queued resizes (`RT-64`, item 3).
#[must_use]
pub fn coalesce_commands(batch: &[u8]) -> BatchAction {
    if batch.is_empty() {
        return BatchAction::None;
    }
    let (frames, remainder) = batch.as_chunks::<HOST_COMMAND_BYTES>();
    if !remainder.is_empty() {
        return BatchAction::Close;
    }
    let mut latest_resize = None;
    for frame in frames {
        match HostCommand::decode(frame) {
            Some(HostCommand::Resize(size)) => latest_resize = Some(size),
            Some(HostCommand::Close) | None => return BatchAction::Close,
        }
    }
    latest_resize.map_or(BatchAction::None, BatchAction::Resize)
}

/// Returns `true` iff `value` is a plausible real Win32 kernel handle (non-zero, non-invalid, non-pseudo,
/// fits in `usize`) and all 6 handles (`req_read` plus the 5 received handles) are pairwise distinct.
///
/// Checking distinctness before wrapping raw values in `OwnedHandle` prevents double-`CloseHandle` when a
/// crafted `StartRequest` repeats a handle number (`RT-64`, item 3).
#[must_use]
pub fn validate_received_handles(req_read: u64, received: [u64; 5]) -> bool {
    let is_real = |h: u64| -> bool {
        if h == 0 || usize::try_from(h).is_err() {
            return false;
        }
        // Reject `INVALID_HANDLE_VALUE` (`-1`) and Win32 pseudo-handles (`-1`..`-6`) in both 64-bit and
        // sign-/zero-extended 32-bit representations.
        if h >= u64::MAX - 16 || (u32::MAX as u64 - 16..=u32::MAX as u64).contains(&h) {
            return false;
        }
        true
    };
    let all = [req_read, received[0], received[1], received[2], received[3], received[4]];
    if !all.into_iter().all(is_real) {
        return false;
    }
    for (idx, &a) in all.iter().enumerate() {
        if all[idx + 1..].contains(&a) {
            return false;
        }
    }
    true
}

/// Formats the command line used to start the `ownrmm-agent.exe terminal-host` helper (or test trampoline),
/// validating the executable path against embedded quotes, NULs, newlines, and relative paths.
pub fn format_helper_command_line(exe_path: &str, args: &[&str]) -> Result<String, ProcessEnvError> {
    // Reuse `format_terminal_command_line`'s drive-absolute path safety checks via `Cmd` (no extra folder check).
    let _ = format_terminal_command_line(exe_path, TerminalShell::Cmd, "")?;
    let mut cmd = format!("\"{exe_path}\"");
    for arg in args {
        if arg.is_empty() || arg.bytes().any(|b| matches!(b, 0 | b'"' | b'\r' | b'\n' | b' ' | b'\t')) {
            return Err(ProcessEnvError::InvalidPath);
        }
        cmd.push(' ');
        cmd.push_str(arg);
    }
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> StartRequest {
        StartRequest {
            shell: TerminalShell::Powershell,
            size: TerminalSize::new(120, 30).expect("valid size"),
            resp_write: 0x104,
            their_input: 0x108,
            their_output: 0x10c,
            shell_job: 0x110,
            host_job: 0x114,
            folder: r"C:\ProgramData\OwnRMM\terminals\0123456789abcdef".to_owned(),
        }
    }

    #[test]
    fn rt_64_start_request_round_trips_and_rejects_bad_magic_version_size_or_folder() {
        let req = sample_request();
        let encoded = req.encode().expect("encode");
        assert!(encoded.len() < REQ_PIPE_BUFFER_BYTES as usize);
        let header: &[u8; START_HEADER_BYTES] = encoded[..START_HEADER_BYTES].try_into().expect("header");
        let (parsed_header, folder_len) = StartRequest::decode_header(header).expect("decode header");
        assert_eq!(folder_len, req.folder.len());
        let decoded = StartRequest::from_parts(parsed_header, &encoded[START_HEADER_BYTES..]).expect("from_parts");
        assert_eq!(decoded, req);

        // Wrong magic.
        let mut bad = *header;
        bad[0] = b'X';
        assert!(StartRequest::decode_header(&bad).is_none());

        // Wrong version.
        let mut bad = *header;
        bad[4] = VERSION + 1;
        assert!(StartRequest::decode_header(&bad).is_none());

        // Unknown shell.
        let mut bad = *header;
        bad[5] = 9;
        assert!(StartRequest::decode_header(&bad).is_none());

        // Out-of-bounds terminal size (`RT-24`).
        let mut bad = *header;
        bad[6..8].copy_from_slice(&5u16.to_le_bytes());
        assert!(StartRequest::decode_header(&bad).is_none());

        // Non-zero reserved bytes.
        let mut bad = *header;
        bad[10] = 1;
        assert!(StartRequest::decode_header(&bad).is_none());

        // Zero or oversized folder length.
        let mut bad = *header;
        bad[52..54].copy_from_slice(&0u16.to_le_bytes());
        assert!(StartRequest::decode_header(&bad).is_none());
        bad[52..54].copy_from_slice(&(MAX_FOLDER_BYTES as u16 + 1).to_le_bytes());
        assert!(StartRequest::decode_header(&bad).is_none());

        // Embedded NUL or empty folder rejected on both encode and decode.
        let mut bad_req = sample_request();
        bad_req.folder = String::new();
        assert!(bad_req.encode().is_none());
        bad_req.folder = "C:\\bad\0path".to_owned();
        assert!(bad_req.encode().is_none());
        assert!(StartRequest::from_parts(parsed_header, b"C:\\bad\0path").is_none());
    }

    #[test]
    fn rt_64_start_reply_round_trips_and_rejects_zero_pid_or_corruption() {
        let ok = StartReply::Started { shell_pid: 4242 };
        assert_eq!(StartReply::decode(&ok.encode()), Some(ok));

        let fail = StartReply::Failed;
        assert_eq!(StartReply::decode(&fail.encode()), Some(fail));

        // Encoding `Started { shell_pid: 0 }` degrades safely to `Failed`.
        assert_eq!(StartReply::decode(&StartReply::Started { shell_pid: 0 }.encode()), Some(StartReply::Failed));

        // Raw crafted `Started` with PID 0 is rejected.
        let mut crafted = ok.encode();
        crafted[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(StartReply::decode(&crafted), None);

        // Raw crafted `Failed` with non-zero PID or bad reserved byte is rejected.
        let mut crafted = fail.encode();
        crafted[8..12].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(StartReply::decode(&crafted), None);
        let mut crafted = ok.encode();
        crafted[5] = 1;
        assert_eq!(StartReply::decode(&crafted), None);
    }

    #[test]
    fn rt_64_coalesce_commands_keeps_last_resize_and_prioritizes_close_or_malformed() {
        let s1 = TerminalSize::new(80, 25).expect("s1");
        let s2 = TerminalSize::new(132, 40).expect("s2");
        let mut batch = Vec::new();
        batch.extend_from_slice(&HostCommand::Resize(s1).encode());
        batch.extend_from_slice(&HostCommand::Resize(s2).encode());
        assert_eq!(coalesce_commands(&batch), BatchAction::Resize(s2));

        // Close anywhere in the batch skips all preceding resizes.
        batch.extend_from_slice(&HostCommand::Close.encode());
        assert_eq!(coalesce_commands(&batch), BatchAction::Close);

        // Trailing partial frame fails closed.
        assert_eq!(coalesce_commands(&[OP_RESIZE, 80, 0]), BatchAction::Close);

        // Invalid opcode or invalid size fails closed.
        assert_eq!(coalesce_commands(&[99, 0, 0, 0, 0]), BatchAction::Close);
        assert_eq!(coalesce_commands(&[OP_RESIZE, 1, 0, 1, 0]), BatchAction::Close);
        assert_eq!(coalesce_commands(&[OP_CLOSE, 1, 0, 0, 0]), BatchAction::Close);

        assert_eq!(coalesce_commands(&[]), BatchAction::None);
    }

    #[test]
    fn rt_64_validate_received_handles_rejects_null_pseudo_and_duplicate_handles() {
        assert!(validate_received_handles(0x100, [0x104, 0x108, 0x10c, 0x110, 0x114]));

        // Zero / null.
        assert!(!validate_received_handles(0, [0x104, 0x108, 0x10c, 0x110, 0x114]));
        assert!(!validate_received_handles(0x100, [0, 0x108, 0x10c, 0x110, 0x114]));

        // INVALID_HANDLE_VALUE and pseudo-handles (-1..-6) in 64-bit and 32-bit forms.
        for bad in [u64::MAX, u64::MAX - 1, u64::MAX - 5, u32::MAX as u64, u32::MAX as u64 - 1] {
            assert!(!validate_received_handles(0x100, [bad, 0x108, 0x10c, 0x110, 0x114]), "bad={bad:#x}");
        }

        // Duplicate with `req_read` or among the 5 received handles (double-close prevention).
        assert!(!validate_received_handles(0x100, [0x100, 0x108, 0x10c, 0x110, 0x114]));
        assert!(!validate_received_handles(0x100, [0x104, 0x108, 0x104, 0x110, 0x114]));
        assert!(!validate_received_handles(0x100, [0x104, 0x108, 0x10c, 0x114, 0x114]));
    }

    #[test]
    fn rt_64_format_helper_command_line_rejects_unsafe_paths_and_args() {
        let cmd = format_helper_command_line(r"C:\Program Files\OwnRMM\ownrmm-agent.exe", &["terminal-host"])
            .expect("valid helper cmdline");
        assert_eq!(cmd, r#""C:\Program Files\OwnRMM\ownrmm-agent.exe" terminal-host"#);

        assert!(format_helper_command_line(r"relative\ownrmm-agent.exe", &["terminal-host"]).is_err());
        assert!(format_helper_command_line(r#"C:\bad"quote\ownrmm-agent.exe"#, &["terminal-host"]).is_err());
        assert!(format_helper_command_line(r"C:\Program Files\OwnRMM\ownrmm-agent.exe", &["bad arg"]).is_err());
    }
}
