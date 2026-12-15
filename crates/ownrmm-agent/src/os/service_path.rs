//! Pure Windows service binary path quoting and validation (`TM-39`, `P1.6c`).
//!
//! Unquoted service paths with spaces (e.g., `C:\Program Files\OwnRMM\ownrmm-agent.exe`) are a classic
//! Windows privilege-escalation vector (`C:\Program.exe`). This module formats and verifies the SCM
//! `lpBinaryPathName` string strictly so both install and custody-check paths enforce the exact same rules.

use std::fmt;

/// Maximum accepted length of a Windows path or service command line (well within Win32's 32,767-char cap).
const MAX_WINDOWS_PATH_CHARS: usize = 4_096;

/// Parsed, verified Windows SCM service command line (`lpBinaryPathName`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedServiceCommand {
    /// Absolute path to the executable inside its mandatory double quotes.
    pub exe_path: String,
    /// Optional absolute path to the protected state directory passed via `--state-dir`.
    pub state_dir: Option<String>,
}

/// Failure formatting or verifying a Windows SCM service command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicePathError {
    /// Path or command line is empty or exceeds length bounds.
    InvalidLength,
    /// Executable path is not wrapped in matching double quotes (`TM-39`).
    UnquotedExecutablePath,
    /// Path is not a local absolute Windows drive path (`X:\...`).
    NotAbsoluteDrivePath,
    /// Path contains a forbidden character (NUL, quote, CR/LF, control char, or wildcard).
    ForbiddenCharacter,
    /// Path contains a traversal segment (`.` or `..`).
    TraversalSegment,
    /// Service command does not invoke the `service` subcommand with valid arguments.
    InvalidArguments,
}

impl fmt::Display for ServicePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "service path is empty or too long",
            Self::UnquotedExecutablePath => "service binary path is not quoted",
            Self::NotAbsoluteDrivePath => "path must be a local absolute Windows drive path (e.g. C:\\...)",
            Self::ForbiddenCharacter => "path contains a forbidden quote, control, or wildcard character",
            Self::TraversalSegment => "path contains a `.` or `..` traversal segment",
            Self::InvalidArguments => "service command line must invoke `service` with valid quoted arguments",
        })
    }
}

impl std::error::Error for ServicePathError {}

/// Validates that `path` is a safe local absolute Windows path (e.g. `C:\Program Files\OwnRMM\ownrmm-agent.exe`).
///
/// Refuses UNC paths (`\\server\share`), relative paths, drive-relative paths (`C:foo`), forward slashes,
/// embedded quotes, control characters, wildcards, and `.` / `..` traversal components.
///
/// # Errors
///
/// Returns [`ServicePathError`] if any rule is violated.
pub fn validate_windows_local_path(path: &str) -> Result<(), ServicePathError> {
    if path.is_empty() || path.len() > MAX_WINDOWS_PATH_CHARS {
        return Err(ServicePathError::InvalidLength);
    }
    let bytes = path.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(ServicePathError::NotAbsoluteDrivePath);
    }
    // Reject trailing backslash on file/directory config paths that would escape a closing quote (`\"`).
    if path.ends_with('\\') {
        return Err(ServicePathError::ForbiddenCharacter);
    }
    for ch in path.chars() {
        if ch.is_control() || matches!(ch, '"' | '/' | '*' | '?' | '<' | '>' | '|') {
            return Err(ServicePathError::ForbiddenCharacter);
        }
    }
    // After `X:\`, no additional `:` (alternate data streams or malformed drive letters).
    if path[3..].contains(':') {
        return Err(ServicePathError::ForbiddenCharacter);
    }
    for segment in path[3..].split('\\') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ServicePathError::TraversalSegment);
        }
    }
    Ok(())
}

/// Formats a strictly quoted SCM `lpBinaryPathName` for the OwnRMM Windows service (`TM-39`).
///
/// # Errors
///
/// Returns [`ServicePathError`] if `exe_path` or `state_dir` fails [`validate_windows_local_path`].
pub fn format_quoted_service_command(exe_path: &str, state_dir: Option<&str>) -> Result<String, ServicePathError> {
    validate_windows_local_path(exe_path)?;
    match state_dir {
        Some(dir) => {
            validate_windows_local_path(dir)?;
            Ok(format!("\"{exe_path}\" service --state-dir \"{dir}\""))
        }
        None => Ok(format!("\"{exe_path}\" service")),
    }
}

/// Verifies an SCM `lpBinaryPathName` string read back from Windows (`QueryServiceConfigW`).
///
/// Requires the executable path to be wrapped in double quotes, rejects unquoted paths or stray arguments,
/// and validates both the executable path and optional `--state-dir` path.
///
/// # Errors
///
/// Returns [`ServicePathError`] if the command line is unquoted or malformed.
pub fn verify_quoted_service_command(cmd: &str) -> Result<ParsedServiceCommand, ServicePathError> {
    if cmd.is_empty() || cmd.len() > MAX_WINDOWS_PATH_CHARS * 2 {
        return Err(ServicePathError::InvalidLength);
    }
    let Some(after_open) = cmd.strip_prefix('"') else {
        return Err(ServicePathError::UnquotedExecutablePath);
    };
    let Some((exe_path, rest)) = after_open.split_once('"') else {
        return Err(ServicePathError::UnquotedExecutablePath);
    };
    validate_windows_local_path(exe_path)?;

    if rest == " service" {
        return Ok(ParsedServiceCommand { exe_path: exe_path.to_owned(), state_dir: None });
    }
    if let Some(after_flag) = rest.strip_prefix(" service --state-dir \"")
        && let Some(dir) = after_flag.strip_suffix('"')
    {
        validate_windows_local_path(dir)?;
        return Ok(ParsedServiceCommand { exe_path: exe_path.to_owned(), state_dir: Some(dir.to_owned()) });
    }
    Err(ServicePathError::InvalidArguments)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tm_39_service_command_always_quotes_executable_and_state_dir() {
        let exe = r"C:\Program Files\OwnRMM\ownrmm-agent.exe";
        let state = r"C:\ProgramData\OwnRMM";

        let cmd = format_quoted_service_command(exe, None).unwrap();
        assert_eq!(cmd, "\"C:\\Program Files\\OwnRMM\\ownrmm-agent.exe\" service");
        assert_eq!(
            verify_quoted_service_command(&cmd).unwrap(),
            ParsedServiceCommand { exe_path: exe.to_owned(), state_dir: None }
        );

        let cmd_state = format_quoted_service_command(exe, Some(state)).unwrap();
        assert_eq!(
            cmd_state,
            "\"C:\\Program Files\\OwnRMM\\ownrmm-agent.exe\" service --state-dir \"C:\\ProgramData\\OwnRMM\""
        );
        assert_eq!(
            verify_quoted_service_command(&cmd_state).unwrap(),
            ParsedServiceCommand { exe_path: exe.to_owned(), state_dir: Some(state.to_owned()) }
        );
    }

    #[test]
    fn tm_39_unquoted_unc_traversal_and_injected_paths_are_rejected() {
        // Unquoted path with spaces must be refused.
        assert_eq!(
            verify_quoted_service_command(r"C:\Program Files\OwnRMM\ownrmm-agent.exe service"),
            Err(ServicePathError::UnquotedExecutablePath)
        );
        // UNC path must be refused.
        assert_eq!(
            format_quoted_service_command(r"\\attacker\share\ownrmm-agent.exe", None),
            Err(ServicePathError::NotAbsoluteDrivePath)
        );
        // Relative and drive-relative paths must be refused.
        assert_eq!(
            format_quoted_service_command("ownrmm-agent.exe", None),
            Err(ServicePathError::NotAbsoluteDrivePath)
        );
        assert_eq!(
            format_quoted_service_command(r"C:OwnRMM\ownrmm-agent.exe", None),
            Err(ServicePathError::NotAbsoluteDrivePath)
        );
        // Traversal segments must be refused.
        assert_eq!(
            format_quoted_service_command(r"C:\Program Files\OwnRMM\..\evil\ownrmm-agent.exe", None),
            Err(ServicePathError::TraversalSegment)
        );
        // Embedded quotes, trailing backslash, alternate data stream, and control chars must be refused.
        assert_eq!(
            format_quoted_service_command("C:\\Program Files\\OwnRMM\\a\"b.exe", None),
            Err(ServicePathError::ForbiddenCharacter)
        );
        assert_eq!(
            format_quoted_service_command(r"C:\ProgramData\OwnRMM\", None),
            Err(ServicePathError::ForbiddenCharacter)
        );
        assert_eq!(
            format_quoted_service_command(r"C:\Program Files\OwnRMM\ownrmm-agent.exe:stream", None),
            Err(ServicePathError::ForbiddenCharacter)
        );
        // Stray CLI arguments (e.g. token injection) must be refused.
        assert_eq!(
            verify_quoted_service_command("\"C:\\Program Files\\OwnRMM\\ownrmm-agent.exe\" service --token leaked"),
            Err(ServicePathError::InvalidArguments)
        );
    }
}
