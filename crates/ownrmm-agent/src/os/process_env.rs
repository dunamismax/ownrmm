//! Portable Windows process-launch builders and validators (`PR-71`, `PR-135`, `PR-138`, `PR-144`, `PR-150`,
//! `TM-15`, `TM-49`, `P1.6g`).
//!
//! Pure, zero-`unsafe`, OS-independent helpers shared by the Windows Session 0 runner and tested on every
//! platform in CI (Linux, macOS, and Windows).

use std::collections::BTreeMap;
use std::fmt;

use ownrmm_proto::job::{Interpreter, has_case_insensitive_env_collision, is_reserved_env_name, is_valid_env_name};
use ownrmm_proto::limits::SCRIPT_BODY_BYTES;
use ownrmm_proto::terminal::TerminalShell;

/// UTF-8 byte-order mark required by Windows PowerShell 5.1 to parse UTF-8 `.ps1` files (`PR-135`).
pub const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Standard Windows `PATHEXT` set in the controlled base environment (`PR-138`, `PR-150`).
pub const WINDOWS_FIXED_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";

/// Typed validation error for Windows process launch inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessEnvError {
    /// Interpreter is not supported on Windows (`PR-138`).
    UnsupportedInterpreter,
    /// Non-empty positional arguments supplied to `powershell` or `cmd` on Windows (`PR-135`).
    NonEmptyWindowsArgs,
    /// Too many environment parameters (`> 64`, `PR-71`).
    TooManyEnvVars,
    /// Parameter name violated `PR-71` syntax.
    InvalidEnvName,
    /// Parameter value exceeded 4,096 bytes or contained an embedded NUL (`PR-71`, `PR-72`).
    InvalidEnvValue,
    /// Parameter name is reserved by `PR-150` or collides with the fixed base environment.
    ReservedEnvName,
    /// Two parameter names collide after ASCII case folding (`PR-135`, `PR-150`).
    CaseInsensitiveCollision,
    /// Interpreter, system, or script path contained invalid characters (`"`, `\0`, `\r`, `\n`, or relative).
    InvalidPath,
    /// Script body exceeded size limit or contained an embedded NUL (`PR-71`).
    InvalidScriptBody,
}

impl fmt::Display for ProcessEnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedInterpreter => "interpreter is not supported on Windows",
            Self::NonEmptyWindowsArgs => "Windows powershell/cmd scripts accept parameters through env only (PR-135)",
            Self::TooManyEnvVars => "environment parameter count exceeds 64",
            Self::InvalidEnvName => "invalid environment variable name",
            Self::InvalidEnvValue => "invalid environment variable value",
            Self::ReservedEnvName => "environment variable name is reserved (PR-150)",
            Self::CaseInsensitiveCollision => "environment variable names collide case-insensitively on Windows",
            Self::InvalidPath => "invalid Windows executable or script path",
            Self::InvalidScriptBody => "invalid script body (oversized or contains NUL)",
        })
    }
}

impl std::error::Error for ProcessEnvError {}

fn check_safe_windows_path(path: &str) -> Result<(), ProcessEnvError> {
    if path.is_empty() || path.len() > 4096 {
        return Err(ProcessEnvError::InvalidPath);
    }
    if path.bytes().any(|b| matches!(b, 0 | b'"' | b'\r' | b'\n')) {
        return Err(ProcessEnvError::InvalidPath);
    }
    let bytes = path.as_bytes();
    let is_drive_abs = bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    if !is_drive_abs {
        return Err(ProcessEnvError::InvalidPath);
    }
    Ok(())
}

/// Derives the fixed Windows interpreter executable path under `system_dir` (`GetSystemDirectoryW`),
/// never consulting `PATH` or `ComSpec` (`PR-138`, `TM-49`).
pub fn fixed_interpreter_path(system_dir: &str, interpreter: Interpreter) -> Result<String, ProcessEnvError> {
    let trimmed = system_dir.trim_end_matches('\\');
    check_safe_windows_path(trimmed)?;
    match interpreter {
        Interpreter::Powershell => Ok(format!(r"{trimmed}\WindowsPowerShell\v1.0\powershell.exe")),
        Interpreter::Cmd => Ok(format!(r"{trimmed}\cmd.exe")),
        _ => Err(ProcessEnvError::UnsupportedInterpreter),
    }
}

/// Builds the fixed command line for Windows PowerShell 5.1 (`PR-135`, `PR-138`, `PR-144` item 7).
///
/// Contains ONLY the verified interpreter path, fixed options (`-NoProfile -NonInteractive -ExecutionPolicy
/// Bypass -File`), and the agent-chosen `.ps1` script path. Zero frame-supplied arguments or parameters are
/// ever placed on the command line.
pub fn format_powershell_command_line(exe_path: &str, script_path: &str) -> Result<String, ProcessEnvError> {
    check_safe_windows_path(exe_path)?;
    check_safe_windows_path(script_path)?;
    if !script_path.to_ascii_lowercase().ends_with(".ps1") {
        return Err(ProcessEnvError::InvalidPath);
    }
    Ok(format!("\"{exe_path}\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{script_path}\""))
}

/// Builds the fixed command line for `cmd.exe` (`PR-135`, `PR-138`, `PR-144` item 7).
///
/// Uses `/d` (disable AutoRun registry commands), `/q` (turn echo off so expanded `%SECRET%` values are not
/// echoed), and `/s /c ""script_path""` so `cmd.exe` strips the outer quote pair and executes the quoted script
/// path reliably whether or not the path contains spaces or parentheses. Zero parameters are ever spliced.
pub fn format_cmd_command_line(exe_path: &str, script_path: &str) -> Result<String, ProcessEnvError> {
    check_safe_windows_path(exe_path)?;
    check_safe_windows_path(script_path)?;
    if !script_path.to_ascii_lowercase().ends_with(".cmd") {
        return Err(ProcessEnvError::InvalidPath);
    }
    Ok(format!("\"{exe_path}\" /d /q /s /c \"\"{script_path}\"\""))
}

/// Prepares the staged execution bytes for `run.ps1` or `run.cmd` from the verified journaled script bytes
/// (`PR-135`).
///
/// - For `powershell`: guarantees a single leading UTF-8 BOM (`EF BB BF`) so Windows PowerShell 5.1 reads
///   UTF-8 scripts accurately.
/// - For `cmd`: strips any leading UTF-8 BOM (`cmd.exe` treats a BOM as part of the first command name) and
///   normalizes line endings to CRLF (`\r\n`) so batch labels and `goto` behave consistently on Windows.
pub fn prepare_staged_script_bytes(interpreter: Interpreter, raw: &[u8]) -> Result<Vec<u8>, ProcessEnvError> {
    let body = raw.strip_prefix(&UTF8_BOM).unwrap_or(raw);
    if body.len() > SCRIPT_BODY_BYTES || body.contains(&0) {
        return Err(ProcessEnvError::InvalidScriptBody);
    }
    match interpreter {
        Interpreter::Powershell => {
            let mut out = Vec::with_capacity(UTF8_BOM.len().saturating_add(body.len()));
            out.extend_from_slice(&UTF8_BOM);
            out.extend_from_slice(body);
            Ok(out)
        }
        Interpreter::Cmd => {
            let mut out = Vec::with_capacity(body.len().saturating_add(64));
            let mut i = 0usize;
            while i < body.len() {
                match body[i] {
                    b'\r' => {
                        out.extend_from_slice(b"\r\n");
                        if i + 1 < body.len() && body[i + 1] == b'\n' {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    b'\n' => {
                        out.extend_from_slice(b"\r\n");
                        i += 1;
                    }
                    b => {
                        out.push(b);
                        i += 1;
                    }
                }
            }
            Ok(out)
        }
        _ => Err(ProcessEnvError::UnsupportedInterpreter),
    }
}

/// Builds the fixed, controlled Windows base environment from trusted OS-reported paths and per-job protected
/// directories (`PR-138`, `PR-150`, `TM-49`).
///
/// Never inherits the parent process's `PATH`, `ComSpec`, `PSModulePath`, `TEMP`, or any user-controlled
/// environment variable.
pub fn build_windows_base_env(
    system_dir: &str,
    computer_name: &str,
    job_temp_dir: &str,
    user_profile_dir: &str,
    arch: &str,
    processor_count: u32,
) -> Result<BTreeMap<String, String>, ProcessEnvError> {
    let sys_dir = system_dir.trim_end_matches('\\');
    check_safe_windows_path(sys_dir)?;
    check_safe_windows_path(job_temp_dir)?;
    check_safe_windows_path(user_profile_dir)?;

    let (sys_root, _) = sys_dir.rsplit_once('\\').ok_or(ProcessEnvError::InvalidPath)?;
    if sys_root.len() < 3 {
        return Err(ProcessEnvError::InvalidPath);
    }
    let sys_drive = &sys_dir[..2];

    let fixed_path = format!(r"{sys_dir};{sys_root};{sys_dir}\Wbem;{sys_dir}\WindowsPowerShell\v1.0\");
    let comspec = format!(r"{sys_dir}\cmd.exe");
    let ps_module_path = format!(r"{sys_dir}\WindowsPowerShell\v1.0\Modules");
    let clean_computer = if computer_name.is_empty() || computer_name.contains('\0') {
        "WINDOWS".to_owned()
    } else {
        computer_name.to_owned()
    };

    let mut base = BTreeMap::new();
    base.insert("ALLUSERSPROFILE".to_owned(), format!(r"{sys_drive}\ProgramData"));
    base.insert("APPDATA".to_owned(), format!(r"{user_profile_dir}\AppData\Roaming"));
    base.insert("CommonProgramFiles".to_owned(), format!(r"{sys_drive}\Program Files\Common Files"));
    base.insert("CommonProgramFiles(x86)".to_owned(), format!(r"{sys_drive}\Program Files (x86)\Common Files"));
    base.insert("CommonProgramW6432".to_owned(), format!(r"{sys_drive}\Program Files\Common Files"));
    base.insert("COMPUTERNAME".to_owned(), clean_computer);
    base.insert("ComSpec".to_owned(), comspec);
    base.insert("LOCALAPPDATA".to_owned(), format!(r"{user_profile_dir}\AppData\Local"));
    base.insert("NoDefaultCurrentDirectoryInExePath".to_owned(), "1".to_owned());
    base.insert("NUMBER_OF_PROCESSORS".to_owned(), processor_count.max(1).to_string());
    base.insert("OS".to_owned(), "Windows_NT".to_owned());
    base.insert("Path".to_owned(), fixed_path);
    base.insert("PATHEXT".to_owned(), WINDOWS_FIXED_PATHEXT.to_owned());
    base.insert("PROCESSOR_ARCHITECTURE".to_owned(), arch.to_owned());
    base.insert("ProgramData".to_owned(), format!(r"{sys_drive}\ProgramData"));
    base.insert("ProgramFiles".to_owned(), format!(r"{sys_drive}\Program Files"));
    base.insert("ProgramFiles(x86)".to_owned(), format!(r"{sys_drive}\Program Files (x86)"));
    base.insert("ProgramW6432".to_owned(), format!(r"{sys_drive}\Program Files"));
    base.insert("PSModulePath".to_owned(), ps_module_path);
    base.insert("PUBLIC".to_owned(), format!(r"{sys_drive}\Users\Public"));
    base.insert("SystemDrive".to_owned(), sys_drive.to_owned());
    base.insert("SystemRoot".to_owned(), sys_root.to_owned());
    base.insert("TEMP".to_owned(), job_temp_dir.to_owned());
    base.insert("TMP".to_owned(), job_temp_dir.to_owned());
    base.insert("USERPROFILE".to_owned(), user_profile_dir.to_owned());
    base.insert("windir".to_owned(), sys_root.to_owned());
    Ok(base)
}

/// The environment of a terminal (`RT-32`): that of a script, but with everything that a shell keeps in the terminal's own
/// folder, and with no search for a program in the current directory.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn terminal_environment(mut base: BTreeMap<String, String>, folder: &str) -> BTreeMap<String, String> {
    for name in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA"] {
        base.insert(name.to_owned(), folder.to_owned());
    }
    base.insert("NoDefaultCurrentDirectoryInExePath".to_owned(), "1".to_owned());
    base
}

/// The fixed command line of a terminal's shell (`RT-31`). The one path in it is the agent's own.
///
/// # Errors
///
/// [`ProcessEnvError::InvalidPath`] if that path has a character that would need quoting.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn format_terminal_command_line(
    exe_path: &str,
    shell: TerminalShell,
    folder: &str,
) -> Result<String, ProcessEnvError> {
    check_safe_windows_path(exe_path)?;
    match shell {
        TerminalShell::Cmd => Ok(format!("\"{exe_path}\" /d")),
        TerminalShell::Powershell => {
            check_safe_windows_path(folder)?;
            let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b":\\.-_~".contains(&byte);
            if !folder.bytes().all(is_plain) {
                return Err(ProcessEnvError::InvalidPath);
            }
            Ok(format!(
                "\"{exe_path}\" -NoLogo -NoProfile -NoExit -Command Set-PSReadLineOption -HistorySaveStyle SaveNothing \
                 -HistorySavePath {folder}\\history.txt"
            ))
        }
    }
}

/// Validates script arguments and environment parameters for Windows (`PR-71`, `PR-72`, `PR-135`, `PR-150`).
pub fn validate_windows_process_params(
    interpreter: Interpreter,
    args: &[String],
    param_env: &BTreeMap<String, String>,
    base_env: &BTreeMap<String, String>,
) -> Result<(), ProcessEnvError> {
    if !matches!(interpreter, Interpreter::Powershell | Interpreter::Cmd) {
        return Err(ProcessEnvError::UnsupportedInterpreter);
    }
    if !args.is_empty() {
        return Err(ProcessEnvError::NonEmptyWindowsArgs);
    }
    if param_env.len() > 64 {
        return Err(ProcessEnvError::TooManyEnvVars);
    }
    if has_case_insensitive_env_collision(param_env.keys().map(String::as_str)) {
        return Err(ProcessEnvError::CaseInsensitiveCollision);
    }
    for (name, value) in param_env {
        if !is_valid_env_name(name) {
            return Err(ProcessEnvError::InvalidEnvName);
        }
        if value.len() > 4096 || value.contains('\0') {
            return Err(ProcessEnvError::InvalidEnvValue);
        }
        if is_reserved_env_name(name) {
            return Err(ProcessEnvError::ReservedEnvName);
        }
        if base_env.keys().any(|base_key| base_key.eq_ignore_ascii_case(name)) {
            return Err(ProcessEnvError::ReservedEnvName);
        }
    }
    Ok(())
}

/// Encodes `base_env` plus validated `param_env` into a Win32 `CREATE_UNICODE_ENVIRONMENT` UTF-16 block:
/// sorted case-insensitively in ascending name order, each entry `NAME=VALUE\0`, ending with a final `\0`
/// (`PR-135`, `PR-138`, `PR-150`).
///
/// Empty values (`NAME=""`) are preserved verbatim as `NAME=\0`.
pub fn build_unicode_environment_block(
    base_env: &BTreeMap<String, String>,
    param_env: &BTreeMap<String, String>,
) -> Result<Vec<u16>, ProcessEnvError> {
    let mut entries: Vec<(&str, &str)> = Vec::with_capacity(base_env.len().saturating_add(param_env.len()));
    for (k, v) in base_env {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(ProcessEnvError::InvalidEnvValue);
        }
        entries.push((k.as_str(), v.as_str()));
    }
    for (k, v) in param_env {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(ProcessEnvError::InvalidEnvValue);
        }
        entries.push((k.as_str(), v.as_str()));
    }

    // Microsoft docs (`CreateProcessW`): ANSI/Unicode environment blocks must be sorted case-insensitively
    // by variable name in ascending ordinal order.
    entries.sort_by(|(a, _), (b, _)| {
        a.bytes().map(|c| c.to_ascii_uppercase()).cmp(b.bytes().map(|c| c.to_ascii_uppercase()))
    });

    // Reject any duplicate names after sorting (defense in depth).
    for pair in entries.windows(2) {
        if let [(first, _), (second, _)] = pair
            && first.eq_ignore_ascii_case(second)
        {
            return Err(ProcessEnvError::CaseInsensitiveCollision);
        }
    }

    let mut block = Vec::new();
    for (k, v) in entries {
        block.extend(k.encode_utf16());
        block.push(u16::from(b'='));
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_base() -> BTreeMap<String, String> {
        build_windows_base_env(
            r"C:\Windows\System32",
            "LAB-WIN11",
            r"C:\ProgramData\OwnRMM\jobs\job1\tmp",
            r"C:\Windows\System32\config\systemprofile",
            "AMD64",
            4,
        )
        .expect("sample base env")
    }

    #[test]
    fn pr_138_fixed_interpreter_paths_never_use_path_or_env() {
        assert_eq!(
            fixed_interpreter_path(r"C:\Windows\System32", Interpreter::Powershell).expect("ps path"),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
        assert_eq!(
            fixed_interpreter_path(r"C:\Windows\System32\", Interpreter::Cmd).expect("cmd path"),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            fixed_interpreter_path(r"C:\Windows\System32", Interpreter::Bash),
            Err(ProcessEnvError::UnsupportedInterpreter)
        );
        assert_eq!(fixed_interpreter_path(r"relative\System32", Interpreter::Cmd), Err(ProcessEnvError::InvalidPath));
    }

    #[test]
    fn pr_135_pr_144_command_lines_use_fixed_options_and_never_splice_params() {
        let ps = format_powershell_command_line(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\ProgramData\OwnRMM\jobs\abc\run.ps1",
        )
        .expect("ps cmdline");
        assert_eq!(
            ps,
            r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\ProgramData\OwnRMM\jobs\abc\run.ps1""#
        );

        let cmd = format_cmd_command_line(r"C:\Windows\System32\cmd.exe", r"C:\ProgramData\OwnRMM\jobs\abc\run.cmd")
            .expect("cmd cmdline");
        assert_eq!(cmd, r#""C:\Windows\System32\cmd.exe" /d /q /s /c ""C:\ProgramData\OwnRMM\jobs\abc\run.cmd"""#);

        // Wrong extension or embedded quote refused.
        assert_eq!(
            format_powershell_command_line(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r"C:\a\script"
            ),
            Err(ProcessEnvError::InvalidPath)
        );
        assert_eq!(
            format_cmd_command_line(r"C:\Windows\System32\cmd.exe", r#"C:\a\"evil.cmd"#),
            Err(ProcessEnvError::InvalidPath)
        );
    }

    #[test]
    fn rt_31_rt_32_a_terminal_has_a_fixed_command_and_a_folder_of_its_own() {
        let folder = r"C:\ProgramData\OwnRMM\state\terminals\0123456789abcdef";
        let exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        assert_eq!(
            format_terminal_command_line(exe, TerminalShell::Powershell, folder).expect("a command"),
            format!(
                "\"{exe}\" -NoLogo -NoProfile -NoExit -Command Set-PSReadLineOption -HistorySaveStyle SaveNothing \
                 -HistorySavePath {folder}\\history.txt"
            )
        );
        let cmd = r"C:\Windows\System32\cmd.exe";
        assert_eq!(
            format_terminal_command_line(cmd, TerminalShell::Cmd, folder).expect("a command"),
            format!("\"{cmd}\" /d")
        );
        for bad in [r"C:\a b", r"C:\a;calc", r"C:\a$x", r"C:\a`b", r"C:\a'b", r"C:\ä", r"..\a", ""] {
            assert!(format_terminal_command_line(exe, TerminalShell::Powershell, bad).is_err(), "{bad}");
        }
        let (base, environment) = (sample_base(), terminal_environment(sample_base(), folder));
        for name in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA"] {
            assert_eq!(environment[name], folder);
        }
        assert_eq!(environment["NoDefaultCurrentDirectoryInExePath"], "1");
        assert_eq!(environment.len(), base.len());
        assert_eq!((&environment["Path"], &environment["USERPROFILE"]), (&base["Path"], &base["USERPROFILE"]));
    }

    #[test]
    fn pr_135_staged_script_bytes_handle_ps1_bom_and_cmd_crlf_without_bom() {
        // PowerShell adds BOM once and preserves UTF-8 Unicode.
        let ps_no_bom = prepare_staged_script_bytes(Interpreter::Powershell, "Write-Output 'café 日本語'\n".as_bytes())
            .expect("ps staged");
        assert!(ps_no_bom.starts_with(&UTF8_BOM));
        assert_eq!(&ps_no_bom[3..], "Write-Output 'café 日本語'\n".as_bytes());

        // Already-BOM-prefixed script does not get double BOM.
        let ps_with_bom = prepare_staged_script_bytes(Interpreter::Powershell, &ps_no_bom).expect("ps idempotent");
        assert_eq!(ps_with_bom, ps_no_bom);

        // CMD strips any BOM and normalizes LF/CR/CRLF to CRLF.
        let cmd_raw = b"\xEF\xBB\xBF@echo off\necho line1\r\necho line2\recho line3";
        let cmd_staged = prepare_staged_script_bytes(Interpreter::Cmd, cmd_raw).expect("cmd staged");
        assert!(!cmd_staged.starts_with(&UTF8_BOM));
        assert_eq!(cmd_staged, b"@echo off\r\necho line1\r\necho line2\r\necho line3");

        // Embedded NUL refused.
        assert_eq!(prepare_staged_script_bytes(Interpreter::Cmd, b"echo \0"), Err(ProcessEnvError::InvalidScriptBody));
    }

    #[test]
    fn pr_135_pr_150_rejects_args_reserved_names_prefixes_and_case_collisions() {
        let base = sample_base();

        // Non-empty args refused for both powershell and cmd.
        assert_eq!(
            validate_windows_process_params(Interpreter::Powershell, &["arg1".to_owned()], &BTreeMap::new(), &base),
            Err(ProcessEnvError::NonEmptyWindowsArgs)
        );
        assert_eq!(
            validate_windows_process_params(Interpreter::Cmd, &["arg1".to_owned()], &BTreeMap::new(), &base),
            Err(ProcessEnvError::NonEmptyWindowsArgs)
        );

        // Exact reserved names (any case) and prefixes (any case) refused.
        for bad in [
            "PATH",
            "path",
            "ComSpec",
            "PSModulePath",
            "PSExecutionPolicyPreference",
            "SystemRoot",
            "windir",
            "TEMP",
            "tmp",
            "COR_ENABLE_PROFILING",
            "complus_profapi",
            "DOTNET_STARTUP_HOOKS",
            "POWERSHELL_TELEMETRY_OPTOUT",
            "OWNRMM_ENROLL_TOKEN",
            "ownrmm_secret",
        ] {
            let mut env = BTreeMap::new();
            env.insert(bad.to_owned(), "evil".to_owned());
            assert_eq!(
                validate_windows_process_params(Interpreter::Powershell, &[], &env, &base),
                Err(ProcessEnvError::ReservedEnvName),
                "expected {bad} to be rejected"
            );
        }

        // Case-insensitive collision within param_env refused.
        let mut collide = BTreeMap::new();
        collide.insert("TargetName".to_owned(), "a".to_owned());
        collide.insert("targetname".to_owned(), "b".to_owned());
        assert_eq!(
            validate_windows_process_params(Interpreter::Cmd, &[], &collide, &base),
            Err(ProcessEnvError::CaseInsensitiveCollision)
        );
    }

    #[test]
    fn tm_15_unicode_empty_and_shell_metacharacters_round_trip_in_sorted_utf16_env_block() {
        let base = sample_base();
        let mut params = BTreeMap::new();
        params.insert("EMPTY_VAL".to_owned(), String::new());
        params.insert("UNICODE_VAL".to_owned(), "café-日本語-🚀-Ω".to_owned());
        params.insert("META_VAL".to_owned(), r#"& | > < ^ % ! $ ( ) ; ` ' " $(calc) %COMSPEC%"#.to_owned());

        validate_windows_process_params(Interpreter::Powershell, &[], &params, &base).expect("valid params");
        let block = build_unicode_environment_block(&base, &params).expect("utf16 block");

        // Must end with double NUL terminator.
        assert!(block.len() >= 2);
        assert_eq!(block[block.len() - 1], 0);
        assert_eq!(block[block.len() - 2], 0);

        // Decode entries and verify ascending case-insensitive sort and exact preservation of values.
        let entries: Vec<String> = block[..block.len() - 1]
            .split(|&u| u == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        let keys: Vec<String> =
            entries.iter().map(|e| e.split_once('=').expect("KEY=VAL").0.to_ascii_uppercase()).collect();
        let mut sorted_keys = keys.clone();
        sorted_keys.sort();
        assert_eq!(keys, sorted_keys, "Win32 Unicode env block must be sorted case-insensitively");

        assert!(entries.contains(&"EMPTY_VAL=".to_owned()), "empty value must be preserved");
        assert!(entries.contains(&"UNICODE_VAL=café-日本語-🚀-Ω".to_owned()), "Unicode must be preserved");
        assert!(
            entries.contains(&r#"META_VAL=& | > < ^ % ! $ ( ) ; ` ' " $(calc) %COMSPEC%"#.to_owned()),
            "shell metacharacters must be preserved verbatim as data"
        );
    }

    #[test]
    fn tm_49_pr_150_build_windows_base_env_sets_no_default_current_directory_in_exe_path() {
        let base = sample_base();
        assert_eq!(
            base.get("NoDefaultCurrentDirectoryInExePath").map(String::as_str),
            Some("1"),
            "TM-49/PR-150: script base env must disable CWD-before-PATH executable search"
        );
        for bad in [
            "NoDefaultCurrentDirectoryInExePath",
            "nodefaultcurrentdirectoryinexepath",
            "CORECLR_ENABLE_PROFILING",
            "CORECLR_PROFILER_PATH",
        ] {
            let mut env = BTreeMap::new();
            env.insert(bad.to_owned(), "0".to_owned());
            assert_eq!(
                validate_windows_process_params(Interpreter::Cmd, &[], &env, &base),
                Err(ProcessEnvError::ReservedEnvName),
                "PR-150 must reject {bad}"
            );
        }
    }
}
