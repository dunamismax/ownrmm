//! Portable uninstall actor classification, custody-staged request codecs, and detached cleanup
//! path safety checks (`P2.6f`, `PR-135`, `PR-138`, `PR-183` to `PR-185`, `TM-39`, `AL-2`).
//!
//! Zero `unsafe` and zero OS `cfg`: runs and is unit-tested identically on macOS, Linux, and Windows.

use std::collections::BTreeMap;
use std::fmt;

use ownrmm_agent_core::uninstall::{
    LocalUninstallRequest, MAX_UNINSTALL_RECEIPT_TIMEOUT_MS, MIN_UNINSTALL_RECEIPT_TIMEOUT_MS, UninstallReportOutcome,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::uninstall::{
    DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS, UninstallAckStatus, UninstallActorKind, UninstallActorReport,
    UninstallMechanism, UninstallRejectReason, sanitize_actor_name, sanitize_actor_sid,
};

/// Well-known Windows SID for `NT AUTHORITY\SYSTEM` (`LocalSystem`).
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// Relative filename inside the protected state directory for a staged local uninstall report request
/// written by an Administrator uninstaller and consumed by the `LocalSystem` service (`PR-184`, `TM-39`).
pub const STAGED_UNINSTALL_REQUEST_PATH: &str = "uninstall-report.request";

/// Relative filename inside the protected state directory for the secret-free outcome status written by
/// the `LocalSystem` service after handling [`STAGED_UNINSTALL_REQUEST_PATH`].
pub const STAGED_UNINSTALL_STATUS_PATH: &str = "uninstall-report.status";

/// Relative filename inside the protected state directory for the built-in detached remote-uninstall
/// cleanup script (`PR-183`, `PR-135`, `PR-138`).
pub const DETACHED_CLEANUP_SCRIPT_REL_PATH: &str = "cleanup.ps1";

/// Maximum accepted byte length of [`STAGED_UNINSTALL_REQUEST_PATH`] (`4 KiB`).
pub const MAX_STAGED_UNINSTALL_REQUEST_BYTES: usize = 4_096;

/// Maximum accepted byte length of [`STAGED_UNINSTALL_STATUS_PATH`] (`1 KiB`).
pub const MAX_STAGED_UNINSTALL_STATUS_BYTES: usize = 1_024;

/// Maximum age of a staged uninstall request before the `LocalSystem` service treats it as stale and
/// discards it without reporting (`5 minutes`).
pub const STAGED_UNINSTALL_MAX_AGE_MS: u64 = 5 * 60 * 1_000;

/// Compile-time constant PowerShell 5.1 cleanup script spawned detached by `LocalSystem` after a confirmed
/// remote `agent.uninstall` (`PR-183`, `PR-185`, `PR-135`, `PR-138`, `TM-39`).
///
/// Zero runtime strings are ever interpolated into this script: target PID and custody-verified paths arrive
/// strictly through the explicit minimal Unicode environment block (`OWNRMM_CLEANUP_*`). It deletes one
/// program file and its empty folder and nothing else: the package removes itself, and the agent's own program clears the
/// state folder (`PK-22`). What it cannot be sure about stays, without a service, keys or an identity.
pub const DETACHED_CLEANUP_SCRIPT_PS1: &str = r#"#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$stateDir = $env:OWNRMM_CLEANUP_STATE_DIR
$installDir = $env:OWNRMM_CLEANUP_INSTALL_DIR
$exePath = $env:OWNRMM_CLEANUP_EXE_PATH

if ($env:OWNRMM_CLEANUP_PID -match '^[1-9][0-9]*$') {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while (([DateTime]::UtcNow -lt $deadline) -and (Get-Process -Id ([int]$env:OWNRMM_CLEANUP_PID) -ErrorAction SilentlyContinue)) {
        Start-Sleep -Milliseconds 200
    }
}

# An agent that a package installed is removed as that package, or Windows would go on listing it. The package deletes
# everything itself, so this script deletes nothing then, whatever becomes of it. The code is the package's upgrade code.
# 1618 means that another installation is running. One that takes this PC for a new agent takes the mark away. A package
# always keeps its state here, so an agent with another folder is not the package's.
$products = @()
if ($stateDir -eq 'C:\ProgramData\OwnRMM') {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $products = @($installer.GetType().InvokeMember('RelatedProducts', 'GetProperty', $null, $installer, @('{870CF0AA-9599-4626-90F3-B62EA66927A6}')))
}
foreach ($code in $products) {
    if ($code -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { continue }
    for ($attempt = 0; ($attempt -lt 40) -and (Test-Path -LiteralPath (Join-Path $stateDir 'removal.pending')); $attempt++) {
        $removal = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList '/x', $code, '/qn', '/norestart' -Wait -PassThru
        if ($removal.ExitCode -ne 1618) { break }
        Start-Sleep -Seconds 15
    }
}
if ($products.Count -gt 0) { exit 0 }

# The unsigned scripts installed it. Its own program clears the state folder, because standard users can reach what is
# around that folder. It says 0 only when all of it is gone and no installation came in between, and has then given itself
# another name, so that a program that is installed from now on is not the one that goes. This script deletes one file and
# one empty folder, both under Program Files.
if ([string]::IsNullOrWhiteSpace($exePath)) { exit 0 }
& $exePath msi finish-console-removal --state-dir $stateDir
if ($LASTEXITCODE -ne 0) { exit 0 }
for ($attempt = 0; $attempt -lt 25; $attempt++) {
    try { [System.IO.File]::Delete("$exePath.removed"); break } catch { Start-Sleep -Milliseconds 300 }
}
# Another agent on this PC runs the same program. It needs it under its own name.
if ([System.IO.File]::Exists("$exePath.removed") -and -not [System.IO.File]::Exists($exePath)) { [System.IO.File]::Move("$exePath.removed", $exePath); exit 0 }
if (-not [string]::IsNullOrWhiteSpace($installDir)) { [System.IO.Directory]::Delete($installDir) }
"#;

/// Classifies and sanitizes raw Windows caller token fields into a validated [`UninstallActorReport`]
/// (`PR-184`, `AL-2`, `MT-139.3`).
///
/// - `S-1-5-18` -> `UninstallActorKind::System` (with `DOMAIN\Account` or `"NT AUTHORITY\\SYSTEM"`).
/// - Any other valid account name -> `UninstallActorKind::WindowsAccount` (with optional sanitized SID).
/// - Unresolvable name with valid SID (e.g., offline domain controller) -> `UninstallActorKind::WindowsAccount`
///   using the SID string as `name` so attribution is preserved.
/// - Missing or invalid inputs -> `UninstallActorReport::unknown()`.
#[must_use]
pub fn build_windows_uninstall_actor(
    sid_raw: Option<&str>,
    domain_raw: Option<&str>,
    account_raw: Option<&str>,
) -> UninstallActorReport {
    let sid = sid_raw.and_then(sanitize_actor_sid);
    let domain = domain_raw.and_then(sanitize_actor_name);
    let account = account_raw.and_then(sanitize_actor_name);

    let combined_name = match (domain, account) {
        (Some(d), Some(a)) => sanitize_actor_name(&format!("{d}\\{a}")),
        (None, Some(a)) => Some(a),
        _ => None,
    };

    if sid.as_deref() == Some(LOCAL_SYSTEM_SID) {
        let name = combined_name.or_else(|| Some(r"NT AUTHORITY\SYSTEM".to_owned()));
        let actor = UninstallActorReport { kind: UninstallActorKind::System, name, sid };
        return if actor.validate().is_ok() { actor } else { UninstallActorReport::unknown() };
    }

    if let Some(name) = combined_name {
        let actor = UninstallActorReport { kind: UninstallActorKind::WindowsAccount, name: Some(name), sid };
        return if actor.validate().is_ok() { actor } else { UninstallActorReport::unknown() };
    }

    if let Some(sid_str) = sid {
        let fallback_name = sanitize_actor_name(&sid_str);
        if let Some(name) = fallback_name {
            let actor =
                UninstallActorReport { kind: UninstallActorKind::WindowsAccount, name: Some(name), sid: Some(sid_str) };
            if actor.validate().is_ok() {
                return actor;
            }
        }
    }

    UninstallActorReport::unknown()
}

/// Classifies and sanitizes a POSIX caller identity into a validated [`UninstallActorReport`] (`PR-184`).
#[must_use]
pub fn build_unix_uninstall_actor(user_raw: Option<&str>, is_root: bool) -> UninstallActorReport {
    if is_root {
        let name = user_raw.and_then(sanitize_actor_name).or_else(|| Some("root".to_owned()));
        let actor = UninstallActorReport { kind: UninstallActorKind::System, name, sid: None };
        return if actor.validate().is_ok() { actor } else { UninstallActorReport::unknown() };
    }
    if let Some(name) = user_raw.and_then(sanitize_actor_name) {
        let actor = UninstallActorReport { kind: UninstallActorKind::UnixUser, name: Some(name), sid: None };
        if actor.validate().is_ok() {
            return actor;
        }
    }
    UninstallActorReport::unknown()
}

/// Returns `true` iff `install_dir` is a dedicated OwnRMM program directory that detached remote cleanup may
/// safely delete recursively (`TM-39`).
///
/// Refuses drive roots (`C:\`), Windows system directories (`C:\Windows`, `C:\Windows\System32`), shared
/// parent directories (`C:\Program Files`, `C:\Program Files (x86)`, `C:\ProgramData`), temp directories,
/// and any path whose leaf directory name does not start with `ownrmm` (case-insensitive) or does not match
/// `exe_path`'s direct parent.
#[must_use]
pub fn is_safe_removable_install_dir(install_dir: &str, exe_path: &str) -> bool {
    let norm_dir = install_dir.trim().trim_end_matches(['\\', '/']);
    let norm_exe = exe_path.trim();
    if norm_dir.len() < 4 || norm_exe.is_empty() {
        return false;
    }
    // Must be a Windows drive-rooted path (`X:\...`), never UNC or relative.
    let bytes = norm_dir.as_bytes();
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    // Must not contain traversal segments or control characters.
    if norm_dir.chars().any(char::is_control) || norm_dir.split(['\\', '/']).any(|seg| seg == "..") {
        return false;
    }
    // Must be the direct parent of `exe_path`.
    let Some((exe_parent, exe_leaf)) = norm_exe.rsplit_once('\\') else {
        return false;
    };
    if !exe_parent.eq_ignore_ascii_case(norm_dir) || exe_leaf.is_empty() {
        return false;
    }
    // Refuse shared OS roots and require a dedicated OwnRMM leaf directory (at least 2 components deep, e.g.
    // `C:\Program Files\OwnRMM`, never `C:\OwnRMM` alone or `C:\Program Files` or `C:\Windows\Temp`).
    let segments: Vec<&str> = norm_dir[3..].split('\\').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return false;
    }
    let Some(&leaf) = segments.last() else {
        return false;
    };
    let lower_leaf = leaf.to_ascii_lowercase();
    if !lower_leaf.starts_with("ownrmm") {
        return false;
    }
    // Explicitly refuse anything directly under `Windows` (e.g. `C:\Windows\Temp\OwnRMM` is still allowed?
    // No — `C:\Windows\*` is a system tree and should never be recursively deleted by remote uninstall).
    if segments[0].eq_ignore_ascii_case("windows") {
        return false;
    }
    true
}

/// Protected request persisted by `ownrmm-agent uninstall` and consumed by the `LocalSystem` service (`PR-184`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedUninstallRequest {
    /// Unique `report_id` for this uninstall attempt.
    pub report_id: Id,
    /// Local uninstaller mechanism (`Cli`, `Script`, `Msi`, `Unknown`).
    pub mechanism: UninstallMechanism,
    /// Captured caller actor (validated against `PR-184`).
    pub actor: UninstallActorReport,
    /// Wall-clock timestamp (Unix ms) when the local uninstaller staged this request.
    pub staged_at_ms: u64,
    /// Bounded receipt wait timeout in milliseconds (`1_000..=30_000`).
    pub receipt_timeout_ms: u64,
}

impl StagedUninstallRequest {
    /// Serializes this staged request to canonical JSON bytes (`PR-184`).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, String> {
        self.actor.validate().map_err(|_| "invalid uninstall actor".to_owned())?;
        let mut actor_obj = BTreeMap::new();
        actor_obj.insert("kind".to_owned(), Value::Str(self.actor.kind.as_str().to_owned()));
        if let Some(name) = &self.actor.name {
            actor_obj.insert("name".to_owned(), Value::Str(name.clone()));
        }
        if let Some(sid) = &self.actor.sid {
            actor_obj.insert("sid".to_owned(), Value::Str(sid.clone()));
        }

        let max_int = MAX_INT as u64;
        let timeout_ms =
            self.receipt_timeout_ms.clamp(MIN_UNINSTALL_RECEIPT_TIMEOUT_MS, MAX_UNINSTALL_RECEIPT_TIMEOUT_MS);
        let mut obj = BTreeMap::new();
        obj.insert("v".to_owned(), Value::Int(1));
        obj.insert("report_id".to_owned(), Value::Str(self.report_id.as_str().to_owned()));
        obj.insert("mechanism".to_owned(), Value::Str(self.mechanism.as_str().to_owned()));
        obj.insert("actor".to_owned(), Value::Object(actor_obj));
        obj.insert(
            "staged_at_ms".to_owned(),
            Value::Int(i64::try_from(self.staged_at_ms.min(max_int)).unwrap_or(MAX_INT)),
        );
        obj.insert("receipt_timeout_ms".to_owned(), Value::Int(i64::try_from(timeout_ms).unwrap_or(10_000)));
        Ok(json::to_canonical(&Value::Object(obj)))
    }

    /// Parses and strictly validates a staged uninstall request from JSON bytes (`PR-184`).
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, String> {
        let Value::Object(mut map) = json::parse(bytes, MAX_STAGED_UNINSTALL_REQUEST_BYTES)
            .map_err(|_| "invalid staged uninstall JSON".to_owned())?
        else {
            return Err("staged uninstall request must be a JSON object".to_owned());
        };
        match map.remove("v") {
            Some(Value::Int(1)) => {}
            _ => return Err("unsupported staged uninstall request version".to_owned()),
        }
        let report_id = match map.remove("report_id") {
            Some(Value::Str(s)) => Id::parse(&s).map_err(|_| "invalid staged report_id".to_owned())?,
            _ => return Err("missing staged report_id".to_owned()),
        };
        let mechanism = match map.remove("mechanism") {
            Some(Value::Str(s)) => UninstallMechanism::parse(&s).unwrap_or(UninstallMechanism::Unknown),
            _ => UninstallMechanism::Unknown,
        };
        let actor = match map.remove("actor") {
            Some(v) => UninstallActorReport::from_value(v).unwrap_or_else(|_| UninstallActorReport::unknown()),
            None => UninstallActorReport::unknown(),
        };
        let staged_at_ms = match map.remove("staged_at_ms") {
            Some(Value::Int(n)) if n >= 0 => n.unsigned_abs(),
            _ => return Err("missing staged_at_ms".to_owned()),
        };
        let receipt_timeout_ms = match map.remove("receipt_timeout_ms") {
            Some(Value::Int(n)) if n > 0 => {
                n.unsigned_abs().clamp(MIN_UNINSTALL_RECEIPT_TIMEOUT_MS, MAX_UNINSTALL_RECEIPT_TIMEOUT_MS)
            }
            _ => DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS,
        };
        Ok(Self { report_id, mechanism, actor, staged_at_ms, receipt_timeout_ms })
    }

    /// Returns `true` if this request is fresh relative to `now_wall_ms` (within [`STAGED_UNINSTALL_MAX_AGE_MS`]
    /// and not more than 60 seconds in the future).
    #[must_use]
    pub fn is_fresh(&self, now_wall_ms: u64) -> bool {
        if now_wall_ms >= self.staged_at_ms {
            now_wall_ms.saturating_sub(self.staged_at_ms) <= STAGED_UNINSTALL_MAX_AGE_MS
        } else {
            self.staged_at_ms.saturating_sub(now_wall_ms) <= 60_000
        }
    }

    /// Converts this staged request into a [`LocalUninstallRequest`] for `ownrmm-agent-core`.
    #[must_use]
    pub fn into_core_request(self) -> LocalUninstallRequest {
        LocalUninstallRequest {
            report_id: self.report_id,
            mechanism: self.mechanism,
            actor: self.actor,
            collected_at_ms: Some(self.staged_at_ms),
            receipt_timeout_ms: self.receipt_timeout_ms,
        }
    }
}

/// Secret-free summary written by `LocalSystem` after attempting [`STAGED_UNINSTALL_REQUEST_PATH`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedUninstallStatus {
    /// Fixed status token (`confirmed`, `rejected`, `unsupported_by_server`, `not_enrolled`, `missing_receipt`, `skipped`).
    pub status: String,
    /// Optional server ack status (`accepted`, `duplicate`, `already_removed`) when `status == "confirmed"`.
    pub ack_status: Option<UninstallAckStatus>,
    /// Optional server reject reason when `status == "rejected"`.
    pub reject_reason: Option<UninstallRejectReason>,
    /// Optional confirmation timestamp in Unix ms when `status == "confirmed"`.
    pub confirmed_at_ms: Option<u64>,
    /// Optional report identifier.
    pub report_id: Option<Id>,
}

impl StagedUninstallStatus {
    /// Builds a secret-free status record from [`UninstallReportOutcome`].
    #[must_use]
    pub fn from_outcome(outcome: &UninstallReportOutcome) -> Self {
        match outcome {
            UninstallReportOutcome::Confirmed { report_id, status, confirmed_at_ms } => Self {
                status: "confirmed".to_owned(),
                ack_status: Some(*status),
                reject_reason: None,
                confirmed_at_ms: Some(*confirmed_at_ms),
                report_id: Some(report_id.clone()),
            },
            UninstallReportOutcome::Rejected { report_id, reason } => Self {
                status: "rejected".to_owned(),
                ack_status: None,
                reject_reason: Some(*reason),
                confirmed_at_ms: None,
                report_id: Some(report_id.clone()),
            },
            UninstallReportOutcome::UnsupportedByServer => Self {
                status: "unsupported_by_server".to_owned(),
                ack_status: None,
                reject_reason: None,
                confirmed_at_ms: None,
                report_id: None,
            },
            UninstallReportOutcome::NotEnrolled => Self {
                status: "not_enrolled".to_owned(),
                ack_status: None,
                reject_reason: None,
                confirmed_at_ms: None,
                report_id: None,
            },
            UninstallReportOutcome::MissingReceipt { report_id, .. } => Self {
                status: "missing_receipt".to_owned(),
                ack_status: None,
                reject_reason: None,
                confirmed_at_ms: None,
                report_id: Some(report_id.clone()),
            },
        }
    }

    /// Status record used when reporting was intentionally skipped (`--skip-report` or no state/config).
    #[must_use]
    pub fn skipped() -> Self {
        Self {
            status: "skipped".to_owned(),
            ack_status: None,
            reject_reason: None,
            confirmed_at_ms: None,
            report_id: None,
        }
    }

    /// Serializes this status summary to canonical JSON bytes.
    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut obj = BTreeMap::new();
        obj.insert("status".to_owned(), Value::Str(self.status.clone()));
        if let Some(ack) = self.ack_status {
            obj.insert("ack_status".to_owned(), Value::Str(ack.as_str().to_owned()));
        }
        if let Some(reason) = self.reject_reason {
            obj.insert("reject_reason".to_owned(), Value::Str(reason.as_str().to_owned()));
        }
        if let Some(ms) = self.confirmed_at_ms {
            let capped = ms.min(MAX_INT as u64);
            obj.insert("confirmed_at_ms".to_owned(), Value::Int(i64::try_from(capped).unwrap_or(MAX_INT)));
        }
        if let Some(id) = &self.report_id {
            obj.insert("report_id".to_owned(), Value::Str(id.as_str().to_owned()));
        }
        json::to_canonical(&Value::Object(obj))
    }

    /// Parses a secret-free status record from canonical JSON bytes.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, String> {
        let Value::Object(mut map) = json::parse(bytes, MAX_STAGED_UNINSTALL_STATUS_BYTES)
            .map_err(|_| "invalid uninstall status JSON".to_owned())?
        else {
            return Err("uninstall status must be a JSON object".to_owned());
        };
        let status = match map.remove("status") {
            Some(Value::Str(s))
                if matches!(
                    s.as_str(),
                    "confirmed" | "rejected" | "unsupported_by_server" | "not_enrolled" | "missing_receipt" | "skipped"
                ) =>
            {
                s
            }
            _ => return Err("invalid uninstall status value".to_owned()),
        };
        let ack_status = match map.remove("ack_status") {
            Some(Value::Str(s)) => UninstallAckStatus::parse(&s),
            _ => None,
        };
        let reject_reason = match map.remove("reject_reason") {
            Some(Value::Str(s)) => UninstallRejectReason::parse(&s),
            _ => None,
        };
        let confirmed_at_ms = match map.remove("confirmed_at_ms") {
            Some(Value::Int(n)) if n >= 0 => Some(n.unsigned_abs()),
            _ => None,
        };
        let report_id = match map.remove("report_id") {
            Some(Value::Str(s)) => Id::parse(&s).ok(),
            _ => None,
        };
        Ok(Self { status, ack_status, reject_reason, confirmed_at_ms, report_id })
    }
}

impl fmt::Display for StagedUninstallStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", String::from_utf8_lossy(&self.to_canonical_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr_184_windows_actor_classification_sanitization_and_unknown_fallback() {
        // 1. Standard domain/local administrator account.
        let admin =
            build_windows_uninstall_actor(Some(" S-1-5-21-100-200-300-1001 "), Some("CONTOSO"), Some("alice\r\n"));
        assert_eq!(admin.kind, UninstallActorKind::WindowsAccount);
        assert_eq!(admin.name.as_deref(), Some(r"CONTOSO\alice"));
        assert_eq!(admin.sid.as_deref(), Some("S-1-5-21-100-200-300-1001"));
        assert!(admin.validate().is_ok());

        // 2. LocalSystem well-known SID S-1-5-18 -> System.
        let sys = build_windows_uninstall_actor(Some(LOCAL_SYSTEM_SID), Some("NT AUTHORITY"), Some("SYSTEM"));
        assert_eq!(sys.kind, UninstallActorKind::System);
        assert_eq!(sys.name.as_deref(), Some(r"NT AUTHORITY\SYSTEM"));
        assert_eq!(sys.sid.as_deref(), Some(LOCAL_SYSTEM_SID));
        assert!(sys.validate().is_ok());

        // 3. Offline DC / unresolvable name with valid SID -> preserves SID as WindowsAccount.
        let sid_only = build_windows_uninstall_actor(Some("S-1-5-21-9-8-7-500"), None, None);
        assert_eq!(sid_only.kind, UninstallActorKind::WindowsAccount);
        assert_eq!(sid_only.name.as_deref(), Some("S-1-5-21-9-8-7-500"));
        assert_eq!(sid_only.sid.as_deref(), Some("S-1-5-21-9-8-7-500"));
        assert!(sid_only.validate().is_ok());

        // 4. Missing or control-only inputs -> `unknown` fallback with absent name & sid.
        assert_eq!(build_windows_uninstall_actor(None, None, None), UninstallActorReport::unknown());
        assert_eq!(
            build_windows_uninstall_actor(Some("bad sid!"), Some("\x00\x1b"), Some("  \r\n\t ")),
            UninstallActorReport::unknown()
        );

        // 5. Overlong UTF-8 account name truncates safely on character boundary <= 256 bytes.
        let huge_name = "é".repeat(200);
        let bounded = build_windows_uninstall_actor(Some("S-1-5-21-1-2-3-4"), Some("DOM"), Some(&huge_name));
        assert_eq!(bounded.kind, UninstallActorKind::WindowsAccount);
        assert!(bounded.name.as_deref().is_some_and(|n| n.len() <= 256));
        assert!(bounded.validate().is_ok());

        // 6. Unix helper classifies root vs named user vs unknown.
        let root = build_unix_uninstall_actor(Some("root"), true);
        assert_eq!(root.kind, UninstallActorKind::System);
        assert_eq!(root.sid, None);
        let user = build_unix_uninstall_actor(Some("sawyer"), false);
        assert_eq!(user.kind, UninstallActorKind::UnixUser);
        assert_eq!(user.name.as_deref(), Some("sawyer"));
        assert_eq!(user.sid, None);
        assert_eq!(build_unix_uninstall_actor(None, false), UninstallActorReport::unknown());
    }

    #[test]
    fn pr_184_staged_request_and_status_round_trip_and_freshness() {
        let req = StagedUninstallRequest {
            report_id: Id::parse("00000001-0000-4000-8000-000000000777").expect("id"),
            mechanism: UninstallMechanism::Script,
            actor: build_windows_uninstall_actor(Some("S-1-5-21-1-2-3-1001"), Some("PC"), Some("admin")),
            staged_at_ms: 1_760_000_000_000,
            receipt_timeout_ms: 10_000,
        };
        let bytes = req.to_canonical_bytes().expect("encode staged request");
        let parsed = StagedUninstallRequest::parse_bytes(&bytes).expect("decode staged request");
        assert_eq!(parsed, req);
        assert!(parsed.is_fresh(1_760_000_050_000));
        assert!(!parsed.is_fresh(1_760_000_000_000 + STAGED_UNINSTALL_MAX_AGE_MS + 1));

        // Corrupt JSON is rejected cleanly.
        assert!(StagedUninstallRequest::parse_bytes(b"not json").is_err());
        assert!(StagedUninstallRequest::parse_bytes(br#"{"v":2}"#).is_err());

        // Status round-trip.
        let status = StagedUninstallStatus::from_outcome(&UninstallReportOutcome::Confirmed {
            report_id: req.report_id,
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms: 1_760_000_000_999,
        });
        let status_bytes = status.to_canonical_bytes();
        let parsed_status = StagedUninstallStatus::parse_bytes(&status_bytes).expect("decode status");
        assert_eq!(parsed_status, status);
    }

    #[test]
    fn tm_39_safe_removable_install_dir_refuses_shared_and_system_roots() {
        assert!(is_safe_removable_install_dir(r"C:\Program Files\OwnRMM", r"C:\Program Files\OwnRMM\ownrmm-agent.exe"));
        assert!(is_safe_removable_install_dir(r"D:\Apps\OwnRMM-Lab", r"D:\Apps\OwnRMM-Lab\ownrmm-agent.exe"));
        // Must refuse drive roots, Program Files, ProgramData, Windows\Temp, traversal, UNC, and mismatched parents.
        assert!(!is_safe_removable_install_dir(r"C:\", r"C:\ownrmm-agent.exe"));
        assert!(!is_safe_removable_install_dir(r"C:\OwnRMM", r"C:\OwnRMM\ownrmm-agent.exe"));
        assert!(!is_safe_removable_install_dir(r"C:\Program Files", r"C:\Program Files\ownrmm-agent.exe"));
        assert!(!is_safe_removable_install_dir(r"C:\ProgramData", r"C:\ProgramData\ownrmm-agent.exe"));
        assert!(!is_safe_removable_install_dir(r"C:\Windows\Temp\OwnRMM", r"C:\Windows\Temp\OwnRMM\ownrmm-agent.exe"));
        assert!(!is_safe_removable_install_dir(
            r"C:\Program Files\OtherApp",
            r"C:\Program Files\OtherApp\ownrmm-agent.exe"
        ));
        assert!(!is_safe_removable_install_dir(r"\\server\share\OwnRMM", r"\\server\share\OwnRMM\ownrmm-agent.exe"));
        assert!(!is_safe_removable_install_dir(r"C:\Program Files\OwnRMM", r"C:\Other\OwnRMM\ownrmm-agent.exe"));
    }
}
