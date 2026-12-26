//! Portable remote-access observation helpers for `ownrmm-agent`: running-process normalization facade
//! and multi-file `RustDesk2.toml` config interpretation/merging (`PR-188`, `PR-190`, `D-19`, reused by
//! `P4.1a`).
//!
//! Zero `unsafe` and zero OS-specific APIs: compiles and runs unit tests identically on macOS, Linux,
//! and Windows.

#![cfg_attr(not(windows), allow(dead_code))]

use std::fmt;
use std::path::{Path, PathBuf};

use ownrmm_agent_core::remote_access::normalize_running_processes;
use ownrmm_proto::inventory::ObservationStatus;
use ownrmm_proto::remote_access::{
    ObservedProcesses, ObservedRustDeskState, RUSTDESK_TOML_MAX_BYTES, RustDeskConfigSource, RustDeskObservationStatus,
    merge_rustdesk_observations, parse_rustdesk_toml,
};

/// Standard relative path segments under a Windows service/system/user profile directory to RustDesk's
/// `RustDesk2.toml` configuration file (`docs/spec/remote-access-catalog.md` §4, `PR-190`).
pub const RUSTDESK_CONFIG_DIR_SEGMENTS: &[&str] = &["AppData", "Roaming", "RustDesk", "config"];

/// Configuration file name read for RustDesk relay identity (`PR-190`, `P2.6`, `P4.1a`).
pub const RUSTDESK_CONFIG_FILE_NAME: &str = "RustDesk2.toml";

/// Maximum user profile directories inspected from `ProfileList` when scanning for `RustDesk2.toml`.
pub const MAX_RUSTDESK_USER_PROFILES: usize = 256;

/// Bounded, security-checked result of attempting to read one `RustDesk2.toml` file without following
/// symlinks or NTFS reparse points (`PR-190.5`, `TM-39`).
#[derive(Clone, PartialEq, Eq)]
pub enum RustDeskFileRead {
    /// Target file or one of its intermediate directories does not exist.
    NotFound,
    /// Raw file contents (`<= RUSTDESK_TOML_MAX_BYTES`), read safely from a regular disk file.
    Bytes(Vec<u8>),
    /// File exceeded `RUSTDESK_TOML_MAX_BYTES` (`64 KiB`).
    TooLarge,
    /// Reparse point/symlink refused, non-regular file, access denied, or I/O failure.
    Unreadable,
    /// Collector could not inspect this location due to an OS-level error.
    Unavailable,
}

/// How much was read, and never what: the file can hold a PIN and options that nobody asked for (`PR-310`).
impl fmt::Debug for RustDeskFileRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("NotFound"),
            Self::Bytes(bytes) => write!(f, "Bytes({})", bytes.len()),
            Self::TooLarge => f.write_str("TooLarge"),
            Self::Unreadable => f.write_str("Unreadable"),
            Self::Unavailable => f.write_str("Unavailable"),
        }
    }
}

/// Converts a bounded [`RustDeskFileRead`] from `source` into an [`ObservedRustDeskState`] by feeding
/// valid UTF-8 bytes directly into [`parse_rustdesk_toml`] (`PR-190.5`).
#[must_use]
pub fn interpret_rustdesk_file(source: RustDeskConfigSource, read: RustDeskFileRead) -> ObservedRustDeskState {
    match read {
        RustDeskFileRead::NotFound => ObservedRustDeskState::not_installed(),
        RustDeskFileRead::TooLarge => ObservedRustDeskState::bare(RustDeskObservationStatus::ParseError, Some(source)),
        RustDeskFileRead::Unreadable => {
            ObservedRustDeskState::bare(RustDeskObservationStatus::Unreadable, Some(source))
        }
        RustDeskFileRead::Unavailable => ObservedRustDeskState::unavailable(),
        RustDeskFileRead::Bytes(bytes) => {
            if bytes.len() > RUSTDESK_TOML_MAX_BYTES {
                return ObservedRustDeskState::bare(RustDeskObservationStatus::ParseError, Some(source));
            }
            match std::str::from_utf8(&bytes) {
                Ok(text) => parse_rustdesk_toml(text, source),
                Err(_) => ObservedRustDeskState::bare(RustDeskObservationStatus::ParseError, Some(source)),
            }
        }
    }
}

/// Reads each candidate `(source, profile_root)` with `reader`, parses each via [`interpret_rustdesk_file`],
/// appends any `extra_observations` (such as fail-closed registry enumeration errors), and merges every
/// result deterministically with [`merge_rustdesk_observations`] (`PR-190.5`).
#[must_use]
pub fn collect_rustdesk_from_candidates<F>(
    candidates: &[(RustDeskConfigSource, PathBuf)],
    extra_observations: &[ObservedRustDeskState],
    mut reader: F,
) -> ObservedRustDeskState
where
    F: FnMut(&Path) -> RustDeskFileRead,
{
    let mut observations: Vec<ObservedRustDeskState> = Vec::with_capacity(candidates.len() + extra_observations.len());
    for (source, profile_root) in candidates {
        let outcome = reader(profile_root);
        observations.push(interpret_rustdesk_file(*source, outcome));
    }
    observations.extend_from_slice(extra_observations);
    merge_rustdesk_observations(&observations)
}

/// Normalizes, deduplicates, sorts, and bounds raw process executable names collected by an OS backend
/// (`PR-188`, `AL-43.1`).
#[must_use]
pub fn normalize_os_running_processes<I, S>(status: ObservationStatus, raw_names: I) -> ObservedProcesses
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    normalize_running_processes(status, raw_names)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::{self, Read};
    use std::path::{Path, PathBuf};

    use ownrmm_proto::channel::{AgentFrame, Framed};
    use ownrmm_proto::encoding::Id;
    use ownrmm_proto::inventory::{InventoryTimeSource, ObservationStatus};
    use ownrmm_proto::limits::EffectiveLimits;
    use ownrmm_proto::remote_access::{
        MAX_RUNNING_PROCESS_EXECUTABLES, RUSTDESK_TOML_MAX_BYTES, RemoteAccessReport, RustDeskConfigSource,
        RustDeskObservationStatus, RustDeskServiceState,
    };

    use super::{
        RUSTDESK_CONFIG_DIR_SEGMENTS, RUSTDESK_CONFIG_FILE_NAME, RustDeskFileRead, collect_rustdesk_from_candidates,
        interpret_rustdesk_file, normalize_os_running_processes,
    };
    use crate::os::rustdesk_service::{RustDeskService, with_service};

    const VALID_TOML_A: &str = "\
rendezvous_server = 'relay.example.invalid:21116'
[options]
custom-rendezvous-server = 'relay.example.invalid:21116'
relay-server = 'relay.example.invalid:21117'
key = 'ValidKeyBase64Value0123456789+/='
";

    const VALID_TOML_B: &str = "\
[options]
custom-rendezvous-server = 'attacker.example.invalid:21116'
key = 'OtherKeyBase64Value0123456789+/='
";

    /// Every place in the file where RustDesk or an administrator could have put a secret, each with the word SECRET.
    const TOML_WITH_SECRETS: &str = "\
rendezvous_server = 'relay.example.invalid:21116'
nat_type = 1
serial = 0
unlock_pin = 'SECRET-pin'
password = 'SECRET-password' # SECRET-comment
enc_id = 'SECRET-id'
key_pair = [[1, 2], [3, 4]]
[options]
custom-rendezvous-server = 'relay.example.invalid'
key = 'ValidKeyBase64Value0123456789+/='
api-server = 'https://user:SECRET-login@api.example.invalid'
default-connect-password = 'SECRET-default'
preset-user-name = 'SECRET-user'
[SECRET-section]
password = 'SECRET-other'
";

    #[test]
    fn pr_310_no_secret_in_the_file_reaches_a_report_or_debug() {
        // Whole, cut off anywhere, or with one of the values that are read made to hold a secret.
        let mut texts = vec![TOML_WITH_SECRETS.to_owned()];
        texts.extend((0..TOML_WITH_SECRETS.len()).map(|end| TOML_WITH_SECRETS[..end].to_owned()));
        for value in ["'relay.example.invalid'", "'relay.example.invalid:21116'", "'ValidKeyBase64Value0123456789+/='"]
        {
            for secret in ["'user:SECRET@relay.example.invalid'", "'SECRET pass'", "'SECRET", "SECRET", "'x' SECRET"] {
                texts.push(TOML_WITH_SECRETS.replace(value, secret));
            }
        }
        let mut configured = 0;
        for text in texts {
            let read = RustDeskFileRead::Bytes(text.clone().into_bytes());
            assert_eq!(format!("{read:?}"), format!("Bytes({})", text.len()));
            let state = interpret_rustdesk_file(RustDeskConfigSource::LocalService, read);
            configured += usize::from(state.status == RustDeskObservationStatus::Configured);
            let state = with_service(state, &RustDeskService::only(RustDeskServiceState::Running), None);
            let report = RemoteAccessReport {
                report_id: Id::from_bytes([7; 16]),
                sequence: 1,
                collected_at_ms: 1,
                time_source: InventoryTimeSource::ServerEstimate,
                processes: normalize_os_running_processes(ObservationStatus::Ok, ["rustdesk.exe"]),
                rustdesk: state,
            };
            assert!(report.validate().is_ok());
            let frame = AgentFrame::RemoteAccessReport(Box::new(report));
            let sent =
                Framed { seq: 1, re: None, frame: frame.clone() }.encode(&EffectiveLimits::BUILT_IN).expect("encodes");
            for shown in [String::from_utf8(sent).expect("text"), format!("{frame:?}")] {
                assert!(!shown.contains("SECRET"), "{shown}");
            }
        }
        assert!(configured > 1, "the whole file is one that counts");
    }

    /// Portable symlink-refusing, bounded reader for unit-testing multi-file RustDesk collection on any OS.
    fn read_portable_profile(profile_root: &Path) -> RustDeskFileRead {
        let mut current = profile_root.to_path_buf();
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return RustDeskFileRead::Unreadable;
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return RustDeskFileRead::NotFound,
            Err(_) => return RustDeskFileRead::Unreadable,
        }
        for seg in RUSTDESK_CONFIG_DIR_SEGMENTS {
            current.push(seg);
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                    return RustDeskFileRead::Unreadable;
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => return RustDeskFileRead::NotFound,
                Err(_) => return RustDeskFileRead::Unreadable,
            }
        }
        current.push(RUSTDESK_CONFIG_FILE_NAME);
        let meta = match fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return RustDeskFileRead::NotFound,
            Err(_) => return RustDeskFileRead::Unreadable,
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return RustDeskFileRead::Unreadable;
        }
        if meta.len() > RUSTDESK_TOML_MAX_BYTES as u64 {
            return RustDeskFileRead::TooLarge;
        }
        let Ok(file) = File::open(&current) else {
            return RustDeskFileRead::Unreadable;
        };
        let mut buf = Vec::new();
        if file.take((RUSTDESK_TOML_MAX_BYTES + 1) as u64).read_to_end(&mut buf).is_err() {
            return RustDeskFileRead::Unreadable;
        }
        if buf.len() > RUSTDESK_TOML_MAX_BYTES {
            return RustDeskFileRead::TooLarge;
        }
        RustDeskFileRead::Bytes(buf)
    }

    fn write_rustdesk_config(profile_root: &Path, contents: &[u8]) {
        let mut dir = profile_root.to_path_buf();
        for seg in RUSTDESK_CONFIG_DIR_SEGMENTS {
            dir.push(seg);
        }
        fs::create_dir_all(&dir).expect("create config dir");
        fs::write(dir.join(RUSTDESK_CONFIG_FILE_NAME), contents).expect("write RustDesk2.toml");
    }

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ownrmm-ra-parse-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn pr_190_multi_file_rustdesk_merge_missing_consistent_conflicting_unconfigured_oversized_and_unreadable() {
        let root = make_temp_dir("merge");
        let local_svc = root.join("local_service");
        let sys_prof = root.join("system_profile");
        let user_a = root.join("user_a");
        let user_b = root.join("user_b");
        fs::create_dir_all(&local_svc).expect("mkdir");
        fs::create_dir_all(&sys_prof).expect("mkdir");
        fs::create_dir_all(&user_a).expect("mkdir");
        fs::create_dir_all(&user_b).expect("mkdir");

        let candidates = vec![
            (RustDeskConfigSource::LocalService, local_svc.clone()),
            (RustDeskConfigSource::SystemProfile, sys_prof.clone()),
            (RustDeskConfigSource::UserProfile, user_a.clone()),
            (RustDeskConfigSource::UserProfile, user_b.clone()),
        ];

        // 1. All absent -> NotInstalled (`config_source: None`).
        let empty = collect_rustdesk_from_candidates(&candidates, &[], read_portable_profile);
        assert_eq!(empty.status, RustDeskObservationStatus::NotInstalled);
        assert_eq!(empty.config_source, None);
        assert!(empty.validate().is_ok());

        // 2. Single configured LocalService (others absent) -> Configured (`LocalService`).
        write_rustdesk_config(&local_svc, VALID_TOML_A.as_bytes());
        let single = collect_rustdesk_from_candidates(&candidates, &[], read_portable_profile);
        assert_eq!(single.status, RustDeskObservationStatus::Configured);
        assert_eq!(single.config_source, Some(RustDeskConfigSource::LocalService));
        assert_eq!(single.server_host.as_deref(), Some("relay.example.invalid"));
        assert_eq!(single.server_port, Some(21116));
        assert_eq!(single.relay_host.as_deref(), Some("relay.example.invalid"));
        assert_eq!(single.public_key.as_deref(), Some("ValidKeyBase64Value0123456789+/="));
        assert!(single.validate().is_ok());

        // 3. Matching second config in UserProfile -> Configured (`MultipleConsistent`).
        write_rustdesk_config(&user_a, VALID_TOML_A.as_bytes());
        let consistent = collect_rustdesk_from_candidates(&candidates, &[], read_portable_profile);
        assert_eq!(consistent.status, RustDeskObservationStatus::Configured);
        assert_eq!(consistent.config_source, Some(RustDeskConfigSource::MultipleConsistent));
        assert!(consistent.validate().is_ok());

        // 4. Conflicting user config -> Ambiguous (`Unknown`), zero relay fields leaked.
        write_rustdesk_config(&user_b, VALID_TOML_B.as_bytes());
        let conflicting = collect_rustdesk_from_candidates(&candidates, &[], read_portable_profile);
        assert_eq!(conflicting.status, RustDeskObservationStatus::Ambiguous);
        assert_eq!(conflicting.config_source, Some(RustDeskConfigSource::Unknown));
        assert!(conflicting.server_host.is_none() && conflicting.public_key.is_none());
        assert!(conflicting.validate().is_ok());

        // 5. 0-byte / unconfigured user file alongside configured LocalService -> Ambiguous (`PR-190.5`).
        write_rustdesk_config(&user_b, b"");
        let unconf_conflict = collect_rustdesk_from_candidates(&candidates, &[], read_portable_profile);
        assert_eq!(unconf_conflict.status, RustDeskObservationStatus::Ambiguous);
        assert_eq!(unconf_conflict.config_source, Some(RustDeskConfigSource::Unknown));
        assert!(unconf_conflict.validate().is_ok());

        // 6. Oversized (> 64 KiB) single file -> ParseError.
        let oversized = vec![b'#'; RUSTDESK_TOML_MAX_BYTES + 1];
        write_rustdesk_config(&sys_prof, &oversized);
        let only_sys = vec![(RustDeskConfigSource::SystemProfile, sys_prof.clone())];
        let too_large = collect_rustdesk_from_candidates(&only_sys, &[], read_portable_profile);
        assert_eq!(too_large.status, RustDeskObservationStatus::ParseError);
        assert_eq!(too_large.config_source, Some(RustDeskConfigSource::SystemProfile));
        assert!(too_large.validate().is_ok());

        // 7. Invalid UTF-8 bytes -> ParseError; Unavailable -> Unavailable (`config_source: None`).
        let bad_utf8 =
            interpret_rustdesk_file(RustDeskConfigSource::UserProfile, RustDeskFileRead::Bytes(vec![0xff, 0xfe, 0x00]));
        assert_eq!(bad_utf8.status, RustDeskObservationStatus::ParseError);
        assert_eq!(bad_utf8.config_source, Some(RustDeskConfigSource::UserProfile));
        assert!(bad_utf8.validate().is_ok());

        let unavail = interpret_rustdesk_file(RustDeskConfigSource::Unknown, RustDeskFileRead::Unavailable);
        assert_eq!(unavail.status, RustDeskObservationStatus::Unavailable);
        assert_eq!(unavail.config_source, None);
        assert!(unavail.validate().is_ok());

        // 8. Fail-closed extra observation (e.g. ProfileList AccessDenied) forces Ambiguous against Configured.
        let extra_denied = interpret_rustdesk_file(RustDeskConfigSource::UserProfile, RustDeskFileRead::Unreadable);
        let only_local = vec![(RustDeskConfigSource::LocalService, local_svc.clone())];
        let merged_denied = collect_rustdesk_from_candidates(&only_local, &[extra_denied], read_portable_profile);
        assert_eq!(merged_denied.status, RustDeskObservationStatus::Ambiguous);
        assert_eq!(merged_denied.config_source, Some(RustDeskConfigSource::Unknown));
        assert!(merged_denied.validate().is_ok());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn pr_190_symlink_refused_as_unreadable_and_blocks_configured_trust() {
        use std::os::unix::fs::symlink;

        let root = make_temp_dir("symlink");
        let local_svc = root.join("local_service");
        let user_prof = root.join("user_symlink");
        let decoy_target = root.join("outside_secret.toml");
        fs::create_dir_all(&local_svc).expect("mkdir");
        write_rustdesk_config(&local_svc, VALID_TOML_A.as_bytes());
        fs::write(&decoy_target, VALID_TOML_A.as_bytes()).expect("write decoy");

        let mut cfg_dir = user_prof.clone();
        for seg in RUSTDESK_CONFIG_DIR_SEGMENTS {
            cfg_dir.push(seg);
        }
        fs::create_dir_all(&cfg_dir).expect("mkdir");
        symlink(&decoy_target, cfg_dir.join(RUSTDESK_CONFIG_FILE_NAME)).expect("create symlink");

        let user_only = collect_rustdesk_from_candidates(
            &[(RustDeskConfigSource::UserProfile, user_prof.clone())],
            &[],
            read_portable_profile,
        );
        assert_eq!(user_only.status, RustDeskObservationStatus::Unreadable);
        assert_eq!(user_only.config_source, Some(RustDeskConfigSource::UserProfile));

        // Unreadable symlink in a user profile alongside configured LocalService must fail closed as Ambiguous.
        let combined = collect_rustdesk_from_candidates(
            &[(RustDeskConfigSource::LocalService, local_svc), (RustDeskConfigSource::UserProfile, user_prof)],
            &[],
            read_portable_profile,
        );
        assert_eq!(combined.status, RustDeskObservationStatus::Ambiguous);
        assert_eq!(combined.config_source, Some(RustDeskConfigSource::Unknown));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pr_188_normalize_os_running_processes_dedups_sorts_and_bounds_to_512() {
        let mut names: Vec<String> = (0..530).map(|i| format!("000_proc_{i:04}.exe")).collect();
        names.push("ANYDESK.EXE".to_owned());
        names.push("anydesk.exe".to_owned());
        let obs = normalize_os_running_processes(ObservationStatus::Ok, names);
        assert_eq!(obs.status, ObservationStatus::Partial);
        assert_eq!(obs.executables.len(), MAX_RUNNING_PROCESS_EXECUTABLES);
        assert!(obs.executables.iter().any(|e| e == "anydesk.exe"));
        assert!(obs.validate().is_ok());
    }
}
