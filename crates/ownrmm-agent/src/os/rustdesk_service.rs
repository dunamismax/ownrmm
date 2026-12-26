//! What the agent says of the service `RustDesk` and of its program (`docs/spec/protocol.md`, `PR-310`, `PR-311`; `P4.1a`).
//!
//! Which facts go into a report is decided here and tested on every system. Windows gives them in
//! `os/windows/rustdesk.rs`. No file of RustDesk's is read here, and none that a user could write counts for anything.

#![cfg_attr(not(windows), allow(dead_code))]

use ownrmm_proto::remote_access::{
    ObservedRustDeskState, RustDeskIdProblem, RustDeskObservationStatus, RustDeskServiceState,
};

use super::inventory_software_services_parse::extract_service_executable_path;
use super::rustdesk_id::Said;
use super::service_path::validate_windows_local_path;

/// The name of the service, which Windows compares without regard to case.
pub const SERVICE_NAME: &str = "RustDesk";

/// What Windows says of the service and its program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustDeskService {
    pub state: RustDeskServiceState,
    /// The version of a program that is trusted (`PR-311`, item 3).
    pub version: Option<[u16; 4]>,
    /// The program, if it is trusted.
    pub program: Option<Program>,
}

/// A file, and what tells it from another one that takes its place: volume, number, size and time of its last change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub path: String,
    pub stamp: [u64; 4],
}

impl RustDeskService {
    /// Only its state is known.
    #[must_use]
    pub const fn only(state: RustDeskServiceState) -> Self {
        Self { state, version: None, program: None }
    }
}

/// Which file a service runs, if it is one that may be looked at: named in full, on a drive with a letter, and under a service
/// that runs as `SYSTEM`. Whether only the system can change it, Windows has to say.
#[must_use]
pub fn program_of(command_line: &str, account: &str) -> Option<String> {
    if !["LocalSystem", r"NT AUTHORITY\SYSTEM", r".\LocalSystem"].iter().any(|name| name.eq_ignore_ascii_case(account))
    {
        return None;
    }
    let path = extract_service_executable_path(command_line)?;
    let is_program = path.get(path.len().saturating_sub(4)..).is_some_and(|end| end.eq_ignore_ascii_case(".exe"));
    (is_program && validate_windows_local_path(&path).is_ok()).then_some(path)
}

/// The version as Windows keeps it: two numbers of 32 bits, with two parts each.
#[must_use]
pub const fn version_parts(high: u32, low: u32) -> [u16; 4] {
    let ([a, b, c, d], [e, f, g, h]) = (high.to_be_bytes(), low.to_be_bytes());
    [u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]), u16::from_be_bytes([e, f]), u16::from_be_bytes([g, h])]
}

/// Adds the service, and what is known of the ID, to what the configuration files said.
#[must_use]
pub fn with_service(
    files: ObservedRustDeskState,
    service: &RustDeskService,
    id: Option<Said>,
) -> ObservedRustDeskState {
    // A server before `P4.1a` refuses a report with a version or an ID where no file was found (`PR-188`).
    let may_name_it = files.status != RustDeskObservationStatus::NotInstalled;
    let version = service.version.filter(|_| may_name_it);
    let (client_id, client_id_problem) = match id {
        Some(Ok(id)) if may_name_it => (Some(id), None),
        Some(Ok(_)) => (None, Some(RustDeskIdProblem::NoAnswer)),
        // Most PCs have no RustDesk at all, and nothing to say about its ID.
        Some(Err(RustDeskIdProblem::NoService)) if !may_name_it => (None, None),
        Some(Err(problem)) => (None, Some(problem)),
        None => (None, None),
    };
    ObservedRustDeskState {
        service_state: Some(service.state),
        service_version: version.map(|[a, b, c, d]| format!("{a}.{b}.{c}.{d}")),
        client_id,
        client_id_problem,
        ..files
    }
}

#[cfg(test)]
mod tests {
    use ownrmm_proto::remote_access::RustDeskConfigSource;

    use super::*;

    #[test]
    fn pr_311_only_a_local_program_of_a_system_service_is_looked_at() {
        let installed = r#""C:\Program Files\RustDesk\RustDesk.exe" --service"#;
        let path = r"C:\Program Files\RustDesk\RustDesk.exe";
        for account in ["LocalSystem", "localsystem", r"NT AUTHORITY\SYSTEM"] {
            assert_eq!(program_of(installed, account).as_deref(), Some(path), "{account}");
        }
        assert_eq!(
            program_of(r"C:\Program Files\RustDesk\RustDesk.exe --service", "LocalSystem").as_deref(),
            Some(path)
        );
        // Whoever can log on as one of these is not SYSTEM, and could have named the file.
        for account in ["", "LocalService", r"NT AUTHORITY\LocalService", r".\frontdesk", r"CLINIC\LocalSystem"] {
            assert_eq!(program_of(installed, account), None, "{account}");
        }
        for line in [
            r"\\server\share\RustDesk.exe --service",
            r#""\\?\UNC\server\share\RustDesk.exe""#,
            r"RustDesk.exe --service",
            r"%ProgramFiles%\RustDesk\RustDesk.exe",
            r"C:\Program Files\..\Users\Public\RustDesk.exe",
            r"C:\Program Files\RustDesk\RustDesk.exe:stream.exe",
            r"C:/Program Files/RustDesk/RustDesk.exe",
            r"C:\Tools\start.cmd",
            r"C:\é.e",
            "",
        ] {
            assert_eq!(program_of(line, "LocalSystem"), None, "{line}");
        }
    }

    #[test]
    fn pr_311_a_version_is_four_numbers() {
        assert_eq!(version_parts(0x0001_0005, 0x0005_0000), [1, 5, 5, 0]);
        assert_eq!(version_parts(u32::MAX, 1), [65_535, 65_535, 0, 1]);
    }

    #[test]
    fn pr_311_the_service_stands_beside_every_status_and_the_rest_only_beside_a_file() {
        let service =
            RustDeskService { state: RustDeskServiceState::Stopped, version: Some([1, 5, 5, 0]), program: None };
        for status in [
            RustDeskObservationStatus::NotInstalled,
            RustDeskObservationStatus::Unconfigured,
            RustDeskObservationStatus::Ambiguous,
            RustDeskObservationStatus::Unreadable,
            RustDeskObservationStatus::ParseError,
            RustDeskObservationStatus::Unavailable,
        ] {
            let source = match status {
                RustDeskObservationStatus::NotInstalled | RustDeskObservationStatus::Unavailable => None,
                _ => Some(RustDeskConfigSource::LocalService),
            };
            let files = ObservedRustDeskState::bare(status, source);
            let said = with_service(files.clone(), &service, Some(Err(RustDeskIdProblem::NoAnswer)));
            assert!(said.validate().is_ok(), "{status:?}");
            let named = with_service(files.clone(), &service, Some(Ok("123456789".to_owned())));
            assert!(named.validate().is_ok(), "{status:?}");
            let missing = with_service(files, &service, Some(Err(RustDeskIdProblem::NoService)));
            assert_eq!((said.status, said.service_state), (status, Some(RustDeskServiceState::Stopped)));
            let has_file = status != RustDeskObservationStatus::NotInstalled;
            assert_eq!(said.service_version.as_deref(), has_file.then_some("1.5.5.0"), "{status:?}");
            assert_eq!(said.client_id_problem, Some(RustDeskIdProblem::NoAnswer), "{status:?}");
            assert_eq!(named.client_id_problem, (!has_file).then_some(RustDeskIdProblem::NoAnswer), "{status:?}");
            assert_eq!(missing.client_id_problem, has_file.then_some(RustDeskIdProblem::NoService), "{status:?}");
            assert_eq!(named.client_id.as_deref(), has_file.then_some("123456789"), "{status:?}");
        }
    }
}
