//! The command line of the recovery service (`UP-11`). It is enough to go back by when the transaction record is damaged, so
//! it is written in one way only, and anything else is refused.

use std::path::{Path, PathBuf};

use ownrmm_agent_core::update::transaction::{OWN_FILE, Order};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};

use super::DEFAULT_SERVICE_NAME;
use super::service_path::validate_windows_local_path;

/// The word that makes the program the recovery service.
pub const RECOVER_COMMAND: &str = "recover";
/// What the update folder's name has more than the program's.
const FOLDER_SUFFIX: &str = " Update";
/// The name of the agent's program in its folder.
pub const PROGRAM_FILE: &str = "ownrmm-agent.exe";

/// What the recovery service is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCommand {
    /// The agent's service.
    pub service: String,
    /// The agent's state folder.
    pub state_dir: PathBuf,
    /// The update.
    pub order: Order,
}

/// The recovery service's name: `OwnRMMRecovery` beside `OwnRMMAgent`. A test's agent has a name of its own.
#[must_use]
pub fn recovery_service_name(agent_service: &str) -> String {
    if agent_service == DEFAULT_SERVICE_NAME { "OwnRMMRecovery".to_owned() } else { format!("{agent_service}Recovery") }
}

/// The update folder: beside the program's folder, because the package empties that one (`PK-12`).
#[must_use]
pub fn update_folder(program: &Path) -> Option<PathBuf> {
    let (folder, _) = program.to_str()?.rsplit_once('\\')?;
    // A program right on a drive has no folder.
    folder.contains('\\').then(|| PathBuf::from(format!("{folder}{FOLDER_SUFFIX}")))
}

/// The program's place, for the recovery service that runs from the update folder.
#[must_use]
pub fn program_beside(update_folder: &Path) -> Option<PathBuf> {
    let folder = update_folder.to_str()?.strip_suffix(FOLDER_SUFFIX).filter(|folder| !folder.ends_with('\\'))?;
    Some(PathBuf::from(format!("{folder}\\{PROGRAM_FILE}")))
}

fn is_service_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

impl RecoveryCommand {
    /// The command line, for the recovery service in this folder.
    ///
    /// # Errors
    ///
    /// A text, when a path or the name could change what the line says.
    pub fn format(&self, update_folder: &str) -> Result<String, String> {
        let exe = format!("{update_folder}\\{OWN_FILE}");
        let state_dir = self.state_dir.to_str().ok_or("the state folder's path is not text")?;
        for path in [exe.as_str(), state_dir] {
            validate_windows_local_path(path).map_err(|error| error.to_string())?;
        }
        if !is_service_name(&self.service) {
            return Err("the service's name is not one of ours".to_owned());
        }
        let Order { transaction, version, predecessor, candidate } = &self.order;
        Ok(format!(
            "\"{exe}\" {RECOVER_COMMAND} --service-name {} --state-dir \"{state_dir}\" --transaction {} --version {version} \
             --predecessor {predecessor} --candidate {candidate}",
            self.service,
            transaction.as_str(),
        ))
    }

    /// Reads the options as Windows gives them to the program.
    #[must_use]
    pub fn from_args(args: &[String]) -> Option<Self> {
        let names = ["--service-name", "--state-dir", "--transaction", "--version", "--predecessor", "--candidate"];
        let (pairs, []) = args.as_chunks::<2>() else { return None };
        if pairs.len() != names.len() || pairs.iter().zip(names).any(|([name, _], expected)| name != expected) {
            return None;
        }
        let [service, state_dir, transaction, version, predecessor, candidate] =
            <[&String; 6]>::try_from(pairs.iter().map(|[_, value]| value).collect::<Vec<_>>()).ok()?;
        if !is_service_name(service) || validate_windows_local_path(state_dir).is_err() {
            return None;
        }
        Some(Self {
            service: service.clone(),
            state_dir: PathBuf::from(state_dir),
            order: Order {
                transaction: Id::parse(transaction).ok()?,
                version: Version::parse(version).ok()?,
                predecessor: Sha256Hex::parse(predecessor).ok()?,
                candidate: Sha256Hex::parse(candidate).ok()?,
            },
        })
    }

    /// Reads a registered command line. `None` for anything that [`Self::format`] would not have written for this folder.
    #[must_use]
    pub fn parse(line: &str, update_folder: &str) -> Option<Self> {
        let rest = line.strip_prefix(&format!("\"{update_folder}\\{OWN_FILE}\" {RECOVER_COMMAND} "))?;
        // The only value with quotation marks is the state folder's.
        let mut quoted = rest.split('"');
        let (before, state_dir, after) = (quoted.next()?, quoted.next()?, quoted.next()?);
        let words = |text: &str| text.split_ascii_whitespace().map(str::to_owned).collect::<Vec<_>>();
        let args = [words(before), vec![state_dir.to_owned()], words(after)].concat();
        Self::from_args(&args).filter(|command| command.format(update_folder).is_ok_and(|same| same == line))
    }
}

/// Writes a command line and reads it back (`ownrmm-agent self-check`).
///
/// # Errors
///
/// What went wrong.
pub fn self_check_portable() -> Result<(), String> {
    let program = Path::new(r"C:\Program Files\OwnRMM\ownrmm-agent.exe");
    let folder = update_folder(program).ok_or("no update folder")?;
    let hash = Sha256Hex::of(b"");
    let order = Order {
        transaction: Id::from_bytes([1; 16]),
        version: Version::new(1, 0, 0),
        predecessor: hash,
        candidate: hash,
    };
    let command = RecoveryCommand {
        service: DEFAULT_SERVICE_NAME.to_owned(),
        state_dir: PathBuf::from(r"C:\ProgramData\x"),
        order,
    };
    let text = folder.to_str().ok_or("not text")?;
    let same = RecoveryCommand::parse(&command.format(text)?, text);
    let is_beside = program_beside(&folder).as_deref() == Some(program);
    if same.as_ref() == Some(&command) && is_beside && recovery_service_name(&command.service) == "OwnRMMRecovery" {
        Ok(())
    } else {
        Err("recovery command self-check failed".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOLDER: &str = r"C:\Program Files\OwnRMM Update";

    fn command() -> RecoveryCommand {
        RecoveryCommand {
            service: DEFAULT_SERVICE_NAME.to_owned(),
            state_dir: PathBuf::from(r"C:\ProgramData\Own RMM"),
            order: Order {
                transaction: Id::from_bytes([7; 16]),
                version: Version::new(1, 6, 0),
                predecessor: Sha256Hex([1; 32]),
                candidate: Sha256Hex([2; 32]),
            },
        }
    }

    #[test]
    fn up_11_the_command_line_is_read_back_as_it_was_written_and_nothing_else_is() {
        let line = command().format(FOLDER).expect("a line");
        assert!(
            line.starts_with("\"C:\\Program Files\\OwnRMM Update\\recovery.exe\" recover --service-name OwnRMMAgent")
        );
        assert_eq!(RecoveryCommand::parse(&line, FOLDER), Some(command()));
        assert_eq!(RecoveryCommand::parse(&line, r"C:\Program Files\Other Update"), None, "of another folder");
        for (from, to) in [
            ("--transaction", "--transactions"),
            ("--version 1.6.0", "--version 01.6.0"),
            ("--version 1.6.0", "--version 1.6.0 --version 1.7.0"),
            (" --candidate", "  --candidate"),
            ("C:\\ProgramData", "\\\\server\\share"),
            ("OwnRMMAgent", "Own RMMAgent"),
            ("recover ", "service "),
            ("0101", "010g"),
            ("\"C:\\ProgramData\\Own RMM\"", "C:\\ProgramData\\OwnRMM"),
        ] {
            let changed = line.replacen(from, to, 1);
            assert_ne!(changed, line, "{from}");
            assert_eq!(RecoveryCommand::parse(&changed, FOLDER), None, "{to}");
        }
        assert_eq!(RecoveryCommand::parse(&format!("{line} --more x"), FOLDER), None);
        assert_eq!(RecoveryCommand::parse(line.trim_start_matches('"'), FOLDER), None);
    }

    #[test]
    fn up_11_what_would_change_the_command_line_is_never_put_into_it() {
        for service in ["", "Own RMM", "x\" y", "a/b"] {
            assert!(RecoveryCommand { service: service.to_owned(), ..command() }.format(FOLDER).is_err(), "{service}");
        }
        for state_dir in ["C:\\x\" --candidate y", "relative", "C:\\x\\..\\y"] {
            assert!(RecoveryCommand { state_dir: PathBuf::from(state_dir), ..command() }.format(FOLDER).is_err());
        }
    }

    #[test]
    fn up_11_the_name_follows_from_the_agents() {
        assert_eq!(recovery_service_name("OwnRMMAgent"), "OwnRMMRecovery");
        assert_eq!(recovery_service_name("OwnRMM-test-4"), "OwnRMM-test-4Recovery");
        assert_eq!(self_check_portable(), Ok(()));
        for program in ["ownrmm-agent.exe", r"C:\ownrmm-agent.exe"] {
            assert_eq!(update_folder(Path::new(program)), None, "{program}");
        }
        for folder in [r"C:\Program Files\OwnRMM", r"C:\Program Files\ Update", " Update"] {
            assert!(program_beside(Path::new(folder)).is_none_or(|program| !program.is_absolute()), "{folder}");
        }
    }
}
