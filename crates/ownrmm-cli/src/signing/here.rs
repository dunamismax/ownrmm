//! Whether a private key may be used on this PC (`SI-54`, `SI-74`).
//!
//! A server that has been taken over can run its own code on a PC that it manages, and would read the key file and wait
//! for the passphrase. Only an agent that says itself that it starts nothing unsigned changes that, and only for a root
//! key that whoever sits here has entered. Every doubt refuses.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ownrmm_proto::intent::{AGENT_SERVICE, AGENT_STATE_KEY, AGENT_STATE_VALUE, AgentState, TrustAnchor};

use super::End;
use super::home::KnownTenant;

/// What the tool finds on this PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Here {
    /// No trace of the agent.
    NoAgent,
    /// The agent is installed, or may be, and does not say what it enforces.
    Silent,
    /// Windows is not where the tool can ask it. Nothing was started to find out more.
    Elsewhere,
    /// The agent that runs now says this.
    Says(Box<AgentState>),
}

/// What a private key is wanted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUse {
    /// An operator signs a script, or makes a key for that.
    Operator,
    /// The root holder signs a list.
    Root,
    /// The owner signs a release (`PR-99`).
    Release,
}

/// Where the programs of Windows are that are asked. Nobody without administrator rights can write there, which cannot
/// be said of a folder that the environment names.
const SYSTEM32: &str = r"C:\Windows\System32";
/// What `sc query` ends with for a service that does not exist.
const NO_SUCH_SERVICE: i32 = 1060;
/// What `reg query` ends with when there is no such value, and when it fails: see [`known_absent`].
const NO_SUCH_VALUE: i32 = 1;

/// Whether a private key may be used here. The tenants are read only when they decide: a file that is damaged is no reason
/// against a PC without the agent.
pub fn may_use(
    here: &Here,
    wanted: KeyUse,
    tenants: impl FnOnce() -> Result<Vec<KnownTenant>, End>,
) -> Result<(), End> {
    let state = match (here, wanted) {
        (Here::NoAgent, _) => return Ok(()),
        (Here::Elsewhere, _) => {
            return Err("Windows is not in C:\\Windows on this PC, or the environment says that it is not. The tool \
                        cannot ask Windows there whether a server manages this PC. Use another PC. Nothing was signed."
                .into());
        }
        (_, KeyUse::Root) => {
            return Err(
                "The OwnRMM agent is on this PC, or may be, and a root key is never used on such a PC. Use one \
                        that OwnRMM does not manage. Nothing was signed."
                    .into(),
            );
        }
        (_, KeyUse::Release) => {
            return Err(
                "The OwnRMM agent is on this PC, or may be, and a release key is never used on such a PC: whoever has it \
                 can replace every agent. Use one that is offline and that OwnRMM does not manage. Nothing was signed."
                    .into(),
            );
        }
        (Here::Silent, KeyUse::Operator) => {
            return Err("The OwnRMM agent is on this PC, or may be, and it does not say that it runs only signed \
                        scripts. A server that has been taken over can run its own code here, and would take your key. \
                        Use a PC that OwnRMM does not manage, or one in signed-script mode. Nothing was signed."
                .into());
        }
        (Here::Says(state), KeyUse::Operator) => state,
    };
    let entered =
        |anchor: TrustAnchor| anchor.tenant_id() == state.trust.tenant_id() && anchor.root() == state.trust.root();
    if !state.enforces_script() {
        Err("The OwnRMM agent on this PC does not check scripts. Nothing was signed.".into())
    } else if tenants()?.iter().filter_map(KnownTenant::anchor).any(entered) {
        Ok(())
    } else {
        Err("This PC runs what is signed under a root key that this tool does not know. If it is your tenant's, enter \
             the tenant first, with the trust line from whoever holds the root key: ownrmm-cli signing add-tenant. \
             Nothing was signed."
            .into())
    }
}

/// Looks at this PC. It is a sign for an honest PC: on one that a server has already misused, nothing that runs there can
/// be believed. An agent under other names for its folders and its service at once is found only if it is in the mode.
pub fn look() -> Here {
    if !cfg!(windows) {
        return Here::NoAgent;
    }
    let system = |name: &str| std::env::var_os(name);
    // Before anything is started: where Windows is on another drive, any user may have made this folder and what is in it.
    if !is_usual(system("SystemRoot")) {
        return Here::Elsewhere;
    }
    // The value first and the process after it: a word that is older than the process is worth nothing.
    let value = known_absent(read_value(&format!(r"HKLM\{AGENT_STATE_KEY}"), AGENT_STATE_VALUE), || {
        read_value(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild")
    });
    let service = ask("sc.exe", &["queryex", AGENT_SERVICE]);
    let traced = agents_places(system).iter().any(|place| place.join("OwnRMM").exists());
    judge(traced, value.as_ref(), service.as_ref())
}

/// Whether Windows says that it is where [`SYSTEM32`] is.
pub fn is_usual(system_root: Option<OsString>) -> bool {
    system_root.is_some_and(|root| root.eq_ignore_ascii_case(r"C:\Windows"))
}

fn read_value(key: &str, name: &str) -> Option<Answer> {
    ask("reg.exe", &["query", key, "/v", name, "/reg:64"])
}

/// `reg query` ends with the same number for a value that is not there and for every failure. So where it finds nothing, it
/// has to find something that every Windows has: otherwise nobody knows.
pub fn known_absent(value: Option<Answer>, always_there: impl FnOnce() -> Option<Answer>) -> Option<Answer> {
    value.filter(|found| found.code != NO_SUCH_VALUE || always_there().is_some_and(|other| other.code == 0))
}

/// How a program of Windows ended, and what it printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Its exit code.
    pub code: i32,
    /// Its output.
    pub text: String,
}

pub fn ask(program: &str, arguments: &[&str]) -> Option<Answer> {
    let program = PathBuf::from(SYSTEM32).join(program);
    let answer = Command::new(program).args(arguments).stdin(Stdio::null()).output().ok()?;
    Some(Answer { code: answer.status.code()?, text: String::from_utf8_lossy(&answer.stdout).into_owned() })
}

/// What the answers come to. Whoever cannot be asked may have something to hide: that is a trace.
pub fn judge(folders: bool, value: Option<&Answer>, service: Option<&Answer>) -> Here {
    let none = |answer: Option<&Answer>, code: i32| answer.is_some_and(|answer| answer.code == code);
    if !folders && none(value, NO_SUCH_VALUE) && none(service, NO_SUCH_SERVICE) {
        return Here::NoAgent;
    }
    let good = |answer: Option<&Answer>| answer.filter(|answer| answer.code == 0).map(|answer| answer.text.clone());
    let state = good(value).and_then(|text| state_in(&text));
    let process = good(service).and_then(|text| running_process(&text, AGENT_SERVICE));
    match state {
        Some(state) if process == Some(state.process_id) => Here::Says(Box::new(state)),
        _ => Here::Silent,
    }
}

/// The one text value in what `reg query` prints. The words around it are in the language of Windows.
fn state_in(printed: &str) -> Option<AgentState> {
    let mut found = printed.lines().filter_map(|line| {
        let rest = line.trim_start().strip_prefix(AGENT_STATE_VALUE)?.trim_start().strip_prefix("REG_SZ")?;
        AgentState::parse(rest.trim()).ok()
    });
    let state = found.next()?;
    if found.next().is_none() { Some(state) } else { None }
}

/// The process of a service that runs, from what `sc queryex` prints. The names of its lines are in the language of
/// Windows, so they are told apart by their order: the name, the type, the state, four numbers, the process, the flags.
pub fn running_process(printed: &str, service: &str) -> Option<u32> {
    const RUNNING: &str = "4";
    let values: Vec<&str> =
        printed.lines().filter_map(|line| line.split_once(':')).map(|(_, value)| value.trim()).collect();
    let [name, _type, state, _, _, _, _, process, _flags] = values.as_slice() else { return None };
    let running = name.eq_ignore_ascii_case(service) && state.split_whitespace().next() == Some(RUNNING);
    process.parse().ok().filter(|_| running)
}

/// The folders that an install puts a folder of its own in: where Windows says they are, and where they usually are.
pub fn agents_places(system: impl Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let mut places = vec![PathBuf::from(r"C:\Program Files"), PathBuf::from(r"C:\ProgramData")];
    places.extend(["ProgramFiles", "ProgramW6432", "ProgramData"].into_iter().filter_map(system).map(PathBuf::from));
    places
}
