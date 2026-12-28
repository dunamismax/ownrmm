//! The Windows side of the local commands about signed-script mode (`SI-57`, `SI-58`): the files in the state folder, and
//! waking the service.

use std::io::{self, BufRead as _, Write as _};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_agent_core::clock::{OsRandom, SystemWallClock, WallClock};
use ownrmm_agent_core::os::Storage;
use ownrmm_agent_core::store::{IdentityState, read_identity_state};
use ownrmm_agent_core::trust::{LocalTrustAction, LocalTrustOutcome, LocalTrustRequest, Trust, TrustText};
use ownrmm_agent_core::uninstall::generate_report_id;
use ownrmm_proto::encoding::Id;
use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING};

use super::service::{query_service_current_state, wake_service};
use super::storage::WindowsStorage;
use super::uninstall::resolve_state_dir;
use crate::os::config::{MAX_CONFIG_BYTES, ServiceConfig};
use crate::os::trust_local::{self, EnrolledIdentity, LocalTrustCommand, Surroundings};

/// How long a command waits for the service, which may be in the middle of a connection attempt (`SI-57`, item 2).
const ANSWER_WAIT: Duration = Duration::from_secs(120);
/// How long a script waits for the agent to hear the time from its server.
const TIME_WAIT: Duration = Duration::from_secs(60);

fn open(state_dir: &Path) -> Result<WindowsStorage, String> {
    match WindowsStorage::existing(state_dir.to_path_buf()) {
        Ok(Some(storage)) => Ok(storage),
        Ok(None) => Err("the OwnRMM agent is not installed on this PC".to_owned()),
        Err(error) => Err(format!("the agent's folder cannot be opened: {error}. Run this as an administrator")),
    }
}

/// What the configuration says about the mode. One that cannot be read counts as one with a trust line.
pub(super) fn read_text(storage: &dyn Storage) -> TrustText {
    storage
        .read_file("config.json", MAX_CONFIG_BYTES)
        .ok()
        .and_then(|raw| ServiceConfig::parse_bytes(&raw).ok())
        .map_or_else(|| TrustText::Line(String::new()), |config| config.trust)
}

/// `ownrmm-agent trust show`.
pub fn show(service_name: &str, state_dir: Option<&Path>, tenant_override: Option<&Id>) -> Result<String, String> {
    let storage = open(&resolve_state_dir(service_name, state_dir))?;
    let text = read_text(&storage);
    // The monotonic clock only matters for the signed floor, which is not shown.
    let trust = Trust::read(&storage, &text, 0);
    // Read only non-secret identity metadata from `identity.cache` without touching DPAPI or private keys (`SI-111`).
    let identity = match read_identity_state(&storage) {
        Ok(IdentityState::Enrolled { device_id, public_key, .. }) => Some(EnrolledIdentity { device_id, public_key }),
        _ => None,
    };
    trust_local::describe(&trust, &text, identity.as_ref(), tenant_override, SystemWallClock.unix_ms())
}

struct ThisPc<'a> {
    service_name: &'a str,
    storage: WindowsStorage,
    waits_for_time_until: Instant,
}

impl Surroundings for ThisPc<'_> {
    fn send(&mut self, action: &LocalTrustAction, clock_confirmed: bool) -> Result<LocalTrustOutcome, String> {
        self.send_with_weaker(action, clock_confirmed).map(|(outcome, _)| outcome)
    }

    fn send_with_weaker(
        &mut self,
        action: &LocalTrustAction,
        clock_confirmed: bool,
    ) -> Result<(LocalTrustOutcome, Vec<String>), String> {
        if !matches!(query_service_current_state(self.service_name), Ok(SERVICE_RUNNING | SERVICE_START_PENDING)) {
            return Err("the agent is not running. Start it first: ownrmm-agent start".to_owned());
        }
        let request_id = generate_report_id(&OsRandom).map_err(|error| error.to_string())?;
        let request = LocalTrustRequest { request_id, action: action.clone(), clock_confirmed };
        trust_local::leave_request(&self.storage, &OsRandom, &request, SystemWallClock.unix_ms())?;
        let deadline = Instant::now() + ANSWER_WAIT;
        let mut wake_again = Instant::now();
        while Instant::now() < deadline {
            // A service that is still starting cannot be woken yet. It also looks by itself when it has started.
            if Instant::now() >= wake_again {
                let _ = wake_service(self.service_name);
                wake_again = Instant::now() + Duration::from_secs(5);
            }
            if let Some(answer) = trust_local::take_answer_with_weaker(&self.storage, &request.request_id) {
                return Ok(answer);
            }
            thread::sleep(Duration::from_millis(200));
        }
        if trust_local::take_back(&self.storage, &request.request_id) {
            return Err("the agent did not answer in two minutes. Nothing was changed.".to_owned());
        }
        // It may have answered in this very moment.
        trust_local::take_answer_with_weaker(&self.storage, &request.request_id).ok_or_else(|| {
            "the agent took the request and did not answer, so it is not known whether anything was changed. Run: \
             ownrmm-agent trust show"
                .to_owned()
        })
    }

    fn ask(&mut self, question: &str) -> Option<String> {
        print!("{question}");
        let _ = io::stdout().flush();
        let mut line = String::new();
        match io::stdin().lock().read_line(&mut line) {
            Ok(1..) => Some(line),
            Ok(0) | Err(_) => None,
        }
    }

    fn say(&mut self, line: &str) {
        println!("{line}");
    }

    fn wall_ms(&self) -> u64 {
        SystemWallClock.unix_ms()
    }

    fn wait_for_time(&mut self) -> bool {
        thread::sleep(Duration::from_secs(3));
        Instant::now() < self.waits_for_time_until
    }
}

/// `ownrmm-agent trust join`, `new-record` and `leave`.
pub fn change(service_name: &str, state_dir: Option<&Path>, command: &LocalTrustCommand) -> Result<(), String> {
    let storage = open(&resolve_state_dir(service_name, state_dir))?;
    let waits_for_time_until = Instant::now() + TIME_WAIT;
    trust_local::carry_out(command, &mut ThisPc { service_name, storage, waits_for_time_until })
}
