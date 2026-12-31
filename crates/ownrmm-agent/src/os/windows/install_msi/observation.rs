//! PK-44. Accept only records written by the new, still-running instance after an intact log boundary.
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::super::{
    acl::{self, AclPolicy},
    own_folder, recovery,
};
use super::{
    ROOT,
    files::{self, Id},
};
use crate::os::DEFAULT_SERVICE_NAME;
use crate::os::install_msi::{MAX_LOG, Verdict, observe};
use ownrmm_agent_core::update::transaction::Process;
use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_STOPPED};

fn service() -> Option<Option<Process>> {
    let status = match recovery::service_status(DEFAULT_SERVICE_NAME) {
        Ok(s) => s,
        Err(ERROR_SERVICE_DOES_NOT_EXIST) => return Some(None),
        Err(_) => return None,
    };
    match status.dwCurrentState {
        SERVICE_STOPPED => Some(None),
        SERVICE_RUNNING if status.dwProcessId != 0 => Some(Some(recovery::process(status.dwProcessId)?)),
        _ => None,
    }
}

struct Log {
    id: Id,
    file: File,
    bytes: Vec<u8>,
    offset: u64,
}
impl Log {
    fn read(name: &str, boundary: Option<&Self>, capture: bool) -> Option<Option<Self>> {
        let root = Path::new(ROOT);
        let path = root.join("logs").join(name);
        acl::verify_ancestors(&path, true).ok()?;
        if files::absent(&path) {
            return Some(None);
        }
        acl::verify_path_custody(&root.join("logs"), AclPolicy::ProtectedState, true).ok()?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&path)
            .ok()?;
        acl::verify_handle_custody(file.as_raw_handle(), AclPolicy::ProtectedState).ok()?;
        let id = files::file_id(file.as_raw_handle())?;
        let size = file.metadata().ok()?.len();
        // The final record may put an old file over the rotation threshold. An unrelated rotation
        // needs metadata only. Keep a fixed tail of the original boundary to detect replacement
        // or truncation without spending the entire observation budget on old records.
        let offset = if let Some(prior) = boundary.filter(|b| b.id == id) {
            prior.offset
        } else if name == "agent.log.1" {
            size
        } else if capture {
            size.saturating_sub(16 * 1024)
        } else {
            0
        };
        let len = usize::try_from(size.checked_sub(offset)?).ok()?;
        if len > MAX_LOG {
            return None;
        }
        let mut bytes = vec![0u8; len];
        file.seek(SeekFrom::Start(offset)).ok()?;
        file.read_exact(&mut bytes).ok()?;
        let log = Self { id, file, bytes, offset };
        log.still(name).then_some(Some(log))
    }
    fn still(&self, name: &str) -> bool {
        let path = Path::new(ROOT).join("logs").join(name);
        let handle = self.file.as_raw_handle();
        self.file.metadata().is_ok_and(|meta| meta.len() == self.offset + self.bytes.len() as u64)
            && files::file_id(handle) == Some(self.id)
            && own_folder::final_path(handle)
                .is_some_and(|p| p.eq_ignore_ascii_case(&format!(r"\\?\{}", path.display())))
    }
}

pub(super) struct Boundary {
    current: Option<Log>,
    previous: Option<Id>,
    service: Option<Process>,
    at: u64,
}

impl Boundary {
    pub fn capture() -> Option<Self> {
        let before = service()?;
        let current = Log::read("agent.log", None, true)?;
        if current.as_ref().is_some_and(|log| !log.bytes.is_empty() && !log.bytes.ends_with(b"\n")) {
            return None;
        }
        let previous = Log::read("agent.log.1", None, true)?.map(|log| log.id);
        if before != service()? {
            return None;
        }
        let at = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_nanos() / 100 + 116_444_736_000_000_000;
        Some(Self { current, previous, service: before, at: u64::try_from(at).ok()? })
    }

    fn poll(&self) -> Option<Verdict> {
        let Some(running) = service()? else { return Some(Verdict::Unknown) };
        if Some(running) == self.service || running.created <= self.at {
            return Some(Verdict::Unknown);
        }
        let Some(current) = Log::read("agent.log", self.current.as_ref(), false)? else {
            return Some(Verdict::Unknown);
        };
        let previous = Log::read("agent.log.1", self.current.as_ref(), false)?;
        let prior = previous.as_ref().map(|log| log.id);
        let mut fresh = Vec::new();
        match &self.current {
            Some(old) if old.id == current.id && prior == self.previous => {
                fresh.extend_from_slice(current.bytes.strip_prefix(old.bytes.as_slice())?)
            }
            Some(old) if prior == Some(old.id) => {
                let rotated = &previous.as_ref()?.bytes;
                if !rotated.ends_with(b"\n") {
                    return None;
                }
                fresh.extend_from_slice(rotated.strip_prefix(old.bytes.as_slice())?);
                fresh.extend_from_slice(&current.bytes);
            }
            None if prior == self.previous => fresh.extend_from_slice(&current.bytes),
            _ => return None,
        }
        let verdict = observe(&fresh, running)?;
        if !current.still("agent.log")
            || previous.is_some_and(|p| !p.still("agent.log.1"))
            || service()? != Some(running)
        {
            return None;
        }
        Some(verdict)
    }

    pub fn wait(&self) -> Verdict {
        let start = Instant::now();
        let limit = Duration::from_secs(60);
        while start.elapsed() < limit {
            match self.poll() {
                None => break,
                Some(Verdict::Unknown) => {
                    std::thread::sleep(Duration::from_millis(500).min(limit.saturating_sub(start.elapsed())))
                }
                Some(verdict) if start.elapsed() < limit => return verdict,
                Some(_) => break,
            }
        }
        Verdict::Unknown
    }
}
