//! The hold on Windows' own automatic updating, on Windows (`docs/spec/patching.md`, `WU-16`, `WU-161` to `WU-171`): the
//! record under a key of the agent's own, the two policy values, and the scheduled task that gives them back when the
//! agent no longer can.
//!
//! What is done, and in which order, is `ownrmm_agent_core::patch::carry_out`'s alone. Every call here is one step of it.

#![expect(unsafe_code, reason = "Win32 Registry FFI wrappers live exclusively under crates/ownrmm-agent/src/os/")]

use std::fs::File;
use std::io::Read;
use std::os::windows::io::FromRawHandle as _;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::Duration;

use ownrmm_agent_core::patch::{
    GroupPolicyValue, HeldValue, HoldFault, HoldOrder, HoldStore, RawHold, RawPolicyValue, Wrote, carry_out,
    remove_for_good,
};
use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN_FOR_BACKUP_INTENT;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName, NetSetupUnjoined, NetSetupWorkgroupName,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_READ_DATA, READ_CONTROL};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, RegDeleteValueW, RegOpenKeyExW,
};
use windows_sys::core::GUID;

use super::super::hold_net::{
    TASK_FOLDER, TASK_PATH, is_the_systems, policy_file_says, runs_as_system, task_time, task_xml,
};
use super::acl::{
    RelativeOpenError, handle_is_directory, handle_is_reparse_point, open_user_file_no_follow,
    open_user_path_metadata_no_follow,
};
use super::backup::is_the_machines;
use super::handle::to_wide_null;
use super::process::windows_system_directory;
use super::registry::{OwnedHkey, open_hklm_readonly, query_raw_value, read_key_string};
use super::state_value;
use super::wmi::{ComApartmentGuard, OwnedVariant};
use super::wua::{Fault, Object, POLICY_AU_KEY};

/// A key of the agent's own, beside its other one, so that no other part of the agent deletes it.
pub(super) const RECORD_KEY: &str = r"SOFTWARE\OwnRMMUpdateHold";
const RECORD_VALUE: &str = "Hold";
/// `Schedule.Service`.
const CLSID_TASK_SCHEDULER: GUID = GUID::from_u128(0x0f87369f_a4e5_4cfc_bd3e_73e6154572dd);
const TASK_CREATE_OR_UPDATE: i32 = 6;
const TASK_LOGON_SERVICE_ACCOUNT: i32 = 5;
/// `SYSTEM` and Administrators all, users read.
const TASK_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";
/// The same for the folder and whatever comes into it.
const FOLDER_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)";
/// The owner and the access list, of what `GetSecurityDescriptor` can say.
const OWNER_AND_LIST: i32 = 1 | 4;
/// Hidden tasks as well.
const TASK_ENUM_HIDDEN: i32 = 1;
/// So many tasks in a folder that a user has made are cleared away, and no more.
const MOST_TASKS: i32 = 256;
/// No such file, no such folder: no such task.
const NOT_THERE: [Fault; 2] = [0x8007_0002, 0x8007_0003];
/// How long an uninstall waits for the hold (`WU-162`).
const RELEASE_LIMIT: Duration = Duration::from_secs(30);
/// No policy file of a PC is near this.
const MAX_POLICY_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Only a build that may take a hold has this text, and `scripts/agent-cannot-install.sh` looks for it (`WU-170`). The code
/// that writes the values uses it, or the linker would leave it out.
#[cfg(feature = "windows-updates")]
const TAKES: &str = "takes-a-hold-on-windows-updates";

/// The registry and the task scheduler of this PC. Needs a COM apartment.
#[derive(Debug, Default)]
pub struct WindowsHoldStore;

fn failed<T>(_: T) -> HoldFault {
    HoldFault
}

fn text(value: &str) -> Result<OwnedVariant, HoldFault> {
    OwnedVariant::from_string(value).map_err(failed)
}

fn folder(path: &str) -> Result<Object, Fault> {
    let scheduler = Object::create(&CLSID_TASK_SCHEDULER)?;
    scheduler.call("Connect", Vec::new())?;
    let path = OwnedVariant::from_string(path).map_err(|_| Fault::MAX)?;
    Object::from_variant(&scheduler.call("GetFolder", vec![path])?)
}

/// What is not there is `None`.
fn found(object: Result<Object, Fault>) -> Result<Option<Object>, HoldFault> {
    match object {
        Ok(object) => Ok(Some(object)),
        Err(code) if NOT_THERE.contains(&code) => Ok(None),
        Err(_) => Err(HoldFault),
    }
}

/// Whether only the system can change this folder or this task (`WU-163`).
fn is_protected(object: &Object) -> Result<bool, HoldFault> {
    let said = object.call("GetSecurityDescriptor", vec![OwnedVariant::from_i32(OWNER_AND_LIST)]).map_err(failed)?;
    Ok(said.extract().as_str().is_some_and(is_the_systems))
}

/// The folder of the task, whoever made it.
fn own_folder() -> Result<Option<Object>, HoldFault> {
    found(folder(&format!(r"\{TASK_FOLDER}")))
}

/// Whatever has the task's name, whoever made it.
fn any_task() -> Result<Option<Object>, HoldFault> {
    found(folder(r"\").and_then(|root| {
        let path = OwnedVariant::from_string(TASK_PATH).map_err(|_| Fault::MAX)?;
        Object::from_variant(&root.call("GetTask", vec![path])?)
    }))
}

fn is_ours(task: &Object) -> Result<bool, HoldFault> {
    Ok(is_protected(task)? && task.text("Xml").as_deref().is_some_and(runs_as_system))
}

/// The agent's own task. One that a user has made, or could change or delete, is none.
fn task() -> Result<Option<Object>, HoldFault> {
    let Some(folder) = own_folder()? else { return Ok(None) };
    if !is_protected(&folder)? {
        return Ok(None);
    }
    let Some(task) = any_task()? else { return Ok(None) };
    Ok(is_ours(&task)?.then_some(task))
}

/// Makes the folder, so that no user can change what is in it. One that a user has made goes first, with the tasks in it: a
/// new access list on it would not end what somebody holds open already. If it does not go, there is no way back and no hold.
fn make_folder(root: &Object) -> Result<(), HoldFault> {
    if let Some(folder) = own_folder()? {
        if is_protected(&folder)? {
            return Ok(());
        }
        let tasks = folder.call("GetTasks", vec![OwnedVariant::from_i32(TASK_ENUM_HIDDEN)]).map_err(failed)?;
        let tasks = Object::from_variant(&tasks).map_err(failed)?;
        for _ in 0..tasks.int("Count").unwrap_or(0).min(MOST_TASKS) {
            // The collection stays as it was read, and counts from 1.
            let names = folder.call("GetTasks", vec![OwnedVariant::from_i32(TASK_ENUM_HIDDEN)]).map_err(failed)?;
            let first = Object::from_variant(&names).and_then(|names| names.item(1)).map_err(failed)?;
            let name = first.text("Name").ok_or(HoldFault)?;
            folder.call("DeleteTask", vec![text(&name)?, OwnedVariant::from_i32(0)]).map_err(failed)?;
        }
        root.call("DeleteFolder", vec![text(TASK_FOLDER)?, OwnedVariant::from_i32(0)]).map_err(failed)?;
    }
    root.call("CreateFolder", vec![text(TASK_FOLDER)?, text(FOLDER_SDDL)?]).map(drop).map_err(failed)
}

/// Writes one of the two values, and makes the key if there is none.
#[cfg(feature = "windows-updates")]
fn write_policy_value(key: &str, name: &str, data: u32) -> Result<(), HoldFault> {
    use windows_sys::Win32::System::Registry::{REG_OPTION_NON_VOLATILE, RegCreateKeyExW, RegSetValueExW};
    if std::hint::black_box(TAKES).is_empty() {
        return Err(HoldFault);
    }
    let (key, name) = (to_wide_null(key).map_err(failed)?, to_wide_null(name).map_err(failed)?);
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: `key` is NUL-terminated and `raw` receives a handle that `OwnedHkey` closes. The key inherits its protection.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            ptr::null(),
            &mut raw,
            ptr::null_mut(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(HoldFault);
    }
    let key = OwnedHkey::new(raw);
    let bytes = data.to_le_bytes();
    // SAFETY: `key` is open for writing, `name` is NUL-terminated and `bytes` has four bytes.
    let code = unsafe { RegSetValueExW(key.raw(), name.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) };
    if code == ERROR_SUCCESS { Ok(()) } else { Err(HoldFault) }
}

/// Deletes a value under `HKLM`. One that is not there is deleted already.
fn delete_registry_value(key: &str, name: &str) -> Result<(), HoldFault> {
    let (key, name) = (to_wide_null(key).map_err(failed)?, to_wide_null(name).map_err(failed)?);
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: `key` is NUL-terminated and `raw` receives a handle that `OwnedHkey` closes.
    let code = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &mut raw) };
    match code {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(()),
        _ => return Err(HoldFault),
    }
    let key = OwnedHkey::new(raw);
    // SAFETY: `key` is open for writing and `name` is NUL-terminated.
    match unsafe { RegDeleteValueW(key.raw(), name.as_ptr()) } {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        _ => Err(HoldFault),
    }
}

/// Where Windows keeps what Group Policy has set: that of a domain, and that of this PC (`WU-166`).
fn policy_files() -> Result<[PathBuf; 2], HoldFault> {
    let system = windows_system_directory().map_err(failed)?;
    let data = std::env::var_os("ProgramData").ok_or(HoldFault)?;
    Ok([Path::new(&data).join("ntuser.pol"), Path::new(&system).join(r"GroupPolicy\Machine\Registry.pol")])
}

/// What this policy file says of the value. Every user can make a file, directory, symlink, or oplocked
/// obstruction in `C:\ProgramData`, so anything that is not a machine-owned regular policy file says nothing
/// without blocking `ownrmm-wua` or failing the Windows Update hold (`WU-16`, `WU-166`, `TM-39`, `TM-40`).
fn file_says(path: &Path, which: HeldValue) -> Result<Option<GroupPolicyValue>, HoldFault> {
    let (Some(parent), Some(file_name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Err(HoldFault);
    };
    let handle = match open_user_file_no_follow(
        parent,
        &[],
        file_name,
        FILE_READ_DATA | READ_CONTROL,
        FILE_OPEN_FOR_BACKUP_INTENT,
    ) {
        Ok(handle) => handle,
        Err(RelativeOpenError::NotFound) => return Ok(None),
        Err(
            RelativeOpenError::ReparsePoint
            | RelativeOpenError::Hardlinked
            | RelativeOpenError::NotRegularFile
            | RelativeOpenError::Oplocked
            | RelativeOpenError::AccessDenied
            | RelativeOpenError::SharingViolation,
        ) => {
            // Inspect metadata without triggering oplock breaks: if the path is missing, a directory, a reparse
            // point, or not owned by SYSTEM/Administrators, it is a user-controlled obstruction rather than a
            // machine Group Policy file and says nothing.
            let meta = match open_user_path_metadata_no_follow(parent, file_name) {
                Ok(meta) => meta,
                Err(RelativeOpenError::NotFound) => return Ok(None),
                Err(_) => return Err(HoldFault),
            };
            if !is_the_machines(meta.raw())
                || handle_is_reparse_point(meta.raw()).unwrap_or(true)
                || handle_is_directory(meta.raw()).unwrap_or(true)
            {
                return Ok(None);
            }
            return Err(HoldFault);
        }
        Err(_) => return Err(HoldFault),
    };
    if !is_the_machines(handle.raw()) {
        return Ok(None);
    }
    // SAFETY: `handle` is an owned, valid Win32 file handle; transferring ownership to `std::fs::File` closes it
    // cleanly on drop.
    let file = unsafe { File::from_raw_handle(handle.into_raw()) };
    let mut bytes = Vec::new();
    file.take(MAX_POLICY_FILE_BYTES + 1).read_to_end(&mut bytes).map_err(failed)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_POLICY_FILE_BYTES {
        return Err(HoldFault);
    }
    policy_file_says(&bytes, which).ok_or(HoldFault)
}

impl HoldStore for WindowsHoldStore {
    fn record(&self) -> Result<Option<String>, HoldFault> {
        let Some(key) = open_hklm_readonly(RECORD_KEY).map_err(failed)? else { return Ok(None) };
        match query_raw_value(&key, RECORD_VALUE, 64 * 1024).map_err(failed)? {
            None => Ok(None),
            // One of another type is a record that says nothing.
            Some(_) => Ok(Some(read_key_string(&key, RECORD_VALUE).ok().flatten().unwrap_or_default())),
        }
    }

    fn set_record(&mut self, text: &str) -> Result<(), HoldFault> {
        state_value::write_kept(RECORD_KEY, RECORD_VALUE, text).map_err(failed)
    }

    fn delete_record(&mut self) -> Result<(), HoldFault> {
        delete_registry_value(RECORD_KEY, RECORD_VALUE)?;
        state_value::delete_key(RECORD_KEY);
        if self.record()?.is_none() { Ok(()) } else { Err(HoldFault) }
    }

    fn value(&self, which: HeldValue) -> Result<Option<RawPolicyValue>, HoldFault> {
        let Some(key) = open_hklm_readonly(POLICY_AU_KEY).map_err(failed)? else { return Ok(None) };
        Ok(match query_raw_value(&key, which.name(), 64 * 1024).map_err(failed)? {
            None => None,
            Some((REG_DWORD, bytes)) => Some(
                <[u8; 4]>::try_from(bytes)
                    .map_or(RawPolicyValue::Other, |bytes| RawPolicyValue::Number(u32::from_le_bytes(bytes))),
            ),
            Some(_) => Some(RawPolicyValue::Other),
        })
    }

    #[cfg(feature = "windows-updates")]
    fn set_value(&mut self, which: HeldValue) -> Result<(), HoldFault> {
        write_policy_value(POLICY_AU_KEY, which.name(), which.data())
    }

    #[cfg(not(feature = "windows-updates"))]
    fn set_value(&mut self, _: HeldValue) -> Result<(), HoldFault> {
        Err(HoldFault)
    }

    fn delete_value(&mut self, which: HeldValue) -> Result<(), HoldFault> {
        delete_registry_value(POLICY_AU_KEY, which.name())
    }

    fn net(&self) -> Result<Option<u64>, HoldFault> {
        let Some(task) = task()? else { return Ok(None) };
        // One that somebody has switched off is no way back.
        if task.flag("Enabled") != Some(true) {
            return Ok(None);
        }
        Ok(Some(task.text("Xml").as_deref().and_then(task_time).unwrap_or(0)))
    }

    fn set_net(&mut self, at_ms: u64, wrote: &Wrote) -> Result<(), HoldFault> {
        let system = windows_system_directory().map_err(failed)?;
        let root = folder(r"\").map_err(failed)?;
        make_folder(&root)?;
        // Windows keeps the owner and the rights of a task that it writes over.
        if let Some(task) = any_task()?
            && !is_ours(&task)?
        {
            root.call("DeleteTask", vec![text(TASK_PATH)?, OwnedVariant::from_i32(0)]).map_err(failed)?;
        }
        let arguments = vec![
            text(TASK_PATH)?,
            text(&task_xml(&system, at_ms, wrote))?,
            OwnedVariant::from_i32(TASK_CREATE_OR_UPDATE),
            text("S-1-5-18")?,
            OwnedVariant::new(),
            OwnedVariant::from_i32(TASK_LOGON_SERVICE_ACCOUNT),
            text(TASK_SDDL)?,
        ];
        root.call("RegisterTask", arguments).map(drop).map_err(failed)
    }

    fn run_net(&mut self) -> Result<(), HoldFault> {
        let task = task()?.ok_or(HoldFault)?;
        task.call("Run", vec![OwnedVariant::new()]).map(drop).map_err(failed)
    }

    fn delete_net(&mut self) -> Result<(), HoldFault> {
        let is_there = task()?.is_some();
        let root = folder(r"\").map_err(failed)?;
        if is_there {
            root.call("DeleteTask", vec![text(TASK_PATH)?, OwnedVariant::from_i32(0)]).map_err(failed)?;
        }
        // Only an empty one goes. A task that has removed itself leaves one. What a user has made there stays theirs.
        if own_folder()?.is_some_and(|folder| is_protected(&folder) == Ok(true)) {
            let _ = root.call("DeleteFolder", vec![text(TASK_FOLDER)?, OwnedVariant::from_i32(0)]);
        }
        if task()?.is_none() { Ok(()) } else { Err(HoldFault) }
    }

    fn group_policy(&self, which: HeldValue) -> Result<Option<GroupPolicyValue>, HoldFault> {
        let mut says = None;
        // What sets it counts more than what names it in another way.
        for path in policy_files()? {
            says = match (says, file_says(&path, which)?) {
                (Some(GroupPolicyValue::Sets(data)), _) => Some(GroupPolicyValue::Sets(data)),
                (earlier, later) => later.or(earlier),
            };
        }
        Ok(says)
    }
}

/// Whether this PC is in a domain (`WU-166`).
pub(super) fn read_domain() -> Option<bool> {
    let mut name = ptr::null_mut();
    let mut status = 0;
    // SAFETY: both are valid places for a result, and the first argument means this PC.
    let code = unsafe { NetGetJoinInformation(ptr::null(), &mut name, &mut status) };
    if !name.is_null() {
        // SAFETY: `NetGetJoinInformation` allocated it, and nothing reads it.
        unsafe { NetApiBufferFree(name.cast()) };
    }
    if code != ERROR_SUCCESS {
        return None;
    }
    match status {
        _ if status == NetSetupDomainName => Some(true),
        _ if status == NetSetupWorkgroupName || status == NetSetupUnjoined => Some(false),
        _ => None,
    }
}

/// Whether this process has given the hold back for good. Held while the hold is changed, so that an order which is still
/// on its way can neither come between nor come after.
static RELEASED: Mutex<bool> = Mutex::new(false);

/// Does what the engine ordered. Needs a COM apartment.
pub(super) fn follow(order: HoldOrder) -> RawHold {
    let released = RELEASED.lock().unwrap_or_else(PoisonError::into_inner);
    if *released { RawHold::read(&WindowsHoldStore) } else { carry_out(&mut WindowsHoldStore, order) }
}

/// Gives the hold back because the agent is being removed (`WU-162`). Nothing else depends on it: what stays, the
/// scheduled task removes.
///
/// On a thread of its own, because it needs an apartment and the caller may have another kind. It is waited for no longer
/// than [`RELEASE_LIMIT`]: a scheduler that hangs must not keep the agent on the PC.
pub fn release_for_good() -> bool {
    let wall_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| u64::try_from(time.as_millis()).unwrap_or(0));
    let (tell, told) = mpsc::sync_channel(1);
    let started = std::thread::Builder::new().name("ownrmm-hold".to_owned()).spawn(move || {
        let mut released = RELEASED.lock().unwrap_or_else(PoisonError::into_inner);
        *released = true;
        let done = ComApartmentGuard::init_mta()
            .map_err(failed)
            .and_then(|_apartment| remove_for_good(&mut WindowsHoldStore, wall_ms));
        let _ = tell.send(done.is_ok());
    });
    started.is_ok() && told.recv_timeout(RELEASE_LIMIT).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One after the other: they share the task and the record of this PC.
    static ONE: Mutex<()> = Mutex::new(());

    fn on_this_pc(test: impl FnOnce(&mut WindowsHoldStore) + Send + 'static) {
        let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        let run = std::thread::spawn(move || {
            let _apartment = ComApartmentGuard::init_mta().expect("an apartment");
            assert_eq!(WindowsHoldStore.record(), Ok(None), "no test runs beside an agent that holds something");
            test(&mut WindowsHoldStore);
        });
        assert!(run.join().is_ok());
    }

    #[test]
    fn wu_163_the_task_is_there_with_its_time_and_goes_without_a_trace() {
        on_this_pc(|store| {
            assert_eq!(store.net(), Ok(None));
            let both: Wrote = HeldValue::ALL.into_iter().collect();
            // Windows keeps the time in the zone of the PC. So also the moments around each change of the clock in 2027 in
            // Berlin, New York and Sydney, and the hours that come twice there.
            const CHANGES: [u64; 6] =
                [1_806_195_600, 1_824_944_400, 1_805_007_600, 1_825_567_200, 1_806_768_000, 1_822_492_800];
            let around = CHANGES.into_iter().flat_map(|at| [at - 1_800, at - 1, at, at + 1_800]);
            for at_ms in [1_900_000_000, 1_900_086_400].into_iter().chain(around).map(|at| at * 1_000) {
                assert_eq!(store.set_net(at_ms, &both), Ok(()));
                assert_eq!(store.net(), Ok(Some(at_ms)), "{at_ms}");
            }
            // Whoever switches it off takes the way back away.
            let found = task().expect("read").expect("the task");
            found.set("Enabled", OwnedVariant::from_bool(false)).expect("switched off");
            assert_eq!(store.net(), Ok(None));
            assert_eq!(store.delete_net(), Ok(()));
            assert_eq!((store.net(), store.delete_net()), (Ok(None), Ok(())));
            assert!(folder(r"\OwnRMM").is_err(), "its folder is gone as well");
        });
    }

    #[test]
    fn wu_163_a_folder_and_a_task_that_a_user_could_change_are_none_of_the_agents() {
        on_this_pc(|store| {
            let both: Wrote = HeldValue::ALL.into_iter().collect();
            let root = folder(r"\").expect("the scheduler");
            let words = |words: &[&str]| words.iter().map(|word| text(word).expect("a text")).collect::<Vec<_>>();
            // Without an access list of its own the folder lets every user write into it, as one that a user made does.
            root.call("CreateFolder", words(&[TASK_FOLDER])).expect("a folder");
            for name in [TASK_PATH, r"\OwnRMM\another"] {
                let xml = task_xml(r"C:\Windows\System32", 1_900_000_000_000, &both);
                let mut arguments = words(&[name, &xml]);
                arguments.extend([
                    OwnedVariant::from_i32(TASK_CREATE_OR_UPDATE),
                    text("S-1-5-18").expect("a text"),
                    OwnedVariant::new(),
                    OwnedVariant::from_i32(TASK_LOGON_SERVICE_ACCOUNT),
                    OwnedVariant::new(),
                ]);
                root.call("RegisterTask", arguments).expect("a task");
            }
            assert!(any_task().expect("read").is_some());
            assert_eq!((store.net(), store.run_net()), (Ok(None), Err(HoldFault)), "it is not started either");
            assert_eq!(RawHold::read(store), RawHold::Absent, "and it does not stand for a hold");
            assert_eq!(store.delete_net(), Ok(()));
            assert!(any_task().expect("read").is_some(), "what is not the agent's stays");

            // Taking a hold clears the place first.
            assert_eq!(store.set_net(1_900_000_000_000, &both), Ok(()));
            assert_eq!(store.net(), Ok(Some(1_900_000_000_000)));
            let own = own_folder().expect("read").expect("the folder");
            assert_eq!(is_protected(&own), Ok(true));
            assert!(folder(r"\OwnRMM").and_then(|own| own.call("GetTask", words(&["another"]))).is_err());
            assert_eq!(store.delete_net(), Ok(()));
            assert!(folder(r"\OwnRMM").is_err());
        });
    }

    #[test]
    fn wu_171_the_record_is_kept_whole_and_goes_whole() {
        on_this_pc(|store| {
            for text in ["one", "another, which is longer", ""] {
                assert_eq!(store.set_record(text), Ok(()));
                assert_eq!(store.record(), Ok(Some(text.to_owned())));
            }
            assert_eq!(RawHold::read(store), RawHold::Damaged, "an empty text is no record");
            assert_eq!(store.delete_record(), Ok(()));
            assert_eq!((store.record(), RawHold::read(store)), (Ok(None), RawHold::Absent));
        });
    }

    #[test]
    #[cfg(not(feature = "windows-updates"))]
    fn wu_170_a_build_that_ships_writes_neither_value() {
        on_this_pc(|store| {
            let before = HeldValue::ALL.map(|which| store.value(which));
            let raw = carry_out(store, HoldOrder::Take { wall_ms: 1_900_000_000_000, counted_ms: 0 });
            assert_eq!(raw, RawHold::Absent);
            for which in HeldValue::ALL {
                assert_eq!(store.set_value(which), Err(HoldFault));
            }
            assert_eq!(HeldValue::ALL.map(|which| store.value(which)), before);
            assert_eq!(store.net(), Ok(None));
        });
    }

    #[test]
    fn wu_166_whose_policy_it_is_can_be_read_here() {
        assert!(read_domain().is_some());
        for which in HeldValue::ALL {
            assert!(WindowsHoldStore.group_policy(which).is_ok());
        }
    }

    #[test]
    fn wu_16_wu_166_tm_39_file_says_ignores_directory_obstruction_instead_of_hold_fault() {
        let _shared = super::super::tests::handle_activity_shared();
        let base = std::env::temp_dir().join(format!("ownrmm-hold-test-{}", std::process::id()));
        let dir_pol = base.join("ntuser.pol");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&dir_pol).expect("create directory obstructing ntuser.pol");
        let res = file_says(&dir_pol, HeldValue::AuOptions);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(
            res,
            Ok(None),
            "WU-16/WU-166: directory planted at ntuser.pol must return Ok(None), never HoldFault"
        );
    }

    #[test]
    fn wu_16_wu_166_tm_39_file_says_bypasses_user_deny_dacl_with_backup_privilege() {
        use super::super::acl::{
            OwnedSecurityDescriptor, SidBuf, ThreadBackupPrivilege, is_current_process_local_system, open_no_follow,
        };
        use super::super::handle::OwnedHandle;
        use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_COMPLETE_IF_OPLOCKED, FILE_OPEN, FILE_OPEN_REPARSE_POINT, NtCreateFile,
        };
        use windows_sys::Win32::Foundation::{
            HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, STATUS_ACCESS_DENIED, UNICODE_STRING,
        };
        use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
            SetKernelObjectSecurity,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, SYNCHRONIZE,
            WRITE_DAC, WRITE_OWNER,
        };
        use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

        let _shared = super::super::tests::handle_activity_shared();

        /// Opens `name` under `parent` for `READ_CONTROL | FILE_READ_ATTRIBUTES` via `NtCreateFile` WITHOUT
        /// `FILE_OPEN_FOR_BACKUP_INTENT`. Unlike `open_no_follow` (`CreateFileW` with `FILE_FLAG_BACKUP_SEMANTICS`)
        /// or `std::fs::read_dir` (`FindFirstFileExW`, which also requests backup intent), omitting
        /// `FILE_OPEN_FOR_BACKUP_INTENT` guarantees the kernel enforces the deny DACL on both files and
        /// directories even when the process token already has `SeBackupPrivilege` enabled (as on CI runners).
        fn open_metadata_without_backup_intent(parent: &Path, name: &str) -> NTSTATUS {
            let dir = open_no_follow(parent, FILE_TRAVERSE | FILE_READ_ATTRIBUTES)
                .expect("open parent dir for non-backup-intent check");
            let mut wide: Vec<u16> = name.encode_utf16().collect();
            let bytes = u16::try_from(wide.len().saturating_mul(2)).expect("name fits in UNICODE_STRING");
            let unicode = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: wide.as_mut_ptr() };
            let attributes = OBJECT_ATTRIBUTES {
                Length: u32::try_from(std::mem::size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(0),
                RootDirectory: dir.raw(),
                ObjectName: &unicode,
                Attributes: OBJ_CASE_INSENSITIVE,
                SecurityDescriptor: ptr::null(),
                SecurityQualityOfService: ptr::null(),
            };
            let mut raw: HANDLE = ptr::null_mut();
            let mut status_block = IO_STATUS_BLOCK::default();
            // SAFETY: `attributes`, `unicode`, `wide`, and `dir` remain valid across `NtCreateFile`; `raw` and
            // `status_block` are valid out-pointers. `CreateOptions` intentionally omits `FILE_OPEN_FOR_BACKUP_INTENT`.
            let status: NTSTATUS = unsafe {
                NtCreateFile(
                    &mut raw,
                    READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    &attributes,
                    &mut status_block,
                    ptr::null(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    FILE_OPEN,
                    FILE_OPEN_REPARSE_POINT | FILE_COMPLETE_IF_OPLOCKED,
                    ptr::null(),
                    0,
                )
            };
            if status >= 0 {
                drop(OwnedHandle::new(raw));
            }
            status
        }

        struct RestoreOnDrop {
            root: PathBuf,
            locked: Vec<PathBuf>,
        }

        impl Drop for RestoreOnDrop {
            fn drop(&mut self) {
                if let Ok(open_sd) = OwnedSecurityDescriptor::from_sddl("D:P(A;;FA;;;WD)") {
                    for path in &self.locked {
                        if let Ok(handle) = open_no_follow(path, WRITE_DAC) {
                            // `SetKernelObjectSecurity` calls `NtSetSecurityObject` directly and requires only
                            // `WRITE_DAC` (granted by the `OW` ACE), whereas `SetSecurityInfo` with
                            // `PROTECTED_DACL_SECURITY_INFORMATION` also queries the descriptor (`READ_CONTROL`).
                            // SAFETY: `handle` has `WRITE_DAC`; `open_sd` holds a valid self-relative security
                            // descriptor for the duration of the call.
                            unsafe {
                                let _ = SetKernelObjectSecurity(
                                    handle.raw(),
                                    DACL_SECURITY_INFORMATION,
                                    open_sd.security_attributes().lpSecurityDescriptor,
                                );
                            }
                        }
                    }
                }
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }

        // Deny `SYSTEM`, `Administrators`, and `Everyone` all access while leaving the owner only
        // `DELETE | WRITE_DAC` (`0x00050000`) via `OWNER RIGHTS` (`OW`) so implicit owner `READ_CONTROL` is
        // suppressed yet cleanup can still restore the DACL cleanly.
        const DENY_READ_SDDL: &str = "D:P(A;;0x00050000;;;OW)(D;;FA;;;SY)(D;;FA;;;BA)(D;;FA;;;WD)";

        let root = std::env::temp_dir().join(format!("ownrmm-hold-deny-dacl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let file_dir = root.join("file-case");
        let dir_dir = root.join("dir-case");
        std::fs::create_dir_all(&file_dir).expect("create file test dir");
        std::fs::create_dir_all(dir_dir.join("ntuser.pol")).expect("create dir test obstruction");

        let file_pol = file_dir.join("ntuser.pol");
        let dir_pol = dir_dir.join("ntuser.pol");
        let is_system = is_current_process_local_system().unwrap_or(false);
        let file_bytes: &[u8] = if is_system { b"PReg\x01\x00\x00\x00" } else { b"user-planted-not-a-preg-file" };
        std::fs::write(&file_pol, file_bytes).expect("write planted ntuser.pol");

        let mut cleanup = RestoreOnDrop { root: root.clone(), locked: Vec::new() };
        let deny_sd = OwnedSecurityDescriptor::from_sddl(DENY_READ_SDDL).expect("parse deny SDDL");
        let deny_dacl = deny_sd.dacl_ptr().expect("extract deny DACL");
        let user_sid = (!is_system).then(|| SidBuf::current_process_user().expect("current process user SID"));

        for (parent, target) in [(&file_dir, &file_pol), (&dir_dir, &dir_pol)] {
            // `SetSecurityInfo` with `PROTECTED_DACL_SECURITY_INFORMATION` internally queries the existing
            // security descriptor, so the handle must include `READ_CONTROL` alongside `WRITE_DAC`.
            let (access, info_flags, owner_ptr) = if let Some(ref sid) = user_sid {
                (
                    WRITE_OWNER | WRITE_DAC | READ_CONTROL,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    sid.as_psid(),
                )
            } else {
                (
                    WRITE_DAC | READ_CONTROL,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                )
            };
            let handle = open_no_follow(target, access).expect("open target to apply deny DACL");
            // SAFETY: `handle` has the requested security write rights; `owner_ptr` and `deny_dacl` are valid.
            let code = unsafe {
                SetSecurityInfo(
                    handle.raw(),
                    SE_FILE_OBJECT,
                    info_flags,
                    owner_ptr,
                    ptr::null_mut(),
                    deny_dacl,
                    ptr::null_mut(),
                )
            };
            assert_eq!(code, ERROR_SUCCESS, "apply deny DACL to {}", target.display());
            drop(handle);
            cleanup.locked.push(target.clone());

            // Without `FILE_OPEN_FOR_BACKUP_INTENT`, `READ_CONTROL` must be denied even for the file owner
            // and even if the process token already has `SeBackupPrivilege` enabled.
            assert_eq!(
                open_metadata_without_backup_intent(parent, "ntuser.pol"),
                STATUS_ACCESS_DENIED,
                "non-backup-intent READ_CONTROL must be blocked by deny DACL on {}",
                target.display()
            );
        }

        // Standard non-backup-intent file opens must also be blocked on the planted file.
        assert_eq!(
            open_user_file_no_follow(&file_dir, &[], "ntuser.pol", FILE_READ_DATA | READ_CONTROL, 0).unwrap_err(),
            RelativeOpenError::AccessDenied,
            "open_user_file_no_follow without backup intent must be blocked by deny DACL on {}",
            file_pol.display()
        );
        assert_eq!(
            File::open(&file_pol).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied,
            "standard File::open must be blocked by deny DACL on {}",
            file_pol.display()
        );

        let has_backup_priv = {
            let probe = ThreadBackupPrivilege::try_enable();
            probe.is_enabled()
        };

        for (parent, target) in [(&file_dir, &file_pol), (&dir_dir, &dir_pol)] {
            if has_backup_priv {
                assert!(
                    open_user_path_metadata_no_follow(parent, "ntuser.pol").is_ok(),
                    "WU-166: SeBackupPrivilege metadata open must succeed on DACL-stripped {}",
                    target.display()
                );
                assert_eq!(
                    file_says(target, HeldValue::AuOptions),
                    Ok(None),
                    "WU-16/WU-166: file_says must return Ok(None), never HoldFault, on DACL-stripped {}",
                    target.display()
                );
            } else {
                assert_eq!(
                    open_user_path_metadata_no_follow(parent, "ntuser.pol").unwrap_err(),
                    RelativeOpenError::AccessDenied,
                    "without SeBackupPrivilege, metadata open must fall back cleanly to AccessDenied"
                );
            }
        }
    }
}
