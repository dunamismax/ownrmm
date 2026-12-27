//! Wall-clock-independent volatile HKLM boot identifier (`WU-114`, `PR-312.6`, `Q-265`).
//!
//! Stores a random 16-byte [`Id`] under a volatile registry key (`REG_OPTION_VOLATILE`) in the 64-bit HKLM
//! view so Windows drops it automatically on a full shutdown or reboot, and verifies volatility via
//! `ERROR_CHILD_MUST_BE_VOLATILE` so a non-volatile imposter key can never impersonate the same boot.
//! No clock is ever involved in creating or comparing boot identity.

#![expect(unsafe_code, reason = "Win32 Registry FFI wrappers live exclusively under crates/ownrmm-agent/src/os/")]

use std::ptr;

use ownrmm_agent_core::clock::{OsRandom, RandomSource};
use ownrmm_proto::encoding::Id;
use windows_sys::Win32::Foundation::{ERROR_CHILD_MUST_BE_VOLATILE, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegSetValueExW,
};

use super::acl::{OwnedSecurityDescriptor, is_current_process_local_system};
use super::handle::to_wide_null;
use super::registry::{RegReadError, open_hklm_readonly, query_raw_value};
use crate::os::patch_parse::registry_text;

/// The volatile key that names the present boot (`WU-114`). It is gone after a shutdown, so nothing of it is
/// left behind by an uninstall.
pub(super) const BOOT_KEY: &str = r"SOFTWARE\OwnRMMAgentBoot";
/// Value name holding the 16-byte random boot [`Id`].
pub(super) const BOOT_VALUE: &str = "Id";
/// Full access for `SYSTEM` and nothing for anybody else (`WU-114`).
const BOOT_KEY_SDDL: &str = "D:P(A;;KA;;;SY)";
/// Maximum registry text size read from [`BOOT_VALUE`].
const MAX_BOOT_TEXT_BYTES: u32 = 8 * 1024;

struct OwnKey(HKEY);

impl Drop for OwnKey {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `create_key` and has no other owner.
        unsafe { RegCloseKey(self.0) };
    }
}

fn create_key(parent: HKEY, name: &str, options: u32, sddl: &str) -> Result<OwnKey, u32> {
    let wide = to_wide_null(name).map_err(|_| u32::MAX)?;
    let descriptor = OwnedSecurityDescriptor::from_sddl(sddl).map_err(|_| u32::MAX)?;
    let attributes = descriptor.security_attributes();
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated, `attributes` points at `descriptor` (which outlives the call),
    // and `key` is a valid out-pointer for the handle.
    let code = unsafe {
        RegCreateKeyExW(
            parent,
            wide.as_ptr(),
            0,
            ptr::null(),
            options,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            &attributes,
            &mut key,
            ptr::null_mut(),
        )
    };
    if code == ERROR_SUCCESS { Ok(OwnKey(key)) } else { Err(code) }
}

fn delete_key(parent: HKEY, name: &str) {
    if let Ok(wide) = to_wide_null(name) {
        // SAFETY: `parent` is open or predefined, and `wide` is NUL-terminated.
        unsafe { RegDeleteKeyExW(parent, wide.as_ptr(), KEY_WOW64_64KEY, 0) };
    }
}

/// Reads the boot [`Id`] stored under `key_path`. `Ok(None)` if absent or not a valid [`Id`].
pub(super) fn boot_name_in(key_path: &str) -> Result<Option<Id>, RegReadError> {
    let Some(key) = open_hklm_readonly(key_path)? else { return Ok(None) };
    Ok(match query_raw_value(&key, BOOT_VALUE, MAX_BOOT_TEXT_BYTES)? {
        Some((REG_SZ, bytes)) => Id::parse(&registry_text(&bytes)).ok(),
        _ => None,
    })
}

/// The name in [`BOOT_KEY`]. `Ok(None)` if there is none, or none that could be one (`WU-114`).
pub(super) fn boot_name() -> Result<Option<Id>, RegReadError> {
    boot_name_in(BOOT_KEY)
}

/// Names this boot under `key_path` with `sddl` if nothing valid has yet, verifying volatility (`WU-114`).
pub(super) fn name_boot_in(key_path: &str, sddl: &str) {
    const PROBE: &str = "lasting";
    let Ok(key) = create_key(HKEY_LOCAL_MACHINE, key_path, REG_OPTION_VOLATILE, sddl) else { return };
    // Windows ignores `REG_OPTION_VOLATILE` if a lasting key already exists at `key_path`, and a lasting key
    // would make every boot look like the same boot. A volatile key cannot have a non-volatile child.
    match create_key(key.0, PROBE, REG_OPTION_NON_VOLATILE, sddl) {
        Err(ERROR_CHILD_MUST_BE_VOLATILE) => {}
        Ok(child) => {
            // Both go so that the next start finds the place free. A key with children cannot be deleted.
            drop(child);
            delete_key(key.0, PROBE);
            drop(key);
            delete_key(HKEY_LOCAL_MACHINE, key_path);
            return;
        }
        Err(_) => return,
    }
    // Only what is known to name nothing is written over: another name would make this boot look like a new one.
    if !matches!(boot_name_in(key_path), Ok(None)) {
        return;
    }
    let mut id = [0; 16];
    if OsRandom.fill_bytes(&mut id).is_err() {
        return;
    }
    let (Ok(name), Ok(text)) = (to_wide_null(BOOT_VALUE), to_wide_null(Id::from_bytes(id).as_str())) else { return };
    let bytes = u32::try_from(text.len() * 2).unwrap_or(0);
    // SAFETY: `key` is open, both texts are NUL-terminated, and `bytes` is the byte length of `text` with NUL.
    unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, REG_SZ, text.as_ptr().cast::<u8>(), bytes) };
}

/// Names this boot under [`BOOT_KEY`], if nothing has yet (`WU-114`).
pub(super) fn name_boot() {
    name_boot_in(BOOT_KEY, BOOT_KEY_SDDL);
}

/// Ensures this boot has a verified volatile boot identifier and returns it (`PR-312.6`, `WU-114`).
///
/// Only `LocalSystem` creates or verifies `HKLM\SOFTWARE\OwnRMMAgentBoot` (whose DACL is `SYSTEM`-only);
/// non-`SYSTEM` callers (such as unit tests running as an administrator) return `None` without creating an
/// unreadable key, so `Ids` falls back cleanly to UTC wall-clock comparison with backward-clock protection.
pub(super) fn ensure_boot_id() -> Option<String> {
    if !is_current_process_local_system().unwrap_or(false) {
        return None;
    }
    name_boot();
    boot_name().ok().flatten().map(|id| id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SDDL: &str = "D:P(A;;KA;;;SY)(A;;KA;;;BA)";

    #[test]
    fn pr_312_6_wu_114_volatile_boot_id_is_stable_across_restarts_and_rejects_non_volatile_imposter() {
        let key_path = format!(r"SOFTWARE\OwnRMMTestBoot-{}", std::process::id());
        delete_key(HKEY_LOCAL_MACHINE, &key_path);

        // 1. Fresh volatile key creates a valid boot ID and returns the exact same ID on subsequent starts.
        name_boot_in(&key_path, TEST_SDDL);
        let first = boot_name_in(&key_path).expect("read first").expect("first boot id");
        name_boot_in(&key_path, TEST_SDDL);
        let second = boot_name_in(&key_path).expect("read second").expect("second boot id");
        assert_eq!(first, second, "same-boot restart must observe identical boot_id");
        delete_key(HKEY_LOCAL_MACHINE, &key_path);

        // 2. A non-volatile imposter key at `key_path` is detected and removed without returning a fake boot ID.
        let imposter = create_key(HKEY_LOCAL_MACHINE, &key_path, REG_OPTION_NON_VOLATILE, TEST_SDDL)
            .expect("create non-volatile imposter");
        let name = to_wide_null(BOOT_VALUE).expect("name");
        let text = to_wide_null(first.as_str()).expect("text");
        let bytes = u32::try_from(text.len() * 2).expect("len");
        // SAFETY: `imposter` is open, both buffers are NUL-terminated UTF-16.
        unsafe { RegSetValueExW(imposter.0, name.as_ptr(), 0, REG_SZ, text.as_ptr().cast::<u8>(), bytes) };
        drop(imposter);

        name_boot_in(&key_path, TEST_SDDL);
        assert_eq!(boot_name_in(&key_path).expect("imposter removed"), None);
        delete_key(HKEY_LOCAL_MACHINE, &key_path);
    }
}
