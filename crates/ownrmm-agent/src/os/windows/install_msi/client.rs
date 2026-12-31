//! PK-39–40, PK-43. One inherited variable in, one fixed local Windows Installer invocation out.
#![expect(unsafe_code, reason = "Win32 environment enumeration, native machine check and process creation")]
use super::super::{
    acl::{self, AclPolicy},
    handle::{OwnedHandle, to_wide_null},
    notice::InJob,
    process,
};
use super::{Secret, files::Package};
use crate::os::install_msi::{MSI_LIMIT, Options, RETRY_LIMIT, VARIABLE};
use crate::os::msi_setup::MAX_ENROLL_INPUT_BYTES;
use crate::os::process_env::build_unicode_environment_block;
use ownrmm_proto::encoding::b64_decode;
use ownrmm_proto::enroll::TOKEN_PREFIX;
use std::collections::BTreeMap;
use std::path::Path;
use std::ptr;
use std::time::Instant;
use windows_sys::Win32::Foundation::{ERROR_ENVVAR_NOT_FOUND, GetLastError, WAIT_OBJECT_0};
use windows_sys::Win32::System::{
    Environment::{FreeEnvironmentStringsW, GetEnvironmentStringsW, GetEnvironmentVariableW, SetEnvironmentVariableW},
    SystemInformation::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_UNKNOWN},
    Threading::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
        GetExitCodeProcess, IsWow64Process2, PROCESS_INFORMATION, STARTUPINFOEXW, WaitForSingleObject,
    },
};

pub(super) fn permitted() -> bool {
    let mut machine = 0;
    let mut native = 0;
    // SAFETY: the pseudo-handle names this process. Both output words are writable.
    let ok = unsafe { IsWow64Process2(GetCurrentProcess(), &mut machine, &mut native) };
    cfg!(target_arch = "x86_64")
        && ok != 0
        && machine == IMAGE_FILE_MACHINE_UNKNOWN
        && native == IMAGE_FILE_MACHINE_AMD64
        && acl::is_current_process_local_system() == Ok(true)
}

fn find(block: &[u16]) -> Option<Secret> {
    let mut found = None;
    for row in block.split(|&x| x == 0).filter(|s| !s.is_empty()) {
        let at = row.iter().position(|&x| x == b'=' as u16)?;
        let name = &row[..at];
        if name.iter().any(|&x| x > 127) {
            return None;
        }
        if name.len() != VARIABLE.len()
            || !name.iter().zip(VARIABLE.bytes()).all(|(&a, b)| (a as u8).eq_ignore_ascii_case(&b))
        {
            continue;
        }
        let value = &row[at + 1..];
        if found.is_some()
            || !name.iter().copied().eq(VARIABLE.encode_utf16())
            || value.len() != TOKEN_PREFIX.len() + 43
        {
            return None;
        }
        let mut token = Secret(Vec::with_capacity(MAX_ENROLL_INPUT_BYTES));
        for &unit in value {
            token.0.push(u8::try_from(unit).ok()?);
        }
        let random = std::str::from_utf8(&token.0).ok()?.strip_prefix(TOKEN_PREFIX)?;
        // The same canonical PR-27 decoder as EnrollmentToken::parse, without retaining a second token String.
        let decoded = Secret(b64_decode(random, 32).ok()?);
        if decoded.0.len() != 32 {
            return None;
        }
        found = Some(token);
    }
    found
}

pub(super) fn take_token() -> Option<Secret> {
    let name = to_wide_null(VARIABLE).ok()?;
    // SAFETY: Windows returns a private, read-only sequence of terminated strings followed by another zero.
    let block = unsafe { GetEnvironmentStringsW() };
    if block.is_null() {
        return None;
    }
    let mut token = None;
    for i in 0..1_048_576 {
        // SAFETY: the scan stops at the first pair of zeroes. No access past the second terminator.
        if unsafe { *block.add(i) == 0 && *block.add(i + 1) == 0 } {
            // SAFETY: all i entries precede the terminator and are readable until FreeEnvironmentStringsW.
            token = find(unsafe { std::slice::from_raw_parts(block, i) });
            break;
        }
    }
    // SAFETY: release the block exactly once, then remove the fixed, terminated variable before any file work.
    let (freed, removed, absent) = unsafe {
        let freed = FreeEnvironmentStringsW(block);
        let removed = SetEnvironmentVariableW(name.as_ptr(), ptr::null());
        let absent =
            GetEnvironmentVariableW(name.as_ptr(), ptr::null_mut(), 0) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND;
        (freed, removed, absent)
    };
    if freed != 0 && removed != 0 && absent { token } else { None }
}

pub(super) enum ResultCode {
    NotStarted,
    Uncertain(Option<u32>),
    Complete(u32),
}

pub(super) fn run(package: &Package, options: &Options, start: Instant, retry: bool) -> ResultCode {
    launch(package, options, start, retry).unwrap_or(ResultCode::NotStarted)
}

fn launch(package: &Package, options: &Options, start: Instant, retry: bool) -> Option<ResultCode> {
    let system = process::windows_system_directory().ok()?;
    let image = Path::new(&system).join("msiexec.exe");
    acl::verify_path_custody(&image, AclPolicy::SystemBinary, true).ok()?;
    let profile = format!(r"{system}\config\systemprofile");
    let temp = package.path.parent()?.to_str()?;
    let env = process::base_environment(&system, temp, &profile).ok()?;
    let block = build_unicode_environment_block(&env, &BTreeMap::new()).ok()?;
    let line =
        format!(r#""{}" /i "{}" /qn SERVERHOST={}"#, image.to_str()?, package.path.to_str()?, options.host.host());
    let mut command = to_wide_null(&line).ok()?;
    let application = to_wide_null(image.to_str()?).ok()?;
    let directory = to_wide_null(&system).ok()?;
    let job = process::create_contained_job().ok()?;
    let mut attributes = InJob::new(&job)?;
    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    info.lpAttributeList = attributes.raw();
    let mut child = PROCESS_INFORMATION::default();
    if start.elapsed() >= MSI_LIMIT || (retry && start.elapsed() >= RETRY_LIMIT) {
        return None;
    }
    // SAFETY: all strings terminate, the environment double-terminates, command is writable and the job attribute
    // stays live through creation. No inherited handles or console. The job closes on every return and on death.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
            block.as_ptr().cast(),
            directory.as_ptr(),
            &info.StartupInfo,
            &mut child,
        )
    };
    if ok == 0 {
        return None;
    }
    drop(OwnedHandle::new(child.hThread));
    let Some(process) = OwnedHandle::new(child.hProcess) else { return Some(ResultCode::Uncertain(None)) };
    let wait = MSI_LIMIT.saturating_sub(start.elapsed()).as_millis() as u32;
    let mut code = 0;
    // SAFETY: the process handle supports waiting and querying, and code is writable.
    let ended = unsafe {
        WaitForSingleObject(process.raw(), wait) == WAIT_OBJECT_0 && GetExitCodeProcess(process.raw(), &mut code) != 0
    };
    // Neither a crash (NTSTATUS) nor an arbitrary exit establishes MSI completion.
    Some(if ended && crate::os::install_msi::completed(code) && start.elapsed() <= MSI_LIMIT {
        ResultCode::Complete(code)
    } else {
        ResultCode::Uncertain(ended.then_some(code))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownrmm_proto::enroll::EnrollmentToken;
    #[test]
    fn pk_40_scan_whole_process_block_for_collisions_and_ill_formed_values() {
        let marker = EnrollmentToken::from_random(&[0; 32]);
        let entry = format!("{VARIABLE}={}", marker.expose());
        let check = |s: &str| find(&s.encode_utf16().collect::<Vec<_>>());
        assert_eq!(check(&format!("=C:=C:\\here\0{entry}\0Path=ignored")).unwrap().0, marker.expose().as_bytes());
        for bad in [
            "".to_owned(),
            format!("{VARIABLE}="),
            format!("{entry}\0{entry}"),
            format!("{entry}\0OWNRMMTOKEN=a"),
            format!("other=1\0{entry}\0ownrmmtoken=1"),
            format!("{entry} "),
            format!("{entry}\n"),
            format!("{entry}x"),
            entry.to_lowercase(),
            format!("{VARIABLE}={}{}", TOKEN_PREFIX, "z".repeat(43)),
        ] {
            assert!(check(&bad).is_none());
        }
        let mut bad = entry.encode_utf16().collect::<Vec<_>>();
        *bad.last_mut().unwrap() = 0xd800;
        assert!(find(&bad).is_none());
    }
}
