//! PK-38, PK-40. Read native machine registration even when the service is missing.
#![expect(unsafe_code, reason = "Read registry value counts to rule out partial enumerations")]
use super::super::{
    acl::{self, AclPolicy},
    recovery, registry,
    removal_mark::WindowsFallbackMark,
    service,
    storage::WindowsStorage,
};
use super::{PACKAGE, PROGRAM, ROOT, files};
use crate::os::{
    DEFAULT_SERVICE_NAME,
    config::{MAX_CONFIG_BYTES, ServiceConfig},
    install_msi::Options,
    msi_setup::{self, Asked, FallbackRemovalMark, ServiceProgramKind},
};
use ownrmm_agent_core::{
    clock::{SystemWallClock, WallClock},
    os::{Storage, StorageError},
    store::read_identity_state_strict,
    trust::{Trust, TrustText, same_trust},
};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use std::{path::Path, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS},
    System::{
        Registry::{REG_EXPAND_SZ, REG_SZ, RegQueryInfoKeyW},
        Services::{SERVICE_AUTO_START, SERVICE_WIN32_OWN_PROCESS},
    },
};

fn names(path: &str) -> Option<Vec<String>> {
    let Some(key) = registry::open_hklm_readonly(path).ok()? else { return Some(vec![]) };
    let mut count = 0;
    // SAFETY: an open key, a writable count and no other requested outputs.
    let status = unsafe {
        RegQueryInfoKeyW(
            key.raw(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut count,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS || count > 64 {
        return None;
    }
    let values = registry::enum_key_value_names(&key, 65).ok()?;
    (values.len() == count as usize).then_some(values)
}

fn exact(path: &str, name: &str, want: &str) -> Option<()> {
    let key = registry::open_hklm_readonly(path).ok()??;
    let (kind, bytes) = registry::query_raw_value(&key, name, 2048).ok()??;
    (matches!(kind, REG_SZ | REG_EXPAND_SZ)
        && bytes.into_iter().eq(want.encode_utf16().chain([0]).flat_map(u16::to_le_bytes)))
    .then_some(())
}

fn installed() -> Option<Option<String>> {
    let mut product = None;
    for code in names(msi_setup::RELATED_PRODUCTS)? {
        let (list, properties) = msi_setup::product_keys(&code)?;
        if !registry::hklm_key_exists(&properties).ok()? {
            continue;
        } // Only announced.
        if product.replace(code).is_some() {
            return None;
        }
        let folder = Path::new(PROGRAM);
        acl::verify_path_custody(folder, AclPolicy::ProgramBinary, true).ok()?;
        if !folder.is_dir() || !files::absent(&folder.join(PACKAGE)) {
            return None;
        }
        let (last, only) = msi_setup::only_source(PROGRAM);
        exact(&list, "LastUsedSource", &last)?;
        exact(&list, "PackageName", PACKAGE)?;
        let net = format!(r"{list}\Net");
        if names(&net)? != ["1"]
            || !names(&format!(r"{list}\Media"))?.is_empty()
            || !names(&format!(r"{list}\URL"))?.is_empty()
        {
            return None;
        }
        exact(&net, "1", &only)?;
    }
    Some(product)
}

#[derive(PartialEq, Eq)]
pub(super) struct Evidence {
    product: Option<String>,
    service: Option<ServiceProgramKind>,
    device: Option<Id>,
    status: Option<u32>,
    image: Option<Sha256Hex>,
    waiting: Option<files::Id>,
    config: Option<ServiceConfig>,
    removed: bool,
    in_force: bool,
}

impl Evidence {
    pub fn read(options: &Options) -> Option<Self> {
        let product = installed()?;
        let mut status = None;
        let service = match recovery::service_status(DEFAULT_SERVICE_NAME) {
            Err(ERROR_SERVICE_DOES_NOT_EXIST) => None,
            Err(_) => return None,
            Ok(current) => {
                status = Some(current.dwCurrentState);
                let config = service::query_service_config(DEFAULT_SERVICE_NAME).ok()?;
                if !config.service_start_name.eq_ignore_ascii_case("LocalSystem")
                    || config.service_type != SERVICE_WIN32_OWN_PROCESS
                    || config.start_type != SERVICE_AUTO_START
                {
                    return None;
                }
                Some(
                    msi_setup::classify_service_command(
                        &config.binary_path_name,
                        &format!(r"{PROGRAM}\ownrmm-agent.exe"),
                        false,
                    )?
                    .kind,
                )
            }
        };
        if service.is_some() != registry::hklm_key_exists(r"SYSTEM\CurrentControlSet\Services\OwnRMMAgent").ok()? {
            return None;
        }
        let name = if service == Some(ServiceProgramKind::Rollback) {
            msi_setup::ROLLBACK_PROGRAM_FILE
        } else {
            "ownrmm-agent.exe"
        };
        let program = Path::new(PROGRAM).join(name);
        acl::verify_ancestors(&program, true).ok()?;
        let image = if files::absent(&program) { None } else { Some(files::image(&program)?) };
        let root = Path::new(ROOT);
        let fallback = WindowsFallbackMark::new(root);
        let mut result = Self {
            product,
            service,
            status,
            image,
            waiting: None,
            device: None,
            config: None,
            removed: fallback.is_marked().ok()?,
            in_force: false,
        };
        acl::verify_ancestors(root, true).ok()?;
        if !files::absent(root) {
            acl::verify_path_custody(root, AclPolicy::ProtectedState, true).ok()?;
            let storage = WindowsStorage::existing(root.to_owned()).ok()??;
            result.removed = msi_setup::has_unfinished_removal(&storage, &fallback).ok()?;
            result.config = match storage.read_file(msi_setup::CONFIG_FILE_NAME, MAX_CONFIG_BYTES) {
                Ok(raw) => Some(ServiceConfig::parse_bytes(&raw).ok()?),
                Err(StorageError::NotFound) => None,
                _ => return None,
            };
            if result.config.as_ref().is_some_and(|c| c.origin != options.host) {
                return None;
            }
            if !result.removed {
                let identity = read_identity_state_strict(&storage).ok()?;
                // Do not read or hash the service's waiting token. Compare its protected file identity only.
                let waiting = root.join(msi_setup::ENROLL_TOKEN_FILE_NAME);
                if !files::absent(&waiting) {
                    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, READ_CONTROL};
                    let handle = acl::open_no_follow(&waiting, READ_CONTROL | FILE_READ_ATTRIBUTES).ok()?;
                    acl::verify_handle_custody(handle.raw(), AclPolicy::ProtectedState).ok()?;
                    result.waiting = Some(files::file_id(handle.raw())?);
                }
                if result.config.is_none() && (identity.is_some() || result.waiting.is_some()) {
                    return None;
                }
                result.device = identity.as_ref().and_then(|i| i.device_id()).cloned();
                let text = result.config.as_ref().map_or(&TrustText::Absent, |c| &c.trust);
                let asked = Asked::Join(Box::new(options.trust.clone()));
                msi_setup::plan_trust(&storage, text, result.device.is_some(), &asked, SystemWallClock.unix_ms())
                    .ok()?;
                result.in_force = matches!(Trust::read(&storage,text,0),Trust::In(record) if record.anchor().is_some_and(|a|same_trust(a,&options.trust)));
            }
        }
        if result.config.is_none() && (result.service.is_some() || result.product.is_some()) {
            return None;
        }
        Some(result)
    }

    pub fn succeeded(&self, after: &Self, expected: Sha256Hex) -> bool {
        after.image == Some(expected)
            && after.product.is_some()
            && after.service == Some(ServiceProgramKind::Canonical)
            && !after.removed
            && after.in_force
            && (self.device.is_none() || self.device == after.device)
    }
}
