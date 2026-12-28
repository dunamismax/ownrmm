//! The Windows Update Agent (`docs/spec/patching.md`, `WU-12` to `WU-20`, `WU-26` to `WU-29`, `WU-34`; `P3.1b`).
//!
//! One thread makes every call, with a COM apartment of its own. The agent's loop sends it commands over a bounded
//! channel and never waits for it. A search is asynchronous, so that it can be cancelled: the thread waits for the
//! completion callback and looks at the cancellation flag meanwhile. It keeps no time limit itself. The limits are
//! `ownrmm_agent_core::patch`'s, which also decides what every value means.
//!
//! Nothing in this file downloads, installs, hides or accepts anything, adds a service, sets `ServerSelection`, or
//! writes to the registry. What does is `wua_work`, which is not part of a shipped agent (`WU-4`). The interfaces are
//! called by name through `IDispatch`, which every one of them has. That leaves one foreign layout to get right in place
//! of some fifteen.

#![expect(unsafe_code, reason = "raw COM calls live only under crates/ownrmm-agent/src/os/")]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, atomic::fence};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ownrmm_agent_core::patch::{
    HoldOrder, MAX_SEARCH_UPDATES, PatchBackend, PatchEvent, RawBoot, RawEnvironment, RawHold, RawPause,
    RawPolicyValue, RawScan, RawSearch, RawUpdate, RawUpdateService, ScanRequest,
};
#[cfg(feature = "windows-updates")]
use ownrmm_agent_core::patch::{WorkOrder, WorkRequest};
use ownrmm_proto::patch::UpdateIdentity;
use windows_sys::Win32::Foundation::{E_NOINTERFACE, E_POINTER, S_OK, SysFreeString};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, DISPATCH_METHOD, DISPATCH_PROPERTYGET, DISPATCH_PROPERTYPUT, DISPPARAMS,
    EXCEPINFO,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::Win32::System::Ole::DISPID_PROPERTYPUT;
use windows_sys::Win32::System::Registry::{REG_DWORD, REG_EXPAND_SZ, REG_SZ};
use windows_sys::Win32::System::Variant::{VARIANT, VT_DATE, VT_DECIMAL, VT_DISPATCH, VT_UNKNOWN};
use windows_sys::core::{GUID, HRESULT, PCWSTR};

use super::boot_id::{BOOT_KEY, boot_name};
use super::handle::to_wide_null;
use super::hold::{WindowsHoldStore, read_domain};
use super::registry::{enum_key_value_names, hklm_key_exists, open_hklm_readonly, query_raw_value, read_key_u32};
use super::wmi::{
    CLSID_UPDATE_SESSION, ComApartmentGuard, ComPtr, IID_IUNKNOWN, IUnknownVtbl, OwnedVariant, WmiError, WmiValue,
};
use crate::os::patch_parse::{decimal_to_u64, ole_date_to_unix_ms, registry_text};

/// `IID_IDispatch`.
const IID_IDISPATCH: GUID = GUID::from_u128(0x00020400_0000_0000_c000_000000000046);
/// `ISearchCompletedCallback`, as Windows registers it (read on the lab machines, 2026-12-22).
const IID_SEARCH_COMPLETED: GUID = GUID::from_u128(0x88aee058_d4b0_4725_a2f1_814a67ae964c);
/// `Microsoft.Update.ServiceManager`.
const CLSID_SERVICE_MANAGER: GUID = GUID::from_u128(0xf8d253d9_89a4_4daa_87b6_1168369f0b21);
/// `Microsoft.Update.SystemInfo`.
const CLSID_SYSTEM_INFORMATION: GUID = GUID::from_u128(0xc01b9ba0_bea7_41ba_b604_d0a36f469133);

/// The whole search of `WU-19`. Hidden updates are returned too.
const CRITERIA: &str = "(IsInstalled=0 and Type='Software' and DeploymentAction='Installation') or \
                        (IsInstalled=0 and Type='Software' and DeploymentAction='OptionalInstallation')";
/// Who asks, for Windows' own update history (`WU-17`).
const CLIENT_NAME: &str = "OwnRMM";
/// Everything that is installed (`WU-34`).
const INSTALLED_CRITERIA: &str = "(IsInstalled=1 and Type='Software' and DeploymentAction='Installation') or \
                                  (IsInstalled=1 and Type='Software' and DeploymentAction='OptionalInstallation')";
/// `utSoftware`.
const TYPE_SOFTWARE: i32 = 1;

const POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
pub(super) const POLICY_AU_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
const MDM_POLICY_KEY: &str = r"SOFTWARE\Microsoft\PolicyManager\current\device\Update";
const CCM_KEY: &str = r"SOFTWARE\Microsoft\CCM";
const CCM_SERVICE_KEY: &str = r"SYSTEM\CurrentControlSet\Services\CcmExec";
const PAUSE_KEY: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
const PAUSE_VALUE: &str = "PauseQualityUpdatesEndTime";

/// Most values read from one policy key. More than Windows' templates know means that nobody can judge them.
const MAX_POLICY_VALUES: usize = 512;
const MAX_POLICY_TEXT_BYTES: u32 = 8 * 1024;
/// Most entries read from a list inside one update.
const MAX_LIST: usize = 512;
/// Most superseded update identifiers read from one update (`WU-37`, `WU-150`, `Q-227`).
/// Defender definitions routinely exceed `MAX_LIST`; capping cleanly at the relation bound avoids falsely
/// marking a healthy large list as a COM read error.
const MAX_SUPERSEDED_IDS: usize = 5_000;
const MAX_WARNINGS: usize = 64;
const MAX_SERVICES: usize = 64;
/// How often the thread looks at the cancellation flag while a search runs.
const WAIT_SLICE: Duration = Duration::from_millis(500);
/// `LOCALE_SYSTEM_DEFAULT`.
const LOCALE: u32 = 0x0800;

// ---------------------------------------------------------------------------------------------------------
// COM by name
// ---------------------------------------------------------------------------------------------------------

#[repr(C)]
struct IDispatchVtbl {
    base: IUnknownVtbl,
    get_type_info_count: *const c_void,
    get_type_info: *const c_void,
    get_ids_of_names: unsafe extern "system" fn(*mut c_void, *const GUID, *const PCWSTR, u32, u32, *mut i32) -> HRESULT,
    invoke: unsafe extern "system" fn(
        *mut c_void,
        i32,
        *const GUID,
        u32,
        u16,
        *const DISPPARAMS,
        *mut VARIANT,
        *mut EXCEPINFO,
        *mut u32,
    ) -> HRESULT,
}

/// An HRESULT that a call returned.
pub(super) type Fault = u32;

const NULL_GUID: GUID = GUID::from_u128(0);

pub(super) fn fault(hr: HRESULT) -> Fault {
    hr.cast_unsigned()
}

pub(super) fn fault_of(error: &WmiError) -> Option<Fault> {
    match *error {
        WmiError::AccessDenied => Some(0x8007_0005),
        WmiError::NotApplicable => Some(0x8004_0154),
        WmiError::TimedOut | WmiError::Unavailable(0) => None,
        WmiError::Unavailable(hr) => Some(fault(hr)),
    }
}

/// An automation object. Dropping it releases it.
pub(super) struct Object(ComPtr);

impl Object {
    pub(super) fn create(class: &GUID) -> Result<Self, Fault> {
        let mut raw = ptr::null_mut();
        // SAFETY: the thread has a COM apartment (`ComApartmentGuard`), and `raw` is a valid place for the pointer.
        let hr = unsafe { CoCreateInstance(class, ptr::null_mut(), CLSCTX_INPROC_SERVER, &IID_IDISPATCH, &mut raw) };
        if hr < 0 {
            return Err(fault(hr));
        }
        ComPtr::new(raw).map(Self).ok_or(fault(E_POINTER))
    }

    /// The object that a VARIANT holds, with a reference of its own.
    pub(super) fn from_variant(value: &OwnedVariant) -> Result<Self, Fault> {
        // SAFETY: `value` is an initialized VARIANT, and the pointer is read only for the two types that hold one.
        let held = unsafe {
            let inner = &(*value.as_ptr()).Anonymous.Anonymous;
            match inner.vt {
                VT_DISPATCH => inner.Anonymous.pdispVal,
                VT_UNKNOWN => inner.Anonymous.punkVal,
                _ => ptr::null_mut(),
            }
        };
        if held.is_null() {
            return Err(fault(E_POINTER));
        }
        let mut raw = ptr::null_mut();
        // SAFETY: `held` is a live interface pointer that `value` owns; slot 0 of every interface is
        // `QueryInterface`, which gives `raw` a reference of its own.
        let hr = unsafe {
            let vtbl = *held.cast::<*const IUnknownVtbl>();
            ((*vtbl).query_interface)(held, &IID_IDISPATCH, &mut raw)
        };
        if hr < 0 {
            return Err(fault(hr));
        }
        ComPtr::new(raw).map(Self).ok_or(fault(E_POINTER))
    }

    /// A VARIANT that holds this object and a reference to it.
    pub(super) fn to_variant(&self) -> OwnedVariant {
        variant_of(self.0.as_ptr(), VT_DISPATCH)
    }

    fn invoke(&self, name: &str, flags: u16, args: Vec<OwnedVariant>) -> Result<OwnedVariant, Fault> {
        let this = self.0.as_ptr();
        let wide = to_wide_null(name).map_err(|_| fault(E_POINTER))?;
        let names: PCWSTR = wide.as_ptr();
        let mut id = 0;
        // SAFETY: `this` is a live `IDispatch`, `names` points at one NUL-terminated name and `id` at one result.
        let hr = unsafe {
            let vtbl = *this.cast::<*const IDispatchVtbl>();
            ((*vtbl).get_ids_of_names)(this, &NULL_GUID, &names, 1, LOCALE, &mut id)
        };
        if hr < 0 {
            return Err(fault(hr));
        }

        // `IDispatch` takes its arguments last first.
        let mut args = args;
        args.reverse();
        let mut put_id = DISPID_PROPERTYPUT;
        let put = flags == DISPATCH_PROPERTYPUT;
        let params = DISPPARAMS {
            // `OwnedVariant` is a transparent VARIANT.
            rgvarg: args.as_mut_ptr().cast::<VARIANT>(),
            rgdispidNamedArgs: if put { &mut put_id } else { ptr::null_mut() },
            cArgs: u32::try_from(args.len()).map_err(|_| fault(E_POINTER))?,
            cNamedArgs: u32::from(put),
        };
        let mut result = OwnedVariant::new();
        let mut exception = EXCEPINFO::default();
        let mut bad_arg = 0;
        // SAFETY: every pointer refers to a local that outlives the call. The callee copies what it keeps, and
        // `args` still owns its values afterwards.
        let hr = unsafe {
            let vtbl = *this.cast::<*const IDispatchVtbl>();
            ((*vtbl).invoke)(
                this,
                id,
                &NULL_GUID,
                LOCALE,
                flags,
                &params,
                if put { ptr::null_mut() } else { result.as_mut_ptr() },
                &mut exception,
                &mut bad_arg,
            )
        };
        for text in [exception.bstrSource, exception.bstrDescription, exception.bstrHelpFile] {
            // SAFETY: the callee gave these strings away, each null or allocated by `SysAllocString`. They are
            // text from the endpoint and are not read.
            unsafe { SysFreeString(text) };
        }
        if hr < 0 {
            // `DISP_E_EXCEPTION` says that the method itself failed, and why is in the exception.
            let own = if exception.scode < 0 { exception.scode } else { hr };
            return Err(fault(own));
        }
        Ok(result)
    }

    fn property(&self, name: &str) -> Result<OwnedVariant, Fault> {
        self.invoke(name, DISPATCH_PROPERTYGET, Vec::new())
    }

    pub(super) fn set(&self, name: &str, value: OwnedVariant) -> Result<(), Fault> {
        self.invoke(name, DISPATCH_PROPERTYPUT, vec![value]).map(drop)
    }

    pub(super) fn call(&self, name: &str, args: Vec<OwnedVariant>) -> Result<OwnedVariant, Fault> {
        self.invoke(name, DISPATCH_METHOD, args)
    }

    pub(super) fn object(&self, name: &str) -> Result<Self, Fault> {
        Self::from_variant(&self.property(name)?)
    }

    pub(super) fn text(&self, name: &str) -> Option<String> {
        match self.property(name).ok()?.extract() {
            WmiValue::String(text) => Some(text),
            _ => None,
        }
    }

    pub(super) fn flag(&self, name: &str) -> Option<bool> {
        self.property(name).ok()?.extract().as_bool()
    }

    pub(super) fn int(&self, name: &str) -> Option<i32> {
        match self.property(name).ok()?.extract() {
            WmiValue::I64(number) => i32::try_from(number).ok(),
            WmiValue::U64(number) => i32::try_from(number).ok(),
            _ => None,
        }
    }

    /// The item with this number of a collection.
    pub(super) fn item(&self, index: i32) -> Result<Self, Fault> {
        Self::from_variant(&self.invoke("Item", DISPATCH_PROPERTYGET, vec![OwnedVariant::from_i32(index)])?)
    }

    /// The items of a collection, at most `most`, and how many it says it has.
    pub(super) fn items(&self, most: usize) -> Result<(Vec<OwnedVariant>, usize), Fault> {
        let count = self.int("Count").and_then(|count| usize::try_from(count).ok()).ok_or(fault(E_POINTER))?;
        let mut items = Vec::new();
        for index in 0..count.min(most) {
            let index = i32::try_from(index).map_err(|_| fault(E_POINTER))?;
            items.push(self.invoke("Item", DISPATCH_PROPERTYGET, vec![OwnedVariant::from_i32(index)])?);
        }
        Ok((items, count))
    }

    /// A collection of strings. `None` if any of it could not be read.
    fn texts(&self, name: &str) -> Option<Vec<String>> {
        let (items, count) = self.object(name).ok()?.items(MAX_LIST).ok()?;
        let texts = items.iter().map(|item| item.extract().as_str().map(str::to_owned)).collect::<Option<Vec<_>>>()?;
        (texts.len() == count).then_some(texts)
    }

    /// Reads a collection of strings up to `most` entries. Returns `None` only when COM fails or an item is not a
    /// string; a healthy collection larger than `most` returns the first `most` entries (`WU-37`, `Q-227`).
    fn texts_bounded(&self, name: &str, most: usize) -> Option<Vec<String>> {
        let (items, _) = self.object(name).ok()?.items(most).ok()?;
        items.iter().map(|item| item.extract().as_str().map(str::to_owned)).collect()
    }
}

/// A VARIANT with a counted reference to `raw`, which is a live interface pointer.
pub(super) fn variant_of(raw: *mut c_void, vt: u16) -> OwnedVariant {
    let mut value = OwnedVariant::new();
    // SAFETY: slot 1 of every interface is `AddRef`. The VARIANT owns that reference and gives it back when it is
    // cleared; both pointer arms of the union have one form.
    unsafe {
        let vtbl = *raw.cast::<*const IUnknownVtbl>();
        ((*vtbl).add_ref)(raw);
        let inner = &mut (*value.as_mut_ptr()).Anonymous.Anonymous;
        inner.vt = vt;
        inner.Anonymous.punkVal = raw;
    }
    value
}

/// A `DATE` in UTC as milliseconds since 1970.
fn date_ms(value: &OwnedVariant) -> Option<u64> {
    // SAFETY: `value` is initialized, and `date` is the active arm for `VT_DATE`.
    let days = unsafe {
        let inner = &(*value.as_ptr()).Anonymous.Anonymous;
        if inner.vt != VT_DATE {
            return None;
        }
        inner.Anonymous.date
    };
    ole_date_to_unix_ms(days)
}

/// A whole `DECIMAL`, or any whole number.
fn whole_number(value: &OwnedVariant) -> Option<u64> {
    // SAFETY: `value` is initialized. A DECIMAL overlays the whole VARIANT and shares its type field, and every
    // bit pattern of its parts is a valid integer.
    let decimal = unsafe {
        let raw = &(*value.as_ptr()).Anonymous;
        if raw.Anonymous.vt == VT_DECIMAL {
            let sign_and_scale = raw.decVal.Anonymous1.signscale;
            Some((sign_and_scale, raw.decVal.Hi32, raw.decVal.Anonymous2.Lo64))
        } else {
            None
        }
    };
    match decimal {
        Some((sign_and_scale, high, low)) => decimal_to_u64(sign_and_scale, high, low),
        None => value.extract().as_u64(),
    }
}

// ---------------------------------------------------------------------------------------------------------
// The completion callback
// ---------------------------------------------------------------------------------------------------------

/// A search, a download and an install each have a callback interface of their own, and all have this one form.
#[repr(C)]
struct CallbackVtbl {
    base: IUnknownVtbl,
    invoke: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> HRESULT,
}

/// A callback of the kind `interface`. It wakes the thread and does nothing else (`WU-26`).
#[repr(C)]
pub(super) struct Callback {
    vtbl: *const CallbackVtbl,
    references: AtomicU32,
    interface: GUID,
    done: SyncSender<()>,
}

static CALLBACK: CallbackVtbl = CallbackVtbl {
    base: IUnknownVtbl { query_interface: completed_query, add_ref: completed_add_ref, release: completed_release },
    invoke: completed_invoke,
};

impl Callback {
    pub(super) fn create(interface: GUID, done: SyncSender<()>) -> Option<ComPtr> {
        let object = Box::new(Self { vtbl: &raw const CALLBACK, references: AtomicU32::new(1), interface, done });
        ComPtr::new(Box::into_raw(object).cast::<c_void>())
    }
}

unsafe extern "system" fn completed_query(this: *mut c_void, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: COM passes a valid identifier and a valid place for the answer, both checked for null above.
    let wanted = unsafe { &*iid };
    let same = |known: &GUID| {
        (wanted.data1, wanted.data2, wanted.data3, wanted.data4) == (known.data1, known.data2, known.data3, known.data4)
    };
    // SAFETY: `this` was made by `Callback::create` and lives while somebody holds a reference, as the caller does.
    let own = unsafe { (*this.cast::<Callback>()).interface };
    if same(&IID_IUNKNOWN) || same(&own) {
        // SAFETY: `this` is the object behind this table, and `out` was checked above.
        unsafe {
            completed_add_ref(this);
            *out = this;
        }
        S_OK
    } else {
        // SAFETY: `out` was checked above.
        unsafe { *out = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "system" fn completed_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: `this` was made by `Callback::create` and lives while somebody holds a reference.
    let object = unsafe { &*this.cast::<Callback>() };
    object.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn completed_release(this: *mut c_void) -> u32 {
    // SAFETY: as in `completed_add_ref`.
    let left = unsafe { &*this.cast::<Callback>() }.references.fetch_sub(1, Ordering::Release) - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: that was the last reference, so the box that `create` leaked has no other user.
        drop(unsafe { Box::from_raw(this.cast::<Callback>()) });
    }
    left
}

unsafe extern "system" fn completed_invoke(this: *mut c_void, _job: *mut c_void, _args: *mut c_void) -> HRESULT {
    // SAFETY: Windows holds a reference while it calls.
    let object = unsafe { &*this.cast::<Callback>() };
    // A full channel already says "done", and a closed one has nobody left to tell.
    let _ = object.done.try_send(());
    S_OK
}

// ---------------------------------------------------------------------------------------------------------
// The environment (WU-13, WU-14, WU-22)
// ---------------------------------------------------------------------------------------------------------

fn read_services() -> Option<Vec<RawUpdateService>> {
    let manager = Object::create(&CLSID_SERVICE_MANAGER).ok()?;
    let (items, count) = manager.object("Services").ok()?.items(MAX_SERVICES).ok()?;
    if items.len() != count {
        return None;
    }
    items
        .iter()
        .map(|item| {
            let service = Object::from_variant(item).ok()?;
            Some(RawUpdateService {
                service_id: service.text("ServiceID")?,
                managed: service.flag("IsManaged")?,
                default_au: service.flag("IsDefaultAUService")?,
            })
        })
        .collect()
}

/// The values under both policy keys, by lowercase name.
fn read_policy() -> Option<BTreeMap<String, RawPolicyValue>> {
    let mut values = BTreeMap::new();
    for path in [POLICY_KEY, POLICY_AU_KEY] {
        let Some(key) = open_hklm_readonly(path).ok()? else { continue };
        let names = enum_key_value_names(&key, MAX_POLICY_VALUES).ok()?;
        if names.len() >= MAX_POLICY_VALUES {
            return None;
        }
        for name in names {
            let value = match query_raw_value(&key, &name, MAX_POLICY_TEXT_BYTES) {
                Ok(Some((REG_DWORD, bytes))) => <[u8; 4]>::try_from(bytes)
                    .map_or(RawPolicyValue::Other, |b| RawPolicyValue::Number(u32::from_le_bytes(b))),
                Ok(Some((REG_SZ | REG_EXPAND_SZ, bytes))) => RawPolicyValue::Text(registry_text(&bytes)),
                Ok(None) => continue,
                Ok(Some(_)) | Err(_) => RawPolicyValue::Other,
            };
            values.insert(name.to_ascii_lowercase(), value);
        }
    }
    Some(values)
}

/// Whether an MDM service set an update policy: a name with `_ProviderSet` equal to 1.
fn read_mdm_policy() -> Option<bool> {
    let Some(key) = open_hklm_readonly(MDM_POLICY_KEY).ok()? else { return Some(false) };
    for name in enum_key_value_names(&key, MAX_POLICY_VALUES).ok()? {
        if name.ends_with("_ProviderSet") && read_key_u32(&key, &name).ok()? == Some(1) {
            return Some(true);
        }
    }
    Some(false)
}

type IsRegisteredFn = unsafe extern "system" fn(*mut i32, u32, *mut u16) -> HRESULT;

/// `IsDeviceRegisteredWithManagement`, found once. The library stays loaded.
fn is_registered_function() -> Option<IsRegisteredFn> {
    static FOUND: OnceLock<Option<IsRegisteredFn>> = OnceLock::new();
    *FOUND.get_or_init(|| {
        let name = to_wide_null("mdmregistration.dll").ok()?;
        // SAFETY: the name is NUL-terminated, and only the system directory is searched (`TM-39`).
        let module = unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return None;
        }
        // SAFETY: `module` is a loaded library and the name is NUL-terminated.
        let found = unsafe { GetProcAddress(module, c"IsDeviceRegisteredWithManagement".as_ptr().cast::<u8>()) }?;
        // SAFETY: the signature is that of `mdmregistration.h` (S-47).
        Some(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, IsRegisteredFn>(found) })
    })
}

fn read_mdm_registered() -> Option<bool> {
    let is_registered = is_registered_function()?;
    let mut registered = 0;
    // SAFETY: `registered` is a valid BOOL. The name of the user is optional and is not asked for.
    let hr = unsafe { is_registered(&mut registered, 0, ptr::null_mut()) };
    (hr == S_OK).then_some(registered != 0)
}

fn read_configuration_manager() -> Option<bool> {
    let known = [hklm_key_exists(CCM_KEY), hklm_key_exists(CCM_SERVICE_KEY)];
    if known.contains(&Ok(true)) {
        Some(true)
    } else if known.iter().all(Result::is_ok) {
        Some(false)
    } else {
        None
    }
}

fn read_pause() -> RawPause {
    let read = open_hklm_readonly(PAUSE_KEY).and_then(|key| match key {
        Some(key) => query_raw_value(&key, PAUSE_VALUE, MAX_POLICY_TEXT_BYTES),
        None => Ok(None),
    });
    match read {
        Ok(None) => RawPause::Absent,
        Ok(Some((REG_SZ | REG_EXPAND_SZ, bytes))) => RawPause::Until(registry_text(&bytes)),
        Ok(Some(_)) | Err(_) => RawPause::Unreadable,
    }
}

/// What names this boot, if anything did (`WU-114`). A key that is there and says nothing usable is no answer.
fn read_boot() -> RawBoot {
    match hklm_key_exists(BOOT_KEY) {
        Ok(false) => RawBoot::Absent,
        Ok(true) => boot_name().ok().flatten().map_or(RawBoot::Unreadable, RawBoot::Is),
        Err(_) => RawBoot::Unreadable,
    }
}

/// `IsBusy`, asked by an installer of its own, so that it speaks for the whole machine (`WU-31`).
fn read_busy() -> Option<bool> {
    let session = new_session().ok()?;
    let installer = Object::from_variant(&session.call("CreateUpdateInstaller", Vec::new()).ok()?).ok()?;
    installer.flag("IsBusy")
}

/// Reads everything around a search. Needs a COM apartment.
pub(super) fn read_environment(busy: bool) -> RawEnvironment {
    RawEnvironment {
        boot: read_boot(),
        busy: if busy { read_busy() } else { None },
        services: read_services(),
        policy: read_policy(),
        mdm_registered: read_mdm_registered(),
        mdm_policy: read_mdm_policy(),
        configuration_manager: read_configuration_manager(),
        restart_required: Object::create(&CLSID_SYSTEM_INFORMATION)
            .ok()
            .and_then(|system| system.flag("RebootRequired")),
        pause: read_pause(),
        domain: read_domain(),
        hold: RawHold::read(&WindowsHoldStore),
    }
}

// ---------------------------------------------------------------------------------------------------------
// The search (WU-19)
// ---------------------------------------------------------------------------------------------------------

pub(super) fn read_update(item: &OwnedVariant) -> RawUpdate {
    let Ok(update) = Object::from_variant(item) else { return RawUpdate::default() };
    let identity = update.object("Identity").ok();
    let categories = update.object("Categories").and_then(|categories| categories.items(MAX_LIST));
    let category_ids = categories
        .map(|(items, _)| {
            items
                .iter()
                .filter_map(|item| Object::from_variant(item).ok().and_then(|category| category.text("CategoryID")))
                .collect()
        })
        .unwrap_or_default();
    let (supersedes, supersedes_unreadable) = match update.texts_bounded("SupersededUpdateIDs", MAX_SUPERSEDED_IDS) {
        Some(ids) => (ids, false),
        None => (Vec::new(), true),
    };
    RawUpdate {
        update_id: identity.as_ref().and_then(|identity| identity.text("UpdateID")),
        revision: identity.as_ref().and_then(|identity| identity.int("RevisionNumber")),
        kbs: update.texts("KBArticleIDs"),
        title: update.text("Title").unwrap_or_default(),
        category_ids,
        severity: update.text("MsrcSeverity"),
        browse_only: update.flag("BrowseOnly"),
        deployment_action: update.int("DeploymentAction"),
        beta: update.flag("IsBeta"),
        hidden: update.flag("IsHidden"),
        downloaded: update.flag("IsDownloaded"),
        licence_accepted: update.flag("EulaAccepted"),
        can_request_input: update
            .object("InstallationBehavior")
            .ok()
            .and_then(|behavior| behavior.flag("CanRequestUserInput")),
        max_download_bytes: update.property("MaxDownloadSize").ok().as_ref().and_then(whole_number),
        changed_ms: update.property("LastDeploymentChangeTime").ok().as_ref().and_then(date_ms),
        supersedes,
        supersedes_unreadable,
        software: update.int("Type").map(|kind| kind == TYPE_SOFTWARE),
        installed: update.flag("IsInstalled"),
        restart_required: update.flag("RebootRequired"),
        recommended_disk_mb: update.int("RecommendedHardDiskSpace").and_then(|size| u64::try_from(size).ok()),
    }
}

/// The HRESULT of each warning, or `None` if any could not be read.
fn read_warnings(result: &Object) -> Option<Vec<u32>> {
    let (items, count) = result.object("Warnings").ok()?.items(MAX_WARNINGS).ok()?;
    let codes = items
        .iter()
        .map(|item| Object::from_variant(item).ok()?.int("HResult").map(i32::cast_unsigned))
        .collect::<Option<Vec<_>>>()?;
    // More warnings than are read are still warnings: the ones that were read stand for them.
    (count == 0 || !codes.is_empty()).then_some(codes)
}

/// A session that says who asks (`WU-17`).
pub(super) fn new_session() -> Result<Object, Fault> {
    let session = Object::create(&CLSID_UPDATE_SESSION)?;
    session.set("ClientApplicationID", OwnedVariant::from_string(CLIENT_NAME).map_err(|_| fault(E_POINTER))?)?;
    Ok(session)
}

/// A search for one revision, whatever its state (`WU-34`, `WU-117`). Both parts are read values, a UUID and a number.
pub(super) fn criteria_for(update: &UpdateIdentity) -> String {
    let one = |action: &str| {
        format!(
            "(UpdateID='{}' and RevisionNumber={} and DeploymentAction='{action}')",
            update.update_id().as_str(),
            update.revision()
        )
    };
    format!("{} or {}", one("Installation"), one("OptionalInstallation"))
}

/// One search, and the live update behind each entry.
pub(super) fn search(
    session: &Object,
    criteria: &str,
    online: bool,
    number: u64,
    abort: &AtomicU64,
) -> Result<(RawSearch, Vec<OwnedVariant>), Fault> {
    let searcher = Object::from_variant(&session.call("CreateUpdateSearcher", Vec::new())?)?;
    searcher.set("Online", OwnedVariant::from_bool(online))?;

    let (done, finished) = mpsc::sync_channel(1);
    let callback = Callback::create(IID_SEARCH_COMPLETED, done).ok_or(fault(E_POINTER))?;
    let criteria = OwnedVariant::from_string(criteria).map_err(|_| fault(E_POINTER))?;
    let job =
        searcher.call("BeginSearch", vec![criteria, variant_of(callback.as_ptr(), VT_UNKNOWN), OwnedVariant::new()])?;
    let job = Object::from_variant(&job)?;
    wait_for(&job, &finished, number, abort, || {});

    let result = searcher.call("EndSearch", vec![job.to_variant()]).and_then(|result| Object::from_variant(&result));
    // `CleanUp` waits for the operation, which has ended, and never runs in the callback (`WU-26`).
    let _ = job.call("CleanUp", Vec::new());
    let result = result?;

    let code = result.int("ResultCode").ok_or(fault(E_POINTER))?;
    let (items, count) = result.object("Updates")?.items(MAX_SEARCH_UPDATES)?;
    let raw = RawSearch {
        code,
        warnings: read_warnings(&result),
        updates: items.iter().map(read_update).collect(),
        returned: u32::try_from(count).unwrap_or(u32::MAX),
    };
    Ok((raw, items))
}

/// The search of `WU-19`, and after it those that settle earlier installs (`WU-34`).
fn scan(request: &ScanRequest, abort: &AtomicU64) -> RawScan {
    let number = request.number;
    let before = read_environment(false);
    let session = new_session();
    let one = |criteria: &str| match &session {
        Ok(session) => search(session, criteria, true, number, abort).map(|(raw, _)| raw),
        Err(error) => Err(*error),
    };
    let main = one(CRITERIA).map_err(Some);
    let mut answers = Vec::new();
    if main.is_ok() {
        for update in &request.checks {
            // One that fails is left out, and its outcome stays as it is.
            if let Ok(raw) = one(&criteria_for(update)) {
                answers.push((update.clone(), raw));
            }
        }
    }
    let wanted = main.as_ref().is_ok_and(|main| request.wants_installed(main, &answers));
    let installed = if wanted { one(INSTALLED_CRITERIA).ok() } else { None };
    RawScan { number, before, after: read_environment(false), search: main, checks: answers, installed }
}

/// Waits until the operation has ended, however long that takes, and passes a cancellation on once. The limit is the
/// engine's (`WU-27`), which also decides that an operation is stuck. `meanwhile` is called at every look.
pub(super) fn wait_for(
    job: &Object,
    finished: &Receiver<()>,
    number: u64,
    abort: &AtomicU64,
    mut meanwhile: impl FnMut(),
) {
    let mut asked = false;
    loop {
        match finished.recv_timeout(WAIT_SLICE) {
            Ok(()) => return,
            // The callback is gone without a call, so only the job can say. The pause keeps this from spinning.
            Err(RecvTimeoutError::Disconnected) => thread::sleep(WAIT_SLICE),
            Err(RecvTimeoutError::Timeout) => {}
        }
        if job.flag("IsCompleted") == Some(true) {
            return;
        }
        if !asked && abort.load(Ordering::Acquire) == number {
            asked = true;
            let _ = job.call("RequestAbort", Vec::new());
        }
        meanwhile();
    }
}

// ---------------------------------------------------------------------------------------------------------
// The thread (WU-26)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug)]
pub(super) enum Command {
    Scan(ScanRequest),
    /// With `IsBusy` or without.
    Look(bool),
    /// Gives this boot a name if it has none, and looks (`WU-152`).
    #[cfg(feature = "windows-updates")]
    NameBoot,
    Hold(HoldOrder),
    #[cfg(feature = "windows-updates")]
    Work(WorkRequest),
    #[cfg(feature = "windows-updates")]
    Go(WorkOrder),
    #[cfg(feature = "windows-updates")]
    StandDown(u64),
}

/// Does one command. `false` if there is nobody left to tell.
fn run(command: Command, abort: &AtomicU64, inbox: &Receiver<Command>, outbox: &SyncSender<PatchEvent>) -> bool {
    // An apartment for each command: between two scans nothing of Windows Update stays loaded in the agent.
    #[cfg(not(feature = "windows-updates"))]
    let _ = inbox;
    let event = match (command, ComApartmentGuard::init_mta()) {
        (Command::Look(busy), Ok(_apartment)) => PatchEvent::Look(Box::new(read_environment(busy))),
        (Command::Look(_), Err(_)) => PatchEvent::Look(Box::default()),
        #[cfg(feature = "windows-updates")]
        (Command::NameBoot, apartment) => {
            super::boot_id::name_boot();
            PatchEvent::Look(apartment.map(|_apartment| Box::new(read_environment(false))).unwrap_or_default())
        }
        (Command::Hold(order), Ok(_apartment)) => PatchEvent::Hold(Box::new(super::hold::follow(order))),
        (Command::Hold(_), Err(_)) => PatchEvent::Hold(Box::default()),
        (Command::Scan(request), Ok(_apartment)) => PatchEvent::Scan(Box::new(scan(&request, abort))),
        (Command::Scan(request), Err(error)) => PatchEvent::Scan(Box::new(RawScan {
            number: request.number,
            before: RawEnvironment::default(),
            after: RawEnvironment::default(),
            search: Err(fault_of(&error)),
            checks: Vec::new(),
            installed: None,
        })),
        #[cfg(feature = "windows-updates")]
        (Command::Work(request), apartment) => {
            return super::wua_work::run(&request, apartment, abort, inbox, outbox);
        }
        // An order for work that has been given up already.
        #[cfg(feature = "windows-updates")]
        (Command::Go(_) | Command::StandDown(_), _) => return true,
    };
    outbox.send(event).is_ok()
}

#[derive(Debug)]
struct WuaThread {
    commands: SyncSender<Command>,
    events: Receiver<PatchEvent>,
    handle: JoinHandle<()>,
}

/// The Windows Update Agent behind [`PatchBackend`]. The thread starts with the first command and ends when this
/// is dropped, or as soon as a search that still runs then has ended.
#[derive(Debug, Default)]
pub struct WuaBackend {
    thread: Option<WuaThread>,
    /// It ended by itself, and nobody has been told yet.
    died: bool,
    /// The operation that is to be cancelled. Numbers start at 1 (`WU-28`).
    abort: Arc<AtomicU64>,
}

impl WuaBackend {
    fn send(&mut self, command: Command) -> bool {
        // One that has ended, which only a panic does, is replaced. One that hangs in a command is not.
        if self.thread.as_ref().is_none_or(|thread| thread.handle.is_finished()) {
            // The engine has one operation or one look under way at a time. Work takes up to two commands and three
            // events, and a command given up may still lie there when the next one comes.
            let (commands, inbox) = mpsc::sync_channel::<Command>(4);
            let (outbox, events) = mpsc::sync_channel::<PatchEvent>(4);
            let abort = Arc::clone(&self.abort);
            let started = thread::Builder::new().name("ownrmm-wua".to_owned()).spawn(move || {
                while let Ok(command) = inbox.recv() {
                    if !run(command, &abort, &inbox, &outbox) {
                        return;
                    }
                }
            });
            let Ok(handle) = started else { return false };
            self.thread = Some(WuaThread { commands, events, handle });
        }
        self.thread.as_ref().is_some_and(|thread| thread.commands.try_send(command).is_ok())
    }
}

impl PatchBackend for WuaBackend {
    fn start_scan(&mut self, request: ScanRequest) -> bool {
        self.send(Command::Scan(request))
    }

    fn request_abort(&mut self, number: u64) {
        self.abort.store(number, Ordering::Release);
    }

    fn start_look(&mut self, busy: bool) -> bool {
        self.send(Command::Look(busy))
    }

    fn start_hold(&mut self, order: HoldOrder) -> bool {
        self.send(Command::Hold(order))
    }

    // Without the feature the trait's own answers stand: it cannot (`WU-4`).
    #[cfg(feature = "windows-updates")]
    fn name_boot(&mut self) -> bool {
        self.send(Command::NameBoot)
    }

    #[cfg(feature = "windows-updates")]
    fn name_boot_apart(&mut self) -> RawBoot {
        super::boot_id::name_boot();
        read_boot()
    }

    #[cfg(feature = "windows-updates")]
    fn start_work(&mut self, request: WorkRequest) -> bool {
        self.send(Command::Work(request))
    }

    #[cfg(feature = "windows-updates")]
    fn go_on(&mut self, order: WorkOrder) -> bool {
        // Only the thread that prepared it can go on. A new one would drop the order.
        self.thread.as_ref().is_some_and(|thread| !thread.handle.is_finished()) && self.send(Command::Go(order))
    }

    #[cfg(feature = "windows-updates")]
    fn stand_down(&mut self, number: u64) {
        self.send(Command::StandDown(number));
    }

    fn poll(&mut self) -> Option<PatchEvent> {
        match self.thread.as_ref()?.events.try_recv() {
            Ok(event) => Some(event),
            Err(mpsc::TryRecvError::Empty) => None,
            // Everything it had to say has been taken, and only a panic ends it while somebody listens.
            Err(mpsc::TryRecvError::Disconnected) => {
                self.thread = None;
                self.died = true;
                None
            }
        }
    }

    fn thread_died(&mut self) -> bool {
        std::mem::take(&mut self.died)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNRELATED: GUID = GUID::from_u128(0x0000000c_0000_0000_c000_000000000046);

    #[test]
    fn wu_26_the_callback_counts_its_references_and_only_says_done() {
        let (done, finished) = mpsc::sync_channel(1);
        let callback = Callback::create(IID_SEARCH_COMPLETED, done).expect("an object");
        let this = callback.as_ptr();
        let mut out = ptr::null_mut();
        // SAFETY: `this` is a live object of this module, called through its own table as COM would.
        unsafe {
            let vtbl = &*(*this.cast::<Callback>()).vtbl;
            assert_eq!((vtbl.base.query_interface)(this, &IID_SEARCH_COMPLETED, &mut out), S_OK);
            assert_eq!(out, this);
            assert_eq!((vtbl.base.release)(this), 1, "the query took a reference and this gave it back");
            assert_eq!((vtbl.base.query_interface)(this, &UNRELATED, &mut out), E_NOINTERFACE);
            assert!(out.is_null());
            assert_eq!((vtbl.base.query_interface)(this, ptr::null(), &mut out), E_POINTER);
            // Twice, although one place is free: the second must not wait.
            assert_eq!((vtbl.invoke)(this, ptr::null_mut(), ptr::null_mut()), S_OK);
            assert_eq!((vtbl.invoke)(this, ptr::null_mut(), ptr::null_mut()), S_OK);
        }
        assert_eq!(finished.try_recv(), Ok(()));
        drop(callback);
        assert_eq!(finished.try_recv(), Err(mpsc::TryRecvError::Disconnected), "the last release frees the object");
    }
}
