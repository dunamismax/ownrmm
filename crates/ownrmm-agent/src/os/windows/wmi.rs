//! Bounded, dedicated-thread Windows COM / WMI client (`P1.6d`, `D-9`, `IN-1` to `IN-4`, `IN-12`).
//!
//! Per `crates/ownrmm-agent/AGENTS.md`:
//! - COM runs on its own thread with an explicit MTA apartment (`COINIT_MULTITHREADED`) and a bounded
//!   wall-clock timeout so a stalled WMI provider can never block the agent loop.
//! - Uses `windows-sys` with exact Microsoft Win32 SDK COM vtable layouts (`IWbemLocator`, `IWbemServices`,
//!   `IEnumWbemClassObject`, `IWbemClassObject`) and zero additional crates.
//! - Every COM interface pointer, `BSTR`, and `VARIANT` is wrapped in an RAII guard so nothing leaks on
//!   early return or error.

#![expect(unsafe_code, reason = "Raw COM/WMI vtable invocation lives exclusively under crates/ownrmm-agent/src/os/")]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    E_ACCESSDENIED, REGDB_E_CLASSNOTREG, RPC_E_TOO_LATE, S_FALSE, S_OK, SysAllocString, SysFreeString, SysStringLen,
};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
};
use windows_sys::Win32::System::Ole::{SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound};
use windows_sys::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows_sys::Win32::System::Variant::{
    VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I2, VT_I4, VT_I8, VT_NULL, VT_UI1, VT_UI2, VT_UI4, VT_UI8,
    VariantClear, VariantInit,
};
use windows_sys::Win32::System::Wmi::{
    WBEM_E_ACCESS_DENIED, WBEM_E_INVALID_CLASS, WBEM_E_INVALID_NAMESPACE, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_NO_ERROR, WBEM_S_TIMEDOUT, WbemLocator,
};
use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR};

use super::handle::to_wide_null;
use crate::os::inventory_parse::select_wmi_method_object_path;

/// Default wall-clock timeout for a single WMI / COM collection batch.
pub const DEFAULT_WMI_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-row enumeration wait passed to `IEnumWbemClassObject::Next` (milliseconds).
const WMI_NEXT_TIMEOUT_MS: i32 = 8_000;

/// Maximum elements extracted from a WMI `SAFEARRAY` (e.g. `OperationalStatus`).
const MAX_SAFEARRAY_ITEMS: usize = 64;

/// `IID_IUnknown` (`{00000000-0000-0000-C000-000000000046}`).
pub const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);

/// `IID_IWbemLocator` (`{DC12A687-737F-11CF-884D-00AA004B2E24}`).
const IID_IWBEM_LOCATOR: GUID = GUID::from_u128(0xdc12a687_737f_11cf_884d_00aa004b2e24);

/// `CLSID_UpdateSession` (`Microsoft.Update.Session`, `{4CB43D7F-7EEE-4906-8698-60DA1C38F2FE}`).
pub const CLSID_UPDATE_SESSION: GUID = GUID::from_u128(0x4cb43d7f_7eee_4906_8698_60da1c38f2fe);

/// `CLSID_NetworkListManager` (`{DCB00C01-570F-4A9B-8D69-199FDBA5723B}`, `netlistmgr.h`).
const CLSID_NETWORK_LIST_MANAGER: GUID = GUID::from_u128(0xdcb00c01_570f_4a9b_8d69_199fdba5723b);
/// `IID_INetworkListManager` (`{DCB00000-570F-4A9B-8D69-199FDBA5723B}`, `netlistmgr.h`).
const IID_INETWORK_LIST_MANAGER: GUID = GUID::from_u128(0xdcb00000_570f_4a9b_8d69_199fdba5723b);
/// `IID_INetworkConnectionCost` (`{DCB0000A-570F-4A9B-8D69-199FDBA5723B}`, `netlistmgr.h`).
const IID_INETWORK_CONNECTION_COST: GUID = GUID::from_u128(0xdcb0000a_570f_4a9b_8d69_199fdba5723b);

/// Typed error returned by WMI/COM queries so collectors map accurately to `Observed<T>` (`IN-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmiError {
    /// WMI namespace, class, or COM call denied access (`WBEM_E_ACCESS_DENIED` / `E_ACCESSDENIED`).
    AccessDenied,
    /// WMI namespace or class does not exist on this OS edition (`WBEM_E_INVALID_NAMESPACE`, etc.).
    NotApplicable,
    /// Query or dedicated COM worker exceeded its bounded timeout.
    TimedOut,
    /// Other COM / WMI failure HRESULT.
    Unavailable(i32),
}

impl WmiError {
    /// Classifies an `HRESULT` into [`WmiError`].
    #[must_use]
    pub fn from_hresult(hr: HRESULT) -> Self {
        if hr == WBEM_E_ACCESS_DENIED || hr == E_ACCESSDENIED {
            Self::AccessDenied
        } else if hr == WBEM_E_INVALID_NAMESPACE || hr == WBEM_E_INVALID_CLASS || hr == REGDB_E_CLASSNOTREG {
            Self::NotApplicable
        } else if hr == WBEM_S_TIMEDOUT {
            Self::TimedOut
        } else {
            Self::Unavailable(hr)
        }
    }

    /// Secret-free short diagnostic string for `Observed.detail` / `Capability.detail`.
    #[must_use]
    pub fn detail(&self, context: &str) -> String {
        match *self {
            Self::AccessDenied => format!("{context}: access denied"),
            Self::NotApplicable => format!("{context}: not applicable on this OS"),
            Self::TimedOut => format!("{context}: WMI query timed out"),
            Self::Unavailable(hr) => format!("{context}: WMI error 0x{:08x}", hr as u32),
        }
    }
}

/// Extracted property value from a WMI `IWbemClassObject` (`VARIANT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WmiValue {
    /// `VT_EMPTY` or `VT_NULL`.
    Null,
    /// `VT_BSTR`.
    String(String),
    /// `VT_BOOL`.
    Bool(bool),
    /// Signed integer (`VT_I2`, `VT_I4`, `VT_I8`).
    I64(i64),
    /// Unsigned integer (`VT_UI1`, `VT_UI2`, `VT_UI4`, `VT_UI8`).
    U64(u64),
    /// Array of integer status codes (`VT_ARRAY | VT_I4/VT_UI2/...`, e.g. `OperationalStatus`).
    U16Array(Vec<u16>),
}

impl WmiValue {
    /// Returns string value when `WmiValue::String`.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns boolean value when `WmiValue::Bool`.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }

    /// Returns unsigned 64-bit integer value, also parsing `VT_BSTR` decimal strings (WMI encodes CIM
    /// `uint64` properties such as `Size` as `VT_BSTR`).
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(v) => Some(*v),
            Self::I64(v) => u64::try_from(*v).ok(),
            Self::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    /// Returns unsigned 32-bit integer value (handles WMI's `VT_I4` encoding of CIM `uint32`).
    #[must_use]
    pub fn as_u32(&self) -> Option<u32> {
        match self {
            Self::U64(v) => u32::try_from(*v).ok(),
            Self::I64(v) => {
                if *v >= 0 {
                    u32::try_from(*v).ok()
                } else {
                    // WMI returns CIM uint32 values >= 0x8000_0000 as negative VT_I4.
                    i32::try_from(*v).ok().map(|raw| raw as u32)
                }
            }
            Self::String(s) => s.trim().parse::<u32>().ok(),
            _ => None,
        }
    }

    /// Returns unsigned 16-bit integer value.
    #[must_use]
    pub fn as_u16(&self) -> Option<u16> {
        self.as_u32().and_then(|v| u16::try_from(v).ok())
    }

    /// Returns `u16` slice when `WmiValue::U16Array`.
    #[must_use]
    pub fn as_u16_slice(&self) -> &[u16] {
        match self {
            Self::U16Array(v) => v.as_slice(),
            _ => &[],
        }
    }
}

/// Property map extracted from one `IWbemClassObject`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WmiRow {
    props: BTreeMap<String, WmiValue>,
}

impl WmiRow {
    /// Returns a property by exact name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&WmiValue> {
        self.props.get(name)
    }

    /// Returns a string property when present.
    #[must_use]
    pub fn get_str(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(WmiValue::as_str)
    }

    /// Returns a boolean property when present.
    #[must_use]
    pub fn get_bool(&self, name: &str) -> Option<bool> {
        self.get(name).and_then(WmiValue::as_bool)
    }

    /// Returns a `u64` property when present.
    #[must_use]
    pub fn get_u64(&self, name: &str) -> Option<u64> {
        self.get(name).and_then(WmiValue::as_u64)
    }

    /// Returns a `u32` property when present.
    #[must_use]
    pub fn get_u32(&self, name: &str) -> Option<u32> {
        self.get(name).and_then(WmiValue::as_u32)
    }

    /// Returns a `u16` property when present.
    #[must_use]
    pub fn get_u16(&self, name: &str) -> Option<u16> {
        self.get(name).and_then(WmiValue::as_u16)
    }

    /// Returns a `u16` array property (or empty slice when absent).
    #[must_use]
    pub fn get_u16_slice(&self, name: &str) -> &[u16] {
        self.get(name).map_or(&[], WmiValue::as_u16_slice)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Raw COM vtable definitions (verified against Microsoft Win32 SDK / windows-rs Wmi/mod.rs)
// ---------------------------------------------------------------------------------------------------------

#[repr(C)]
struct IUnknownVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IWbemLocatorVtbl {
    base: IUnknownVtbl,
    connect_server: unsafe extern "system" fn(
        *mut c_void,
        BSTR,
        BSTR,
        BSTR,
        BSTR,
        i32,
        BSTR,
        *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT,
}

#[repr(C)]
struct IWbemServicesVtbl {
    base: IUnknownVtbl,
    open_namespace: *const c_void,
    cancel_async_call: *const c_void,
    query_object_sink: *const c_void,
    get_object: *const c_void,
    get_object_async: *const c_void,
    put_class: *const c_void,
    put_class_async: *const c_void,
    delete_class: *const c_void,
    delete_class_async: *const c_void,
    create_class_enum: *const c_void,
    create_class_enum_async: *const c_void,
    put_instance: *const c_void,
    put_instance_async: *const c_void,
    delete_instance: *const c_void,
    delete_instance_async: *const c_void,
    create_instance_enum: *const c_void,
    create_instance_enum_async: *const c_void,
    exec_query: unsafe extern "system" fn(*mut c_void, BSTR, BSTR, i32, *mut c_void, *mut *mut c_void) -> HRESULT,
    exec_query_async: *const c_void,
    exec_notification_query: *const c_void,
    exec_notification_query_async: *const c_void,
    exec_method: unsafe extern "system" fn(
        *mut c_void,
        BSTR,
        BSTR,
        i32,
        *mut c_void,
        *mut c_void,
        *mut *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT,
    exec_method_async: *const c_void,
}

#[repr(C)]
struct IEnumWbemClassObjectVtbl {
    base: IUnknownVtbl,
    reset: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    next: unsafe extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void, *mut u32) -> HRESULT,
    next_async: *const c_void,
    clone: *const c_void,
    skip: *const c_void,
}

#[repr(C)]
struct IWbemClassObjectVtbl {
    base: IUnknownVtbl,
    get_qualifier_set: *const c_void,
    get: unsafe extern "system" fn(*mut c_void, PCWSTR, i32, *mut VARIANT, *mut i32, *mut i32) -> HRESULT,
}

// ---------------------------------------------------------------------------------------------------------
// RAII COM guards
// ---------------------------------------------------------------------------------------------------------

struct ComApartmentGuard;

impl ComApartmentGuard {
    fn init_mta() -> Result<Self, WmiError> {
        // SAFETY: initializes COM multithreaded apartment on this dedicated worker thread.
        let hr = unsafe { CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32) };
        if hr < 0 {
            return Err(WmiError::from_hresult(hr));
        }
        // `CoInitializeSecurity` succeeds once per process; `RPC_E_TOO_LATE` means another component
        // already initialized process security and is explicitly non-fatal.
        // SAFETY: standard default process COM security initialization.
        let sec_hr = unsafe {
            CoInitializeSecurity(
                ptr::null_mut(),
                -1,
                ptr::null(),
                ptr::null(),
                RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                ptr::null(),
                EOAC_NONE as u32,
                ptr::null(),
            )
        };
        if sec_hr < 0 && sec_hr != RPC_E_TOO_LATE {
            // SAFETY: balances the successful `CoInitializeEx` above before returning.
            unsafe {
                CoUninitialize();
            }
            return Err(WmiError::from_hresult(sec_hr));
        }
        Ok(Self)
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        // SAFETY: paired 1:1 with `CoInitializeEx` on this same worker thread.
        unsafe {
            CoUninitialize();
        }
    }
}

struct ComPtr(*mut c_void);

impl ComPtr {
    fn new(raw: *mut c_void) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: every COM interface inherits `IUnknown` at vtable slot 0..2; `Release` is slot 2.
            unsafe {
                let vtbl = *(self.0 as *const *const IUnknownVtbl);
                ((*vtbl).release)(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct OwnedBstr(BSTR);

impl OwnedBstr {
    fn from_str(text: &str) -> Result<Self, WmiError> {
        let wide = to_wide_null(text).map_err(|_| WmiError::Unavailable(0))?;
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let bstr = unsafe { SysAllocString(wide.as_ptr()) };
        if bstr.is_null() {
            return Err(WmiError::Unavailable(0));
        }
        Ok(Self(bstr))
    }

    fn raw(&self) -> BSTR {
        self.0
    }
}

impl Drop for OwnedBstr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `SysAllocString`.
            unsafe {
                SysFreeString(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct OwnedVariant(VARIANT);

impl OwnedVariant {
    fn new() -> Self {
        // SAFETY: `VARIANT` is a C union zero-initialized via `VariantInit`.
        let mut v: VARIANT = unsafe { std::mem::zeroed() };
        unsafe {
            VariantInit(&mut v);
        }
        Self(v)
    }

    fn as_mut_ptr(&mut self) -> *mut VARIANT {
        &mut self.0
    }

    fn extract(&self) -> WmiValue {
        // SAFETY: reading the discriminant `vt` and the active union arm matching `vt`.
        unsafe {
            let inner = &self.0.Anonymous.Anonymous;
            let vt = inner.vt;
            if vt == VT_EMPTY || vt == VT_NULL {
                return WmiValue::Null;
            }
            if vt == VT_BSTR {
                let bstr = inner.Anonymous.bstrVal;
                if bstr.is_null() {
                    return WmiValue::Null;
                }
                let len = SysStringLen(bstr) as usize;
                let slice = std::slice::from_raw_parts(bstr, len);
                return WmiValue::String(String::from_utf16_lossy(slice));
            }
            if vt == VT_BOOL {
                return WmiValue::Bool(inner.Anonymous.boolVal != 0);
            }
            if vt == VT_UI1 {
                return WmiValue::U64(u64::from(inner.Anonymous.bVal));
            }
            if vt == VT_I2 {
                return WmiValue::I64(i64::from(inner.Anonymous.iVal));
            }
            if vt == VT_UI2 {
                return WmiValue::U64(u64::from(inner.Anonymous.uiVal));
            }
            if vt == VT_I4 {
                return WmiValue::I64(i64::from(inner.Anonymous.lVal));
            }
            if vt == VT_UI4 {
                return WmiValue::U64(u64::from(inner.Anonymous.ulVal));
            }
            if vt == VT_I8 {
                return WmiValue::I64(inner.Anonymous.llVal);
            }
            if vt == VT_UI8 {
                return WmiValue::U64(inner.Anonymous.ullVal);
            }
            if (vt & VT_ARRAY) != 0 {
                let elem_vt = vt & !VT_ARRAY;
                let psa = inner.Anonymous.parray;
                if !psa.is_null() {
                    return WmiValue::U16Array(extract_safearray_u16(psa, elem_vt));
                }
            }
            WmiValue::Null
        }
    }
}

impl Drop for OwnedVariant {
    fn drop(&mut self) {
        // SAFETY: `self.0` was initialized by `VariantInit` and populated by WMI.
        unsafe {
            let _ = VariantClear(&mut self.0);
        }
    }
}

unsafe fn extract_safearray_u16(psa: *const SAFEARRAY, elem_vt: u16) -> Vec<u16> {
    let mut lbound: i32 = 0;
    let mut ubound: i32 = -1;
    // SAFETY: `psa` is a non-null 1-D `SAFEARRAY` owned by the enclosing `VARIANT`.
    if unsafe { SafeArrayGetLBound(psa, 1, &mut lbound) } < 0 {
        return Vec::new();
    }
    if unsafe { SafeArrayGetUBound(psa, 1, &mut ubound) } < 0 || ubound < lbound {
        return Vec::new();
    }
    let mut out = Vec::new();
    let count = (i64::from(ubound) - i64::from(lbound) + 1).min(MAX_SAFEARRAY_ITEMS as i64);
    for offset in 0..count {
        let idx = lbound.saturating_add(i32::try_from(offset).unwrap_or(0));
        match elem_vt {
            VT_I4 => {
                let mut val: i32 = 0;
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } >= 0
                    && let Ok(u) = u16::try_from(val)
                {
                    out.push(u);
                }
            }
            VT_UI4 => {
                let mut val: u32 = 0;
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } >= 0
                    && let Ok(u) = u16::try_from(val)
                {
                    out.push(u);
                }
            }
            VT_I2 => {
                let mut val: i16 = 0;
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } >= 0
                    && let Ok(u) = u16::try_from(val)
                {
                    out.push(u);
                }
            }
            VT_UI2 => {
                let mut val: u16 = 0;
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } >= 0 {
                    out.push(val);
                }
            }
            VT_UI1 => {
                let mut val: u8 = 0;
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } >= 0 {
                    out.push(u16::from(val));
                }
            }
            _ => break,
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------
// Core WMI session primitives (executed strictly on a dedicated COM MTA thread)
// ---------------------------------------------------------------------------------------------------------

struct WmiServices {
    ptr: ComPtr,
}

impl WmiServices {
    fn connect(namespace: &str) -> Result<Self, WmiError> {
        let mut raw_locator: *mut c_void = ptr::null_mut();
        // SAFETY: `WbemLocator` CLSID and `IID_IWBEM_LOCATOR` are verified SDK GUIDs; COM is initialized.
        let hr = unsafe {
            CoCreateInstance(&WbemLocator, ptr::null_mut(), CLSCTX_INPROC_SERVER, &IID_IWBEM_LOCATOR, &mut raw_locator)
        };
        if hr < 0 {
            return Err(WmiError::from_hresult(hr));
        }
        let locator = ComPtr::new(raw_locator).ok_or(WmiError::Unavailable(hr))?;
        let ns_bstr = OwnedBstr::from_str(namespace)?;

        let mut raw_svc: *mut c_void = ptr::null_mut();
        // SAFETY: `locator` is a valid `IWbemLocator`; `connect_server` is slot 3.
        let connect_hr = unsafe {
            let vtbl = *(locator.as_ptr() as *const *const IWbemLocatorVtbl);
            ((*vtbl).connect_server)(
                locator.as_ptr(),
                ns_bstr.raw(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut raw_svc,
            )
        };
        if connect_hr < 0 {
            return Err(WmiError::from_hresult(connect_hr));
        }
        let svc = ComPtr::new(raw_svc).ok_or(WmiError::Unavailable(connect_hr))?;

        // Set impersonation level on the `IWbemServices` proxy so local WMI providers honor caller rights.
        // SAFETY: `svc` is a valid COM proxy returned by `ConnectServer`.
        let blanket_hr = unsafe {
            CoSetProxyBlanket(
                svc.as_ptr(),
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                ptr::null(),
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                ptr::null(),
                EOAC_NONE as u32,
            )
        };
        if blanket_hr < 0 {
            return Err(WmiError::from_hresult(blanket_hr));
        }
        Ok(Self { ptr: svc })
    }

    fn exec_query(&self, wql: &str, props: &[&str], max_rows: usize) -> Result<Vec<WmiRow>, WmiError> {
        let lang = OwnedBstr::from_str("WQL")?;
        let query = OwnedBstr::from_str(wql)?;
        let flags = WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY;

        let mut raw_enum: *mut c_void = ptr::null_mut();
        // SAFETY: `self.ptr` is a valid `IWbemServices`; `exec_query` is at its verified SDK slot.
        let hr = unsafe {
            let vtbl = *(self.ptr.as_ptr() as *const *const IWbemServicesVtbl);
            ((*vtbl).exec_query)(self.ptr.as_ptr(), lang.raw(), query.raw(), flags, ptr::null_mut(), &mut raw_enum)
        };
        if hr < 0 {
            return Err(WmiError::from_hresult(hr));
        }
        let enumerator = ComPtr::new(raw_enum).ok_or(WmiError::Unavailable(hr))?;

        let mut rows = Vec::new();
        while rows.len() < max_rows {
            let mut raw_obj: *mut c_void = ptr::null_mut();
            let mut returned: u32 = 0;
            // SAFETY: `enumerator` is a valid `IEnumWbemClassObject`; `next` is slot 4.
            let next_hr = unsafe {
                let vtbl = *(enumerator.as_ptr() as *const *const IEnumWbemClassObjectVtbl);
                ((*vtbl).next)(enumerator.as_ptr(), WMI_NEXT_TIMEOUT_MS, 1, &mut raw_obj, &mut returned)
            };
            if next_hr == WBEM_S_TIMEDOUT {
                return Err(WmiError::TimedOut);
            }
            if next_hr < 0 {
                return Err(WmiError::from_hresult(next_hr));
            }
            if returned == 0 || raw_obj.is_null() {
                break;
            }
            let obj = ComPtr::new(raw_obj).ok_or(WmiError::Unavailable(next_hr))?;
            rows.push(read_object_props(&obj, props));
            if next_hr == S_FALSE {
                break;
            }
        }
        Ok(rows)
    }

    fn exec_method_no_args(
        &self,
        object_path: &str,
        method_name: &str,
        out_props: &[&str],
    ) -> Result<WmiRow, WmiError> {
        let path_bstr = OwnedBstr::from_str(object_path)?;
        let method_bstr = OwnedBstr::from_str(method_name)?;
        let mut raw_out: *mut c_void = ptr::null_mut();

        // SAFETY: `self.ptr` is a valid `IWbemServices`; `exec_method` is at its verified SDK slot.
        let hr = unsafe {
            let vtbl = *(self.ptr.as_ptr() as *const *const IWbemServicesVtbl);
            ((*vtbl).exec_method)(
                self.ptr.as_ptr(),
                path_bstr.raw(),
                method_bstr.raw(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut raw_out,
                ptr::null_mut(),
            )
        };
        if hr < 0 {
            return Err(WmiError::from_hresult(hr));
        }
        let Some(out_obj) = ComPtr::new(raw_out) else {
            return Ok(WmiRow::default());
        };
        Ok(read_object_props(&out_obj, out_props))
    }
}

fn read_object_props(obj: &ComPtr, props: &[&str]) -> WmiRow {
    let mut row = WmiRow::default();
    for &prop in props {
        let Ok(wide) = to_wide_null(prop) else {
            continue;
        };
        let mut var = OwnedVariant::new();
        // SAFETY: `obj` is a valid `IWbemClassObject`; `get` is slot 4.
        let hr = unsafe {
            let vtbl = *(obj.as_ptr() as *const *const IWbemClassObjectVtbl);
            ((*vtbl).get)(obj.as_ptr(), wide.as_ptr(), 0, var.as_mut_ptr(), ptr::null_mut(), ptr::null_mut())
        };
        if hr == WBEM_S_NO_ERROR || hr == S_OK {
            row.props.insert(prop.to_owned(), var.extract());
        }
    }
    row
}

/// Executes `f` on a dedicated COM MTA worker thread with a hard wall-clock timeout.
fn run_on_com_thread<T, F>(timeout: Duration, f: F) -> Result<T, WmiError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, WmiError> + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let Ok(join_handle) = thread::Builder::new().name("ownrmm-com-wmi".to_owned()).spawn(move || {
        let result = match ComApartmentGuard::init_mta() {
            Ok(_guard) => f(),
            Err(err) => Err(err),
        };
        let _ = tx.send(result);
    }) else {
        return Err(WmiError::Unavailable(0));
    };
    match rx.recv_timeout(timeout) {
        Ok(res) => {
            // Wait for the worker thread to finish `CoUninitialize()` and exit so its OS thread handle is
            // released deterministically before returning (never called on Timeout so a hung provider cannot
            // block the caller).
            let _ = join_handle.join();
            res
        }
        Err(mpsc::RecvTimeoutError::Timeout) => Err(WmiError::TimedOut),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = join_handle.join();
            Err(WmiError::Unavailable(0))
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Public high-level WMI & COM operations
// ---------------------------------------------------------------------------------------------------------

/// Executes one WQL query against `namespace`, reading only the requested property names (`props`).
pub fn query_rows(
    namespace: &str,
    wql: &str,
    props: &[&str],
    max_rows: usize,
    timeout: Duration,
) -> Result<Vec<WmiRow>, WmiError> {
    let ns = namespace.to_owned();
    let query = wql.to_owned();
    let prop_names: Vec<String> = props.iter().map(|s| (*s).to_owned()).collect();
    run_on_com_thread(timeout, move || {
        let svc = WmiServices::connect(&ns)?;
        let prop_refs: Vec<&str> = prop_names.iter().map(String::as_str).collect();
        svc.exec_query(&query, &prop_refs, max_rows)
    })
}

/// Probes whether a COM class (`clsid`) can be instantiated in-process (e.g. `CLSID_UPDATE_SESSION`).
pub fn probe_com_clsid_available(clsid: GUID, timeout: Duration) -> Result<bool, WmiError> {
    run_on_com_thread(timeout, move || {
        let mut raw: *mut c_void = ptr::null_mut();
        // SAFETY: COM MTA is initialized on this worker thread; we immediately release the returned `IUnknown`.
        let hr = unsafe { CoCreateInstance(&clsid, ptr::null_mut(), CLSCTX_INPROC_SERVER, &IID_IUNKNOWN, &mut raw) };
        if hr >= 0 {
            let _owned = ComPtr::new(raw);
            Ok(true)
        } else if hr == REGDB_E_CLASSNOTREG {
            Ok(false)
        } else {
            Err(WmiError::from_hresult(hr))
        }
    })
}

/// Raw physical disk + optional wear percentage queried from `root\Microsoft\Windows\Storage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawStorageDisk {
    /// `MSFT_PhysicalDisk.DeviceId` (typically `"0"`, `"1"`, ...).
    pub device_id: Option<String>,
    /// `MSFT_PhysicalDisk.FriendlyName`.
    pub friendly_name: Option<String>,
    /// `MSFT_PhysicalDisk.Model`.
    pub model: Option<String>,
    /// `MSFT_PhysicalDisk.SerialNumber`.
    pub serial_number: Option<String>,
    /// `MSFT_PhysicalDisk.BusType`.
    pub bus_type: Option<u16>,
    /// `MSFT_PhysicalDisk.MediaType`.
    pub media_type: Option<u16>,
    /// `MSFT_PhysicalDisk.Size` (bytes).
    pub size_bytes: Option<u64>,
    /// `MSFT_PhysicalDisk.HealthStatus`.
    pub health_status: Option<u16>,
    /// `MSFT_PhysicalDisk.OperationalStatus`.
    pub operational_status: Vec<u16>,
    /// `MSFT_StorageReliabilityCounter.Wear` (0..=100; never reads temperature or monotonic counters, IN-1).
    pub wear: Option<u32>,
}

/// Queries `MSFT_PhysicalDisk` and associated `MSFT_StorageReliabilityCounter.Wear` in one COM session.
pub fn query_storage_disks_and_wear(max_disks: usize, timeout: Duration) -> Result<Vec<RawStorageDisk>, WmiError> {
    run_on_com_thread(timeout, move || {
        let svc = WmiServices::connect(r"root\Microsoft\Windows\Storage")?;
        let rows = svc.exec_query(
            "SELECT DeviceId, FriendlyName, Model, SerialNumber, BusType, MediaType, Size, HealthStatus, OperationalStatus FROM MSFT_PhysicalDisk",
            &[
                "__RELPATH",
                "DeviceId",
                "FriendlyName",
                "Model",
                "SerialNumber",
                "BusType",
                "MediaType",
                "Size",
                "HealthStatus",
                "OperationalStatus",
            ],
            max_disks,
        )?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let mut wear = None;
            if let Some(relpath) = row.get_str("__RELPATH")
                && !relpath.contains(['\0', '\r', '\n', '}'])
            {
                let assoc_wql =
                    format!("ASSOCIATORS OF {{{relpath}}} WHERE ResultClass=MSFT_StorageReliabilityCounter");
                if let Ok(counters) = svc.exec_query(&assoc_wql, &["Wear"], 1)
                    && let Some(counter) = counters.first()
                {
                    wear = counter.get_u32("Wear");
                }
            }
            out.push(RawStorageDisk {
                device_id: row.get_str("DeviceId").map(str::to_owned),
                friendly_name: row.get_str("FriendlyName").map(str::to_owned),
                model: row.get_str("Model").map(str::to_owned),
                serial_number: row.get_str("SerialNumber").map(str::to_owned),
                bus_type: row.get_u16("BusType"),
                media_type: row.get_u16("MediaType"),
                size_bytes: row.get_u64("Size"),
                health_status: row.get_u16("HealthStatus"),
                operational_status: row.get_u16_slice("OperationalStatus").to_vec(),
                wear,
            });
        }
        Ok(out)
    })
}

/// Raw non-secret BitLocker volume state read from `Win32_EncryptableVolume` (`IN-12`).
///
/// Never invokes `GetKeyProtectors` or any recovery-key method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawBitLockerWmiVolume {
    /// Volume GUID path (`\\?\Volume{...}\`).
    pub device_id: Option<String>,
    /// Drive letter (`"C:"`) if mounted as a drive letter.
    pub drive_letter: Option<String>,
    /// `ConversionStatus` (`0..=5`).
    pub conversion_status: Option<u32>,
    /// `ProtectionStatus` (`0..=2`).
    pub protection_status: Option<u32>,
    /// `EncryptionMethod` (`0..=7`).
    pub encryption_method: Option<u32>,
    /// `EncryptionPercentage` (`0..=100`).
    pub encryption_percentage: Option<u32>,
    /// `LockStatus` (`0..=1`).
    pub lock_status: Option<u32>,
}

/// Queries `Win32_EncryptableVolume` and invokes its four read-only status methods (`IN-12`).
pub fn query_bitlocker_volumes(max_volumes: usize, timeout: Duration) -> Result<Vec<RawBitLockerWmiVolume>, WmiError> {
    run_on_com_thread(timeout, move || {
        let svc = WmiServices::connect(r"root\CIMV2\Security\MicrosoftVolumeEncryption")?;
        let rows = svc.exec_query(
            "SELECT DeviceID, DriveLetter, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume",
            &["__RELPATH", "__PATH", "DeviceID", "DriveLetter", "ProtectionStatus", "ConversionStatus"],
            max_volumes,
        )?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let mut conversion_status = row.get_u32("ConversionStatus");
            let mut encryption_percentage = None;
            let mut protection_status = row.get_u32("ProtectionStatus");
            let mut encryption_method = None;
            let mut lock_status = None;

            if let Some(path) = select_wmi_method_object_path(row.get_str("__RELPATH"), row.get_str("__PATH")) {
                if let Ok(conv) = svc.exec_method_no_args(
                    path,
                    "GetConversionStatus",
                    &["ReturnValue", "ConversionStatus", "EncryptionPercentage"],
                ) && conv.get_u32("ReturnValue").unwrap_or(1) == 0
                {
                    conversion_status = conv.get_u32("ConversionStatus").or(conversion_status);
                    encryption_percentage = conv.get_u32("EncryptionPercentage");
                }
                if let Ok(prot) =
                    svc.exec_method_no_args(path, "GetProtectionStatus", &["ReturnValue", "ProtectionStatus"])
                    && prot.get_u32("ReturnValue").unwrap_or(1) == 0
                {
                    protection_status = prot.get_u32("ProtectionStatus").or(protection_status);
                }
                if let Ok(meth) =
                    svc.exec_method_no_args(path, "GetEncryptionMethod", &["ReturnValue", "EncryptionMethod"])
                    && meth.get_u32("ReturnValue").unwrap_or(1) == 0
                {
                    encryption_method = meth.get_u32("EncryptionMethod");
                }
                if let Ok(lock) = svc.exec_method_no_args(path, "GetLockStatus", &["ReturnValue", "LockStatus"])
                    && lock.get_u32("ReturnValue").unwrap_or(1) == 0
                {
                    lock_status = lock.get_u32("LockStatus");
                }
            }

            out.push(RawBitLockerWmiVolume {
                device_id: row.get_str("DeviceID").map(str::to_owned),
                drive_letter: row.get_str("DriveLetter").map(str::to_owned),
                conversion_status,
                protection_status,
                encryption_method,
                encryption_percentage,
                lock_status,
            });
        }
        Ok(out)
    })
}

// ---------------------------------------------------------------------------------------------------------
// Network List Manager (`INetworkListManager` / `INetworkConnectionCost`, `netlistmgr.h`)
// ---------------------------------------------------------------------------------------------------------

#[repr(C)]
struct IDispatchVtbl {
    base: IUnknownVtbl,
    get_type_info_count: *const c_void,
    get_type_info: *const c_void,
    get_ids_of_names: *const c_void,
    invoke: *const c_void,
}

#[repr(C)]
struct INetworkListManagerVtbl {
    base: IDispatchVtbl,
    get_networks: *const c_void,
    get_network: *const c_void,
    get_network_connections: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct IEnumNetworkConnectionsVtbl {
    base: IDispatchVtbl,
    get_new_enum: *const c_void,
    next: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> HRESULT,
}

#[repr(C)]
struct INetworkConnectionVtbl {
    base: IDispatchVtbl,
    get_network: *const c_void,
    get_is_connected_to_internet: *const c_void,
    get_is_connected: *const c_void,
    get_connectivity: *const c_void,
    get_connection_id: *const c_void,
    get_adapter_id: unsafe extern "system" fn(*mut c_void, *mut GUID) -> HRESULT,
}

#[repr(C)]
struct INetworkConnectionCostVtbl {
    base: IUnknownVtbl,
    get_cost: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
}

/// Queries Windows Network List Manager (`INetworkListManager` -> `INetworkConnection` ->
/// `INetworkConnectionCost::GetCost`) on a bounded COM worker thread and returns a map of canonical lowercase
/// adapter GUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) -> metered boolean (`P1.6d`).
pub fn query_network_adapter_metered_map(timeout: Duration) -> Result<BTreeMap<String, bool>, WmiError> {
    use crate::os::inventory_net_accounts_parse::{classify_nlm_connection_cost, format_guid_key};

    run_on_com_thread(timeout, move || {
        let mut raw_nlm: *mut c_void = ptr::null_mut();
        // SAFETY: COM MTA is initialized on this worker thread; CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER
        // connects only to the local Network List Manager service (`netprofm`).
        let hr = unsafe {
            CoCreateInstance(
                &CLSID_NETWORK_LIST_MANAGER,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER,
                &IID_INETWORK_LIST_MANAGER,
                &mut raw_nlm,
            )
        };
        if hr < 0 {
            return Err(WmiError::from_hresult(hr));
        }
        let Some(nlm) = ComPtr::new(raw_nlm) else {
            return Err(WmiError::Unavailable(hr));
        };

        let mut raw_enum: *mut c_void = ptr::null_mut();
        // SAFETY: `nlm` is a valid `INetworkListManager` interface pointer.
        let hr_enum = unsafe {
            let vtbl = *(nlm.as_ptr().cast::<*const INetworkListManagerVtbl>());
            ((*vtbl).get_network_connections)(nlm.as_ptr(), &mut raw_enum)
        };
        if hr_enum < 0 {
            return Err(WmiError::from_hresult(hr_enum));
        }
        let Some(enumerator) = ComPtr::new(raw_enum) else {
            return Ok(BTreeMap::new());
        };

        let mut map = BTreeMap::new();
        for _ in 0..256usize {
            let mut raw_conn: *mut c_void = ptr::null_mut();
            let mut fetched: u32 = 0;
            // SAFETY: `enumerator` is a valid `IEnumNetworkConnections` pointer.
            let hr_next = unsafe {
                let vtbl = *(enumerator.as_ptr().cast::<*const IEnumNetworkConnectionsVtbl>());
                ((*vtbl).next)(enumerator.as_ptr(), 1, &mut raw_conn, &mut fetched)
            };
            if hr_next == S_FALSE || fetched == 0 {
                break;
            }
            if hr_next < 0 {
                break;
            }
            let Some(conn) = ComPtr::new(raw_conn) else {
                break;
            };

            let mut adapter_guid = GUID::from_u128(0);
            // SAFETY: `conn` is a valid `INetworkConnection` pointer.
            let hr_guid = unsafe {
                let vtbl = *(conn.as_ptr().cast::<*const INetworkConnectionVtbl>());
                ((*vtbl).get_adapter_id)(conn.as_ptr(), &mut adapter_guid)
            };
            if hr_guid < 0 {
                continue;
            }

            let mut raw_cost_iface: *mut c_void = ptr::null_mut();
            // SAFETY: `conn` implements `IUnknown::QueryInterface`.
            let hr_qi = unsafe {
                let vtbl = *(conn.as_ptr().cast::<*const IUnknownVtbl>());
                ((*vtbl).query_interface)(conn.as_ptr(), &IID_INETWORK_CONNECTION_COST, &mut raw_cost_iface)
            };
            if hr_qi < 0 {
                continue;
            }
            let Some(cost_iface) = ComPtr::new(raw_cost_iface) else {
                continue;
            };

            let mut cost_flags: u32 = 0;
            // SAFETY: `cost_iface` is a valid `INetworkConnectionCost` pointer.
            let hr_cost = unsafe {
                let vtbl = *(cost_iface.as_ptr().cast::<*const INetworkConnectionCostVtbl>());
                ((*vtbl).get_cost)(cost_iface.as_ptr(), &mut cost_flags)
            };
            if hr_cost >= 0
                && let Some(metered) = classify_nlm_connection_cost(cost_flags)
            {
                let key =
                    format_guid_key(adapter_guid.data1, adapter_guid.data2, adapter_guid.data3, adapter_guid.data4);
                // If an adapter has multiple active NLM connections, treat any metered connection as metered.
                map.entry(key).and_modify(|prev| *prev |= metered).or_insert(metered);
            }
        }
        Ok(map)
    })
}
