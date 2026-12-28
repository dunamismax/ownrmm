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

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::ptr;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::defender::{
    RawDefenderPreferences, RawDefenderStatus, WscProductDecodeOutcome, decode_wsc_product_fields,
};
use ownrmm_proto::policy_report::{MAX_REPORT_REGISTERED_AV, RegisteredAntivirus};
use windows_sys::Win32::Foundation::{
    E_ACCESSDENIED, E_UNEXPECTED, REGDB_E_CLASSNOTREG, RPC_E_TOO_LATE, S_FALSE, S_OK, SysAllocString, SysFreeString,
    SysStringLen, VARIANT_FALSE, VARIANT_TRUE,
};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
};
use windows_sys::Win32::System::Ole::{
    SafeArrayCreateVector, SafeArrayDestroy, SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound,
    SafeArrayPutElement,
};
use windows_sys::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows_sys::Win32::System::Variant::{
    VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I2, VT_I4, VT_I8, VT_NULL, VT_UI1, VT_UI2, VT_UI4, VT_UI8,
    VariantClear, VariantInit,
};
use windows_sys::Win32::System::Wmi::{
    CIM_BOOLEAN, CIM_FLAG_ARRAY, CIM_SINT16, CIM_SINT32, CIM_STRING, CIM_UINT8, CIM_UINT16, CIM_UINT32,
    WBEM_E_ACCESS_DENIED, WBEM_E_INVALID_CLASS, WBEM_E_INVALID_NAMESPACE, WBEM_E_TYPE_MISMATCH, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_NONSYSTEM_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_NO_ERROR, WBEM_S_TIMEDOUT, WbemLocator,
};
use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR};

use super::handle::to_wide_null;
use crate::os::inventory_parse::select_wmi_method_object_path;

/// Default wall-clock timeout for a single WMI / COM collection batch.
pub const DEFAULT_WMI_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-call wall-clock timeout for Defender WMI operations (`DF-10`).
pub const DEFENDER_WMI_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-row enumeration wait passed to `IEnumWbemClassObject::Next` (milliseconds).
const WMI_NEXT_TIMEOUT_MS: i32 = 8_000;

/// Maximum integer elements extracted from a WMI `SAFEARRAY` (e.g. `OperationalStatus`, ASR rule actions).
const MAX_SAFEARRAY_ITEMS: usize = 256;

/// Maximum string elements extracted from a WMI `SAFEARRAY` of `BSTR` (e.g. Defender exclusions, `DF-62`).
const MAX_BSTR_SAFEARRAY_ITEMS: usize = 8_192;

/// `IID_IUnknown` (`{00000000-0000-0000-C000-000000000046}`).
pub const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);

/// `IID_IWbemLocator` (`{DC12A687-737F-11CF-884D-00AA004B2E24}`).
const IID_IWBEM_LOCATOR: GUID = GUID::from_u128(0xdc12a687_737f_11cf_884d_00aa004b2e24);

/// `CLSID_UpdateSession` (`Microsoft.Update.Session`, `{4CB43D7F-7EEE-4906-8698-60DA1C38F2FE}`).
pub const CLSID_UPDATE_SESSION: GUID = GUID::from_u128(0x4cb43d7f_7eee_4906_8698_60da1c38f2fe);

/// `CLSID_WSCProductList` (`{17072F7B-9ABE-4A74-A261-1EB76B55107A}`, `iwscapi.h`, `DF-48`, §11 item 12).
/// Instantiated exclusively via `ole32.dll`'s `CoCreateInstance`; never statically imports `wscapi.dll`.
const CLSID_WSC_PRODUCT_LIST: GUID = GUID::from_u128(0x17072f7b_9abe_4a74_a261_1eb76b55107a);
/// `IID_IWSCProductList` (`{722A338C-6E8E-4E72-AC27-1417FB0C81C2}`, `iwscapi.h`, `DF-48`, §11 item 12).
const IID_IWSC_PRODUCT_LIST: GUID = GUID::from_u128(0x722a338c_6e8e_4e72_ac27_1417fb0c81c2);
/// `WSC_SECURITY_PROVIDER_ANTIVIRUS = 4` (`DF-48`).
const WSC_SECURITY_PROVIDER_ANTIVIRUS: u32 = 4;

/// `CLSID_NetworkListManager` (`{DCB00C01-570F-4A9B-8D69-199FDBA5723B}`, `netlistmgr.h`).
pub(super) const CLSID_NETWORK_LIST_MANAGER: GUID = GUID::from_u128(0xdcb00c01_570f_4a9b_8d69_199fdba5723b);
/// `IID_INetworkListManager` (`{DCB00000-570F-4A9B-8D69-199FDBA5723B}`, `netlistmgr.h`).
pub(super) const IID_INETWORK_LIST_MANAGER: GUID = GUID::from_u128(0xdcb00000_570f_4a9b_8d69_199fdba5723b);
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
    /// Array of integer status codes (`VT_ARRAY | VT_I4/VT_UI2/VT_UI1/...`, e.g. `OperationalStatus`, ASR actions).
    U16Array(Vec<u16>),
    /// Array of strings (`VT_ARRAY | VT_BSTR`, e.g. Defender exclusions and ASR rule GUIDs).
    StringArray(Vec<String>),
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

    /// Returns string slice when `WmiValue::StringArray`.
    #[must_use]
    pub fn as_str_slice(&self) -> Option<&[String]> {
        match self {
            Self::StringArray(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns string representation for properties that may be reported as either `VT_BSTR` or an integer.
    #[must_use]
    pub fn as_string_or_int(&self) -> Option<String> {
        match self {
            Self::String(s) => Some(s.clone()),
            Self::U64(v) => Some(v.to_string()),
            Self::I64(v) => Some(v.to_string()),
            _ => None,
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

    /// Returns a string array property when present as `VT_ARRAY | VT_BSTR`.
    #[must_use]
    pub fn get_str_slice(&self, name: &str) -> Option<&[String]> {
        self.get(name).and_then(WmiValue::as_str_slice)
    }

    /// Returns a `Vec<u64>` decoded from a `U16Array` (or decimal `StringArray`) property when present (e.g.
    /// ASR rule actions).
    #[must_use]
    pub fn get_u64_vec(&self, name: &str) -> Option<Vec<u64>> {
        match self.get(name) {
            Some(WmiValue::U16Array(items)) => Some(items.iter().map(|&v| u64::from(v)).collect()),
            Some(WmiValue::StringArray(items)) => items.iter().map(|s| s.trim().parse::<u64>().ok()).collect(),
            _ => None,
        }
    }

    /// Returns a property formatted as string when present as either `VT_BSTR` or integer.
    #[must_use]
    pub fn get_string_or_int(&self, name: &str) -> Option<String> {
        self.get(name).and_then(WmiValue::as_string_or_int)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Raw COM vtable definitions (verified against Microsoft Win32 SDK / windows-rs Wmi/mod.rs)
// ---------------------------------------------------------------------------------------------------------

#[repr(C)]
pub(super) struct IUnknownVtbl {
    pub(super) query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    pub(super) add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    pub(super) release: unsafe extern "system" fn(*mut c_void) -> u32,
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
    get_object:
        unsafe extern "system" fn(*mut c_void, BSTR, i32, *mut c_void, *mut *mut c_void, *mut *mut c_void) -> HRESULT,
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
    put: unsafe extern "system" fn(*mut c_void, PCWSTR, i32, *const VARIANT, i32) -> HRESULT,
    delete: *const c_void,
    get_names: unsafe extern "system" fn(*mut c_void, PCWSTR, i32, *const VARIANT, *mut *mut SAFEARRAY) -> HRESULT,
    begin_enumeration: *const c_void,
    next: *const c_void,
    end_enumeration: *const c_void,
    get_property_qualifier_set: *const c_void,
    clone: *const c_void,
    get_object_text: *const c_void,
    spawn_derived_class: *const c_void,
    spawn_instance: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT,
    compare_to: *const c_void,
    get_property_origin: *const c_void,
    inherits_from: *const c_void,
    get_method: unsafe extern "system" fn(*mut c_void, PCWSTR, i32, *mut *mut c_void, *mut *mut c_void) -> HRESULT,
}

// ---------------------------------------------------------------------------------------------------------
// RAII COM guards
// ---------------------------------------------------------------------------------------------------------

pub(super) struct ComApartmentGuard;

impl ComApartmentGuard {
    pub(super) fn init_mta() -> Result<Self, WmiError> {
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

pub(super) struct ComPtr(*mut c_void);

impl ComPtr {
    pub(super) fn new(raw: *mut c_void) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    pub(super) fn as_ptr(&self) -> *mut c_void {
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

    fn from_raw(raw: BSTR) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    fn raw(&self) -> BSTR {
        self.0
    }

    fn into_raw(mut self) -> BSTR {
        let raw = self.0;
        self.0 = ptr::null_mut();
        raw
    }

    fn to_rust_string(&self) -> String {
        // SAFETY: `self.0` is a valid non-null `BSTR` owned by `self`.
        unsafe {
            let len = SysStringLen(self.0) as usize;
            let slice = std::slice::from_raw_parts(self.0, len);
            String::from_utf16_lossy(slice)
        }
    }
}

struct OwnedSafeArray(*mut SAFEARRAY);

impl OwnedSafeArray {
    fn from_raw(raw: *mut SAFEARRAY) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    fn as_ptr(&self) -> *const SAFEARRAY {
        self.0
    }

    fn into_raw(mut self) -> *mut SAFEARRAY {
        let raw = self.0;
        self.0 = ptr::null_mut();
        raw
    }
}

impl Drop for OwnedSafeArray {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an exclusively owned `SAFEARRAY` allocated by WMI `GetNames`.
            unsafe {
                let _ = SafeArrayDestroy(self.0);
            }
            self.0 = ptr::null_mut();
        }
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

/// A VARIANT that clears itself. Transparent, so that a slice of these is an array of VARIANTs.
#[repr(transparent)]
pub(super) struct OwnedVariant(VARIANT);

impl OwnedVariant {
    pub(super) fn new() -> Self {
        // SAFETY: `VARIANT` is a C union zero-initialized via `VariantInit`.
        let mut v: VARIANT = unsafe { std::mem::zeroed() };
        unsafe {
            VariantInit(&mut v);
        }
        Self(v)
    }

    pub(super) fn as_mut_ptr(&mut self) -> *mut VARIANT {
        &mut self.0
    }

    pub(super) fn as_ptr(&self) -> *const VARIANT {
        &self.0
    }

    pub(super) fn from_bool(val: bool) -> Self {
        let mut owned = Self::new();
        owned.0.Anonymous.Anonymous.vt = VT_BOOL;
        owned.0.Anonymous.Anonymous.Anonymous.boolVal = if val { VARIANT_TRUE } else { VARIANT_FALSE };
        owned
    }

    fn from_u8(val: u8) -> Self {
        let mut owned = Self::new();
        owned.0.Anonymous.Anonymous.vt = VT_UI1;
        owned.0.Anonymous.Anonymous.Anonymous.bVal = val;
        owned
    }

    fn from_i16(val: i16) -> Self {
        let mut owned = Self::new();
        owned.0.Anonymous.Anonymous.vt = VT_I2;
        owned.0.Anonymous.Anonymous.Anonymous.iVal = val;
        owned
    }

    pub(super) fn from_i32(val: i32) -> Self {
        let mut owned = Self::new();
        owned.0.Anonymous.Anonymous.vt = VT_I4;
        owned.0.Anonymous.Anonymous.Anonymous.lVal = val;
        owned
    }

    pub(super) fn from_string(val: &str) -> Result<Self, WmiError> {
        let bstr = OwnedBstr::from_str(val)?;
        let mut owned = Self::new();
        owned.0.Anonymous.Anonymous.vt = VT_BSTR;
        owned.0.Anonymous.Anonymous.Anonymous.bstrVal = bstr.into_raw();
        Ok(owned)
    }

    fn from_string_array(items: &[String]) -> Result<Self, WmiError> {
        let len = u32::try_from(items.len()).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
        // SAFETY: allocates a 1-D zero-based `SAFEARRAY` of `VT_BSTR`; wrapped immediately in `OwnedSafeArray`.
        let raw_psa = unsafe { SafeArrayCreateVector(VT_BSTR, 0, len) };
        let psa = OwnedSafeArray::from_raw(raw_psa).ok_or(WmiError::Unavailable(0))?;
        for (i, item) in items.iter().enumerate() {
            let bstr = OwnedBstr::from_str(item)?;
            let idx = i32::try_from(i).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
            // SAFETY: for `VT_BSTR`, `SafeArrayPutElement` takes the `BSTR` pointer directly (NOT `&bstr`) and
            // copies its contents; `bstr` frees its own copy on drop.
            let hr = unsafe { SafeArrayPutElement(psa.as_ptr(), &idx, bstr.raw().cast::<c_void>()) };
            if hr < 0 {
                return Err(WmiError::from_hresult(hr));
            }
        }
        let mut owned = Self::new();
        owned.0.Anonymous.Anonymous.vt = VT_ARRAY | VT_BSTR;
        owned.0.Anonymous.Anonymous.Anonymous.parray = psa.into_raw();
        Ok(owned)
    }

    fn from_u8_array(items: &[u8]) -> Result<Self, WmiError> {
        let len = u32::try_from(items.len()).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
        // SAFETY: allocates a 1-D zero-based `SAFEARRAY` of `VT_UI1`; wrapped immediately in `OwnedSafeArray`.
        let raw_psa = unsafe { SafeArrayCreateVector(VT_UI1, 0, len) };
        let psa = OwnedSafeArray::from_raw(raw_psa).ok_or(WmiError::Unavailable(0))?;
        for (i, &val) in items.iter().enumerate() {
            let idx = i32::try_from(i).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
            // SAFETY: for scalar value types (`VT_UI1`), `SafeArrayPutElement` copies from a pointer to the value.
            let hr = unsafe { SafeArrayPutElement(psa.as_ptr(), &idx, ptr::addr_of!(val).cast::<c_void>()) };
            if hr < 0 {
                return Err(WmiError::from_hresult(hr));
            }
        }
        let mut owned = Self::new();
        owned.0.Anonymous.Anonymous.vt = VT_ARRAY | VT_UI1;
        owned.0.Anonymous.Anonymous.Anonymous.parray = psa.into_raw();
        Ok(owned)
    }

    fn from_i16_array(items: &[i16]) -> Result<Self, WmiError> {
        let len = u32::try_from(items.len()).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
        // SAFETY: allocates a 1-D zero-based `SAFEARRAY` of `VT_I2`; wrapped immediately in `OwnedSafeArray`.
        let raw_psa = unsafe { SafeArrayCreateVector(VT_I2, 0, len) };
        let psa = OwnedSafeArray::from_raw(raw_psa).ok_or(WmiError::Unavailable(0))?;
        for (i, &val) in items.iter().enumerate() {
            let idx = i32::try_from(i).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
            // SAFETY: for `VT_I2`, `SafeArrayPutElement` copies from a pointer to the `i16` value.
            let hr = unsafe { SafeArrayPutElement(psa.as_ptr(), &idx, ptr::addr_of!(val).cast::<c_void>()) };
            if hr < 0 {
                return Err(WmiError::from_hresult(hr));
            }
        }
        let mut owned = Self::new();
        owned.0.Anonymous.Anonymous.vt = VT_ARRAY | VT_I2;
        owned.0.Anonymous.Anonymous.Anonymous.parray = psa.into_raw();
        Ok(owned)
    }

    fn from_i32_array(items: &[i32]) -> Result<Self, WmiError> {
        let len = u32::try_from(items.len()).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
        // SAFETY: allocates a 1-D zero-based `SAFEARRAY` of `VT_I4`; wrapped immediately in `OwnedSafeArray`.
        let raw_psa = unsafe { SafeArrayCreateVector(VT_I4, 0, len) };
        let psa = OwnedSafeArray::from_raw(raw_psa).ok_or(WmiError::Unavailable(0))?;
        for (i, &val) in items.iter().enumerate() {
            let idx = i32::try_from(i).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
            // SAFETY: for `VT_I4`, `SafeArrayPutElement` copies from a pointer to the `i32` value.
            let hr = unsafe { SafeArrayPutElement(psa.as_ptr(), &idx, ptr::addr_of!(val).cast::<c_void>()) };
            if hr < 0 {
                return Err(WmiError::from_hresult(hr));
            }
        }
        let mut owned = Self::new();
        owned.0.Anonymous.Anonymous.vt = VT_ARRAY | VT_I4;
        owned.0.Anonymous.Anonymous.Anonymous.parray = psa.into_raw();
        Ok(owned)
    }

    pub(super) fn extract(&self) -> WmiValue {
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
                    if elem_vt == VT_BSTR {
                        return WmiValue::StringArray(extract_safearray_bstr(psa, MAX_BSTR_SAFEARRAY_ITEMS));
                    }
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

unsafe fn extract_safearray_bstr(psa: *const SAFEARRAY, max_items: usize) -> Vec<String> {
    let mut lbound: i32 = 0;
    let mut ubound: i32 = -1;
    // SAFETY: `psa` is a non-null 1-D `SAFEARRAY` of `VT_BSTR`.
    if unsafe { SafeArrayGetLBound(psa, 1, &mut lbound) } < 0 {
        return Vec::new();
    }
    if unsafe { SafeArrayGetUBound(psa, 1, &mut ubound) } < 0 || ubound < lbound {
        return Vec::new();
    }
    let count = (i64::from(ubound) - i64::from(lbound) + 1).min(max_items as i64);
    let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for offset in 0..count {
        let idx = lbound.saturating_add(i32::try_from(offset).unwrap_or(0));
        let mut raw_bstr: BSTR = ptr::null_mut();
        // SAFETY: `SafeArrayGetElement` allocates a copy of the `BSTR` element; wrapping it in `OwnedBstr`
        // ensures deterministic `SysFreeString` release on drop. Preserve exact positional alignment: a NULL
        // BSTR represents `""` in COM, while a failed element read aborts extraction rather than shifting indices.
        if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(raw_bstr).cast::<c_void>()) } < 0 {
            return Vec::new();
        }
        match OwnedBstr::from_raw(raw_bstr) {
            Some(owned) => out.push(owned.to_rust_string()),
            None => out.push(String::new()),
        }
    }
    out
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
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } < 0 {
                    return Vec::new();
                }
                match u16::try_from(val) {
                    Ok(u) => out.push(u),
                    Err(_) => return Vec::new(),
                }
            }
            VT_UI4 => {
                let mut val: u32 = 0;
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } < 0 {
                    return Vec::new();
                }
                match u16::try_from(val) {
                    Ok(u) => out.push(u),
                    Err(_) => return Vec::new(),
                }
            }
            VT_I2 => {
                let mut val: i16 = 0;
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } < 0 {
                    return Vec::new();
                }
                match u16::try_from(val) {
                    Ok(u) => out.push(u),
                    Err(_) => return Vec::new(),
                }
            }
            VT_UI2 => {
                let mut val: u16 = 0;
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } < 0 {
                    return Vec::new();
                }
                out.push(val);
            }
            VT_UI1 => {
                let mut val: u8 = 0;
                if unsafe { SafeArrayGetElement(psa, &idx, ptr::addr_of_mut!(val).cast::<c_void>()) } < 0 {
                    return Vec::new();
                }
                out.push(u16::from(val));
            }
            _ => return Vec::new(),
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
        Self::connect_with_authn_level(namespace, RPC_C_AUTHN_LEVEL_CALL)
    }

    /// Connects with `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` (`6`), required by `root\Microsoft\Windows\Defender`
    /// (`P2.2a` §11 item 2: `RPC_C_AUTHN_LEVEL_CALL` fails with `0x80041003` `WBEM_E_ACCESS_DENIED`).
    fn connect_private(namespace: &str) -> Result<Self, WmiError> {
        Self::connect_with_authn_level(namespace, RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
    }

    fn connect_with_authn_level(namespace: &str, authn_level: u32) -> Result<Self, WmiError> {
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

        // Set authentication and impersonation level on the `IWbemServices` proxy so local WMI providers
        // honor caller rights and encrypted Defender namespace policy.
        // SAFETY: `svc` is a valid COM proxy returned by `ConnectServer`.
        let blanket_hr = unsafe {
            CoSetProxyBlanket(
                svc.as_ptr(),
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                ptr::null(),
                authn_level,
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

    /// Retrieves a CIM class definition or object by path via `IWbemServices::GetObject` (`DF-7`, `DF-11`).
    fn get_object(&self, object_path: &str) -> Result<ComPtr, WmiError> {
        let path_bstr = OwnedBstr::from_str(object_path)?;
        let mut raw_obj: *mut c_void = ptr::null_mut();
        // SAFETY: `self.ptr` is a valid `IWbemServices`; `get_object` is slot 6.
        let hr = unsafe {
            let vtbl = *(self.ptr.as_ptr() as *const *const IWbemServicesVtbl);
            ((*vtbl).get_object)(self.ptr.as_ptr(), path_bstr.raw(), 0, ptr::null_mut(), &mut raw_obj, ptr::null_mut())
        };
        if hr < 0 {
            return Err(WmiError::from_hresult(hr));
        }
        ComPtr::new(raw_obj).ok_or(WmiError::Unavailable(hr))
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

// ---------------------------------------------------------------------------------------------------------
// Microsoft Defender WMI (`root\Microsoft\Windows\Defender`, `P2.2b`, `DF-5` to `DF-15`, §11 items 1, 2, 5)
// ---------------------------------------------------------------------------------------------------------

/// Defender WMI namespace (`DF-5`, `DF-11`).
const DEFENDER_WMI_NAMESPACE: &str = r"root\Microsoft\Windows\Defender";

/// Properties read from `MSFT_MpComputerStatus` (`DF-12` to `DF-15`, `DF-57`, §3).
const DEFENDER_STATUS_PROPS: &[&str] = &[
    "AMServiceEnabled",
    "AntivirusEnabled",
    "AMRunningMode",
    "RealTimeProtectionEnabled",
    "IsTamperProtected",
    "TamperProtectionSource",
    "AntivirusSignatureLastUpdated",
    "AntivirusSignatureAge",
    "AntivirusSignatureVersion",
    "AMProductVersion",
    "AMEngineVersion",
    "AMServiceVersion",
    "ControlledConfigurationState",
];

/// Properties read from `MSFT_MpPreference` (`DF-5` to `DF-7`, §4–§6).
const DEFENDER_PREFERENCE_PROPS: &[&str] = &[
    "DisableRealtimeMonitoring",
    "DisableBehaviorMonitoring",
    "DisableIOAVProtection",
    "DisableScriptScanning",
    "EnableNetworkProtection",
    "AllowNetworkProtectionOnWinServer",
    "PUAProtection",
    "MAPSReporting",
    "DisableBlockAtFirstSeen",
    "SubmitSamplesConsent",
    "CloudBlockLevel",
    "CloudExtendedTimeout",
    "AttackSurfaceReductionRules_Ids",
    "AttackSurfaceReductionRules_Actions",
    "AttackSurfaceReductionOnlyExclusions",
    "ExclusionPath",
    "ExclusionExtension",
    "ExclusionProcess",
    "ExclusionIpAddress",
    "AttackSurfaceReductionRules_RuleSpecificExclusions_Id",
    "AttackSurfaceReductionRules_RuleSpecificExclusions",
];

fn read_class_non_system_names(obj: &ComPtr) -> Result<Vec<String>, WmiError> {
    let mut psa: *mut SAFEARRAY = ptr::null_mut();
    // SAFETY: `obj` is a valid `IWbemClassObject`; `get_names` is slot 7; `psa` receives an owned `SAFEARRAY`
    // of `BSTR` freed by `OwnedSafeArray::drop`.
    let hr = unsafe {
        let vtbl = *(obj.as_ptr() as *const *const IWbemClassObjectVtbl);
        ((*vtbl).get_names)(obj.as_ptr(), ptr::null(), WBEM_FLAG_NONSYSTEM_ONLY, ptr::null(), &mut psa)
    };
    if hr < 0 {
        return Err(WmiError::from_hresult(hr));
    }
    let Some(owned) = OwnedSafeArray::from_raw(psa) else {
        return Ok(Vec::new());
    };
    // SAFETY: `owned` holds a valid 1-D `SAFEARRAY` of `VT_BSTR` returned by WMI `GetNames`.
    Ok(unsafe { extract_safearray_bstr(owned.as_ptr(), 1_024) })
}

fn read_class_method_in_param_names(class_obj: &ComPtr, method_name: &str) -> Result<Vec<String>, WmiError> {
    let wide = to_wide_null(method_name).map_err(|_| WmiError::Unavailable(0))?;
    let mut raw_in: *mut c_void = ptr::null_mut();
    // SAFETY: `class_obj` is a CIM class definition (`IWbemClassObject`); `get_method` is slot 19.
    let hr = unsafe {
        let vtbl = *(class_obj.as_ptr() as *const *const IWbemClassObjectVtbl);
        ((*vtbl).get_method)(class_obj.as_ptr(), wide.as_ptr(), 0, &mut raw_in, ptr::null_mut())
    };
    if hr < 0 {
        return Err(WmiError::from_hresult(hr));
    }
    let Some(in_sig) = ComPtr::new(raw_in) else {
        return Ok(Vec::new());
    };
    read_class_non_system_names(&in_sig)
}

fn introspect_mp_preference_parameters(pref_class: &ComPtr) -> BTreeSet<String> {
    const PER_RULE_ID: &str = "AttackSurfaceReductionRules_RuleSpecificExclusions_Id";
    const PER_RULE_EXCL: &str = "AttackSurfaceReductionRules_RuleSpecificExclusions";

    let props: BTreeSet<String> = read_class_non_system_names(pref_class).unwrap_or_default().into_iter().collect();
    let set_in: BTreeSet<String> =
        read_class_method_in_param_names(pref_class, "Set").unwrap_or_default().into_iter().collect();
    let add_in: BTreeSet<String> =
        read_class_method_in_param_names(pref_class, "Add").unwrap_or_default().into_iter().collect();
    let remove_in: BTreeSet<String> =
        read_class_method_in_param_names(pref_class, "Remove").unwrap_or_default().into_iter().collect();

    let mut params = BTreeSet::new();
    params.extend(props.iter().cloned());
    params.extend(set_in);
    params.extend(add_in.iter().cloned());
    params.extend(remove_in.iter().cloned());

    // `DF-7`, `Q-105`, §11 item 8: advertise per-rule ASR exclusions ONLY when class properties AND BOTH
    // `MSFT_MpPreference.Add` and `MSFT_MpPreference.Remove` expose both parameters.
    let per_rule_fully_supported = props.contains(PER_RULE_ID)
        && props.contains(PER_RULE_EXCL)
        && add_in.contains(PER_RULE_ID)
        && add_in.contains(PER_RULE_EXCL)
        && remove_in.contains(PER_RULE_ID)
        && remove_in.contains(PER_RULE_EXCL);
    if !per_rule_fully_supported {
        params.remove(PER_RULE_ID);
        params.remove(PER_RULE_EXCL);
    }

    params
}

/// Probes `defender_modern` availability strictly via namespace + class-definition `GetObject` lookups
/// (`MSFT_MpComputerStatus` and `MSFT_MpPreference`), never enumerating `MSFT_MpPreference` instances so a
/// stopped/disabled `WinDefend` service still reports `defender_modern: true` (`DF-11`, §11 item 5).
pub fn probe_defender_modern_schema(timeout: Duration) -> Result<bool, WmiError> {
    run_on_com_thread(timeout, || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        let _status_class = svc.get_object("MSFT_MpComputerStatus")?;
        let _pref_class = svc.get_object("MSFT_MpPreference")?;
        Ok(true)
    })
}

/// Raw read-only Defender WMI observation bundle returned by [`query_defender_wmi_readonly`] (`P2.2b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawDefenderWmiBundle {
    /// Whether `root\Microsoft\Windows\Defender` and both class definitions exist (`DF-11`).
    pub defender_modern_available: bool,
    /// Diagnostic detail when `defender_modern_available == false`.
    pub defender_modern_detail: Option<String>,
    /// Discovered `MSFT_MpPreference` schema property and method `[in]` parameter names (`DF-7`).
    pub available_wmi_parameters: Option<BTreeSet<String>>,
    /// Decoded `MSFT_MpComputerStatus` row, or error detail.
    pub status: Result<RawDefenderStatus, String>,
    /// Decoded `MSFT_MpPreference` row, or error detail (`0x800106ba` expected when `WinDefend` is off).
    pub preferences: Result<RawDefenderPreferences, String>,
}

/// Performs a strictly read-only Defender WMI observation on a dedicated COM MTA thread with a bounded
/// wall-clock timeout and `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` (`DF-5`, `DF-7`, `DF-10`, `DF-11`, §11 items 1, 2, 5).
///
/// Uses `SELECT *` with an explicit property allowlist in `read_object_props` so older Defender platforms
/// lacking optional properties (e.g. `AMRunningMode` on inbox `4.18.1807.18075` or
/// `ControlledConfigurationState`) never fail the query with `WBEM_E_INVALID_QUERY`.
#[must_use]
pub fn query_defender_wmi_readonly(timeout: Duration) -> RawDefenderWmiBundle {
    match run_on_com_thread(timeout, || {
        let svc = match WmiServices::connect_private(DEFENDER_WMI_NAMESPACE) {
            Ok(s) => s,
            Err(err) => {
                let detail = err.detail("Defender WMI");
                return Ok(RawDefenderWmiBundle {
                    defender_modern_available: false,
                    defender_modern_detail: Some(detail.clone()),
                    available_wmi_parameters: None,
                    status: Err(detail.clone()),
                    preferences: Err(detail),
                });
            }
        };

        // `DF-11`, §11 item 5: check class definitions via `GetObject` (never instance enumeration).
        if let Err(err) = svc.get_object("MSFT_MpComputerStatus") {
            let detail = err.detail("MSFT_MpComputerStatus class");
            return Ok(RawDefenderWmiBundle {
                defender_modern_available: false,
                defender_modern_detail: Some(detail.clone()),
                available_wmi_parameters: None,
                status: Err(detail.clone()),
                preferences: Err(detail),
            });
        }
        let pref_class = match svc.get_object("MSFT_MpPreference") {
            Ok(c) => c,
            Err(err) => {
                let detail = err.detail("MSFT_MpPreference class");
                return Ok(RawDefenderWmiBundle {
                    defender_modern_available: false,
                    defender_modern_detail: Some(detail.clone()),
                    available_wmi_parameters: None,
                    status: Err(detail.clone()),
                    preferences: Err(detail),
                });
            }
        };

        let available_wmi_parameters = Some(introspect_mp_preference_parameters(&pref_class));
        let status = query_defender_status_on_svc(&svc);
        // `DF-11`, `DF-64`, §11 item 5: when `WinDefend` is stopped/disabled (`AMServiceEnabled == false`
        // or `AMRunningMode == "Not running"`), `MSFT_MpPreference` instance enumeration fails with
        // `0x800106ba` (`WBEM_E_FAILED`). Skip enumerating instances while keeping `defender_modern_available = true`.
        let defender_stopped = status.as_ref().is_ok_and(|st| {
            st.am_service_enabled == Some(false)
                || st.am_running_mode.as_deref().is_some_and(|m| m.trim() == "Not running")
        });
        let preferences = if defender_stopped {
            Err("MSFT_MpPreference skipped: Defender service not running".to_owned())
        } else {
            query_defender_preferences_on_svc(&svc)
        };

        Ok(RawDefenderWmiBundle {
            defender_modern_available: true,
            defender_modern_detail: None,
            available_wmi_parameters,
            status,
            preferences,
        })
    }) {
        Ok(bundle) => bundle,
        Err(err) => {
            let detail = err.detail("Defender WMI");
            RawDefenderWmiBundle {
                defender_modern_available: false,
                defender_modern_detail: Some(detail.clone()),
                available_wmi_parameters: None,
                status: Err(detail.clone()),
                preferences: Err(detail),
            }
        }
    }
}

fn query_defender_status_on_svc(svc: &WmiServices) -> Result<RawDefenderStatus, String> {
    match svc.exec_query("SELECT * FROM MSFT_MpComputerStatus", DEFENDER_STATUS_PROPS, 1) {
        Ok(rows) => match rows.first() {
            Some(row) => Ok(RawDefenderStatus {
                am_service_enabled: row.get_bool("AMServiceEnabled"),
                antivirus_enabled: row.get_bool("AntivirusEnabled"),
                am_running_mode: row.get_str("AMRunningMode").map(str::to_owned),
                realtime_protection_enabled: row.get_bool("RealTimeProtectionEnabled"),
                is_tamper_protected: row.get_bool("IsTamperProtected"),
                tamper_protection_source: row.get_str("TamperProtectionSource").map(str::to_owned),
                signature_last_updated_raw: row.get_str("AntivirusSignatureLastUpdated").map(str::to_owned),
                signature_age_days: row.get_u32("AntivirusSignatureAge"),
                signature_version: row.get_str("AntivirusSignatureVersion").map(str::to_owned),
                product_version: row.get_str("AMProductVersion").map(str::to_owned),
                engine_version: row.get_str("AMEngineVersion").map(str::to_owned),
                service_version: row.get_str("AMServiceVersion").map(str::to_owned),
                controlled_configuration_state: row.get_string_or_int("ControlledConfigurationState"),
            }),
            None => Err("MSFT_MpComputerStatus: no instance returned".to_owned()),
        },
        Err(err) => Err(err.detail("MSFT_MpComputerStatus")),
    }
}

fn query_defender_preferences_on_svc(svc: &WmiServices) -> Result<RawDefenderPreferences, String> {
    match svc.exec_query("SELECT * FROM MSFT_MpPreference", DEFENDER_PREFERENCE_PROPS, 1) {
        Ok(rows) => match rows.first() {
            Some(row) => Ok(RawDefenderPreferences {
                disable_realtime_monitoring: row.get_bool("DisableRealtimeMonitoring"),
                disable_behavior_monitoring: row.get_bool("DisableBehaviorMonitoring"),
                disable_ioav_protection: row.get_bool("DisableIOAVProtection"),
                disable_script_scanning: row.get_bool("DisableScriptScanning"),
                enable_network_protection: row.get_u64("EnableNetworkProtection"),
                allow_network_protection_on_win_server: row.get_bool("AllowNetworkProtectionOnWinServer"),
                pua_protection: row.get_u64("PUAProtection"),
                maps_reporting: row.get_u64("MAPSReporting"),
                disable_block_at_first_seen: row.get_bool("DisableBlockAtFirstSeen"),
                submit_samples_consent: row.get_u64("SubmitSamplesConsent"),
                cloud_block_level: row.get_u64("CloudBlockLevel"),
                cloud_extended_timeout_s: row.get_u64("CloudExtendedTimeout"),
                asr_rule_ids: row.get_str_slice("AttackSurfaceReductionRules_Ids").map(<[String]>::to_vec),
                asr_rule_actions: row.get_u64_vec("AttackSurfaceReductionRules_Actions"),
                asr_exclusions: row.get_str_slice("AttackSurfaceReductionOnlyExclusions").map(<[String]>::to_vec),
                exclusion_paths: row.get_str_slice("ExclusionPath").map(<[String]>::to_vec),
                exclusion_extensions: row.get_str_slice("ExclusionExtension").map(<[String]>::to_vec),
                exclusion_processes: row.get_str_slice("ExclusionProcess").map(<[String]>::to_vec),
                exclusion_ip_addresses: row.get_str_slice("ExclusionIpAddress").map(<[String]>::to_vec),
                asr_rule_exclusion_ids: row
                    .get_str_slice("AttackSurfaceReductionRules_RuleSpecificExclusions_Id")
                    .map(<[String]>::to_vec),
                asr_rule_exclusions: row
                    .get_str_slice("AttackSurfaceReductionRules_RuleSpecificExclusions")
                    .map(<[String]>::to_vec),
            }),
            None => Err("MSFT_MpPreference: no instance returned".to_owned()),
        },
        Err(err) => Err(err.detail("MSFT_MpPreference")),
    }
}

/// Re-reads `MSFT_MpComputerStatus` alone under `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` with a bounded timeout
/// (`DF-10`, `DF-39` check 4, `DF-51`).
pub fn query_defender_status_only(timeout: Duration) -> Result<RawDefenderStatus, String> {
    match run_on_com_thread(timeout, || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        Ok(query_defender_status_on_svc(&svc))
    }) {
        Ok(inner) => inner,
        Err(err) => Err(err.detail("MSFT_MpComputerStatus")),
    }
}

/// Re-reads `MSFT_MpPreference` alone under `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` with a bounded timeout for
/// mandatory post-write read-back (`DF-10`, `DF-38`).
pub fn query_defender_preferences_only(timeout: Duration) -> Result<RawDefenderPreferences, String> {
    match run_on_com_thread(timeout, || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        Ok(query_defender_preferences_on_svc(&svc))
    }) {
        Ok(inner) => inner,
        Err(err) => Err(err.detail("MSFT_MpPreference")),
    }
}

/// Typed scalar parameter input for `MSFT_MpPreference.Set` (`P2.2c`, `DF-5`, §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmiScalarInput {
    /// CIM `boolean` (`VT_BOOL`).
    Bool(bool),
    /// CIM unsigned integer (`uint8`, `uint16`, or `uint32`; coerced to exact schema `CIMTYPE`).
    U32(u32),
}

fn get_method_in_signature(class_obj: &ComPtr, method_name: &str) -> Result<ComPtr, WmiError> {
    let wide = to_wide_null(method_name).map_err(|_| WmiError::Unavailable(0))?;
    let mut raw_in: *mut c_void = ptr::null_mut();
    // SAFETY: `class_obj` is a valid CIM class definition (`IWbemClassObject`); `get_method` is slot 19.
    let hr = unsafe {
        let vtbl = *(class_obj.as_ptr() as *const *const IWbemClassObjectVtbl);
        ((*vtbl).get_method)(class_obj.as_ptr(), wide.as_ptr(), 0, &mut raw_in, ptr::null_mut())
    };
    if hr < 0 {
        return Err(WmiError::from_hresult(hr));
    }
    ComPtr::new(raw_in).ok_or(WmiError::Unavailable(hr))
}

fn spawn_wmi_instance(class_obj: &ComPtr) -> Result<ComPtr, WmiError> {
    let mut raw_inst: *mut c_void = ptr::null_mut();
    // SAFETY: `class_obj` is a valid `IWbemClassObject`; `spawn_instance` is slot 15.
    let hr = unsafe {
        let vtbl = *(class_obj.as_ptr() as *const *const IWbemClassObjectVtbl);
        ((*vtbl).spawn_instance)(class_obj.as_ptr(), 0, &mut raw_inst)
    };
    if hr < 0 {
        return Err(WmiError::from_hresult(hr));
    }
    ComPtr::new(raw_inst).ok_or(WmiError::Unavailable(hr))
}

fn query_property_cim_type(obj: &ComPtr, prop_name: &str) -> Result<i32, WmiError> {
    let wide = to_wide_null(prop_name).map_err(|_| WmiError::Unavailable(0))?;
    let mut var = OwnedVariant::new();
    let mut cim_type: i32 = 0;
    // SAFETY: `obj` is a valid `IWbemClassObject`; `get` is slot 4; `var` is initialized by `VariantInit` and
    // cleared on drop.
    let hr = unsafe {
        let vtbl = *(obj.as_ptr() as *const *const IWbemClassObjectVtbl);
        ((*vtbl).get)(obj.as_ptr(), wide.as_ptr(), 0, var.as_mut_ptr(), &mut cim_type, ptr::null_mut())
    };
    if hr < 0 {
        return Err(WmiError::from_hresult(hr));
    }
    Ok(cim_type)
}

fn put_wmi_property(obj: &ComPtr, prop_name: &str, val: &OwnedVariant) -> Result<(), WmiError> {
    let wide = to_wide_null(prop_name).map_err(|_| WmiError::Unavailable(0))?;
    // SAFETY: `obj` is a valid spawned `IWbemClassObject`; `put` is slot 5; `val` is a valid `VARIANT`.
    let hr = unsafe {
        let vtbl = *(obj.as_ptr() as *const *const IWbemClassObjectVtbl);
        ((*vtbl).put)(obj.as_ptr(), wide.as_ptr(), 0, val.as_ptr(), 0)
    };
    if hr < 0 {
        return Err(WmiError::from_hresult(hr));
    }
    Ok(())
}

fn encode_scalar_for_cim_type(input: WmiScalarInput, cim_type: i32) -> Result<OwnedVariant, WmiError> {
    match (input, cim_type) {
        (WmiScalarInput::Bool(b), t) if t == CIM_BOOLEAN => Ok(OwnedVariant::from_bool(b)),
        (WmiScalarInput::U32(v), t) if t == CIM_UINT8 => {
            let byte = u8::try_from(v).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
            Ok(OwnedVariant::from_u8(byte))
        }
        (WmiScalarInput::U32(v), t) if t == CIM_SINT16 => {
            let signed = i16::try_from(v).map_err(|_| WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))?;
            Ok(OwnedVariant::from_i16(signed))
        }
        (WmiScalarInput::U32(v), t) if t == CIM_UINT16 || t == CIM_UINT32 || t == CIM_SINT32 => {
            // WMI COM Automation expects `VT_I4` for CIM `uint16`, `uint32`, and `sint32`.
            Ok(OwnedVariant::from_i32(v as i32))
        }
        _ => Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH)),
    }
}

/// Invokes static `MSFT_MpPreference.Set` on a dedicated COM MTA thread with `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`
/// and a bounded wall-clock timeout (`P2.2c`, `DF-5`, `DF-10`, §11 items 1–2).
///
/// Inspects each parameter's exact `CIMTYPE` on the `Set` input signature before encoding its `VARIANT` so
/// `Put` matches Defender's schema across every supported Windows version. Returns `Ok(())` when `ExecMethod`
/// returns `S_OK` with `ppOutParams == NULL` or `ReturnValue == 0`; callers MUST perform `DF-38` read-back.
pub fn exec_defender_preference_set(params: &[(&str, WmiScalarInput)], timeout: Duration) -> Result<(), WmiError> {
    if params.is_empty() {
        return Ok(());
    }
    let owned_params: Vec<(String, WmiScalarInput)> =
        params.iter().map(|&(name, val)| (name.to_owned(), val)).collect();

    run_on_com_thread(timeout, move || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        let pref_class = svc.get_object("MSFT_MpPreference")?;
        let in_sig = get_method_in_signature(&pref_class, "Set")?;
        let in_params = spawn_wmi_instance(&in_sig)?;

        for (name, input) in &owned_params {
            let cim_type = query_property_cim_type(&in_sig, name)?;
            let var = encode_scalar_for_cim_type(*input, cim_type)?;
            put_wmi_property(&in_params, name, &var)?;
        }

        let path_bstr = OwnedBstr::from_str("MSFT_MpPreference")?;
        let method_bstr = OwnedBstr::from_str("Set")?;
        let mut raw_out: *mut c_void = ptr::null_mut();

        // SAFETY: `svc.ptr` is a valid `IWbemServices` proxy with `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`,
        // `in_params` is a valid spawned `Set` input parameter instance, and `exec_method` is at its SDK slot.
        let hr = unsafe {
            let vtbl = *(svc.ptr.as_ptr() as *const *const IWbemServicesVtbl);
            ((*vtbl).exec_method)(
                svc.ptr.as_ptr(),
                path_bstr.raw(),
                method_bstr.raw(),
                0,
                ptr::null_mut(),
                in_params.as_ptr(),
                &mut raw_out,
                ptr::null_mut(),
            )
        };
        if hr < 0 {
            return Err(WmiError::from_hresult(hr));
        }
        if let Some(out_obj) = ComPtr::new(raw_out) {
            let row = read_object_props(&out_obj, &["ReturnValue"]);
            if let Some(code) = row.get_u32("ReturnValue")
                && code != 0
            {
                return Err(WmiError::Unavailable(code as i32));
            }
        }
        Ok(())
    })
}

fn encode_string_array_for_cim_type(items: &[String], cim_type: i32) -> Result<OwnedVariant, WmiError> {
    if cim_type == (CIM_STRING | CIM_FLAG_ARRAY) {
        OwnedVariant::from_string_array(items)
    } else {
        Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))
    }
}

fn encode_string_or_array_for_cim_type(value: &str, cim_type: i32) -> Result<OwnedVariant, WmiError> {
    if cim_type == CIM_STRING {
        OwnedVariant::from_string(value)
    } else if cim_type == (CIM_STRING | CIM_FLAG_ARRAY) {
        OwnedVariant::from_string_array(&[value.to_owned()])
    } else {
        Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))
    }
}

fn exec_mp_preference_method(svc: &WmiServices, method_name: &str, in_params: &ComPtr) -> Result<(), WmiError> {
    let path_bstr = OwnedBstr::from_str("MSFT_MpPreference")?;
    let method_bstr = OwnedBstr::from_str(method_name)?;
    let mut raw_out: *mut c_void = ptr::null_mut();

    // SAFETY: `svc.ptr` is a valid `IWbemServices` proxy with `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`,
    // `in_params` is a valid spawned input parameter instance for `method_name`, and `exec_method` is at its SDK slot.
    let hr = unsafe {
        let vtbl = *(svc.ptr.as_ptr() as *const *const IWbemServicesVtbl);
        ((*vtbl).exec_method)(
            svc.ptr.as_ptr(),
            path_bstr.raw(),
            method_bstr.raw(),
            0,
            ptr::null_mut(),
            in_params.as_ptr(),
            &mut raw_out,
            ptr::null_mut(),
        )
    };
    if hr < 0 {
        return Err(WmiError::from_hresult(hr));
    }
    if let Some(out_obj) = ComPtr::new(raw_out) {
        let row = read_object_props(&out_obj, &["ReturnValue"]);
        if let Some(code) = row.get_u32("ReturnValue")
            && code != 0
        {
            return Err(WmiError::Unavailable(code as i32));
        }
    }
    Ok(())
}

fn encode_u8_array_for_cim_type(items: &[u8], cim_type: i32) -> Result<OwnedVariant, WmiError> {
    if cim_type == (CIM_UINT8 | CIM_FLAG_ARRAY) {
        OwnedVariant::from_u8_array(items)
    } else if cim_type == (CIM_STRING | CIM_FLAG_ARRAY) {
        let strings: Vec<String> = items.iter().map(u8::to_string).collect();
        OwnedVariant::from_string_array(&strings)
    } else if cim_type == (CIM_SINT16 | CIM_FLAG_ARRAY) {
        let vals: Vec<i16> = items.iter().map(|&b| i16::from(b)).collect();
        OwnedVariant::from_i16_array(&vals)
    } else if cim_type == (CIM_UINT16 | CIM_FLAG_ARRAY)
        || cim_type == (CIM_UINT32 | CIM_FLAG_ARRAY)
        || cim_type == (CIM_SINT32 | CIM_FLAG_ARRAY)
    {
        let vals: Vec<i32> = items.iter().map(|&b| i32::from(b)).collect();
        OwnedVariant::from_i32_array(&vals)
    } else {
        Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH))
    }
}

/// Invokes static `MSFT_MpPreference.Add` on a dedicated COM MTA thread with `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`
/// and a bounded wall-clock timeout to add/update Attack Surface Reduction (ASR) rules without touching any
/// sibling or unmanaged rules (`P2.2c`, `DF-21`, `DF-25`, §11 item 10).
///
/// Builds `AttackSurfaceReductionRules_Ids` (lowercase canonical GUIDs) and
/// `AttackSurfaceReductionRules_Actions` (`0`, `1`, `2`, `6`) in strict 1-to-1 positional lockstep,
/// introspecting each parameter's exact `CIMTYPE` on `MSFT_MpPreference.Add`'s input signature. Callers MUST
/// perform `DF-38` read-back verification after `Ok(())`.
pub fn exec_defender_preference_add_asr_rules(pairs: &[(&str, u8)], timeout: Duration) -> Result<(), WmiError> {
    if pairs.is_empty() {
        return Ok(());
    }
    let mut ids = Vec::with_capacity(pairs.len());
    let mut actions = Vec::with_capacity(pairs.len());
    for &(guid, action_code) in pairs {
        if guid.is_empty() || !matches!(action_code, 0 | 1 | 2 | 6) {
            return Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH));
        }
        ids.push(guid.to_ascii_lowercase());
        actions.push(action_code);
    }

    run_on_com_thread(timeout, move || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        let pref_class = svc.get_object("MSFT_MpPreference")?;
        let in_sig = get_method_in_signature(&pref_class, "Add")?;
        let in_params = spawn_wmi_instance(&in_sig)?;

        let ids_cim = query_property_cim_type(&in_sig, "AttackSurfaceReductionRules_Ids")?;
        let ids_var = encode_string_array_for_cim_type(&ids, ids_cim)?;
        put_wmi_property(&in_params, "AttackSurfaceReductionRules_Ids", &ids_var)?;

        let actions_cim = query_property_cim_type(&in_sig, "AttackSurfaceReductionRules_Actions")?;
        let actions_var = encode_u8_array_for_cim_type(&actions, actions_cim)?;
        put_wmi_property(&in_params, "AttackSurfaceReductionRules_Actions", &actions_var)?;

        let path_bstr = OwnedBstr::from_str("MSFT_MpPreference")?;
        let method_bstr = OwnedBstr::from_str("Add")?;
        let mut raw_out: *mut c_void = ptr::null_mut();

        // SAFETY: `svc.ptr` is a valid `IWbemServices` proxy with `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`,
        // `in_params` is a valid spawned `Add` input parameter instance, and `exec_method` is at its SDK slot.
        let hr = unsafe {
            let vtbl = *(svc.ptr.as_ptr() as *const *const IWbemServicesVtbl);
            ((*vtbl).exec_method)(
                svc.ptr.as_ptr(),
                path_bstr.raw(),
                method_bstr.raw(),
                0,
                ptr::null_mut(),
                in_params.as_ptr(),
                &mut raw_out,
                ptr::null_mut(),
            )
        };
        if hr < 0 {
            return Err(WmiError::from_hresult(hr));
        }
        if let Some(out_obj) = ComPtr::new(raw_out) {
            let row = read_object_props(&out_obj, &["ReturnValue"]);
            if let Some(code) = row.get_u32("ReturnValue")
                && code != 0
            {
                return Err(WmiError::Unavailable(code as i32));
            }
        }
        Ok(())
    })
}

/// Strictly read-only test helper verifying `MSFT_MpPreference.Add` ASR `CIMTYPE` discovery, `SAFEARRAY`
/// encoding, `IWbemClassObject::Put`, and round-trip extraction WITHOUT calling `ExecMethod` (`P2.2c`).
#[cfg(test)]
pub fn verify_defender_add_asr_param_encoding_readonly(
    pairs: &[(&str, u8)],
    timeout: Duration,
) -> Result<(i32, i32, Vec<String>, Vec<u64>), WmiError> {
    let ids: Vec<String> = pairs.iter().map(|&(g, _)| g.to_ascii_lowercase()).collect();
    let actions: Vec<u8> = pairs.iter().map(|&(_, a)| a).collect();
    run_on_com_thread(timeout, move || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        let pref_class = svc.get_object("MSFT_MpPreference")?;
        let in_sig = get_method_in_signature(&pref_class, "Add")?;
        let in_params = spawn_wmi_instance(&in_sig)?;

        let ids_cim = query_property_cim_type(&in_sig, "AttackSurfaceReductionRules_Ids")?;
        let ids_var = encode_string_array_for_cim_type(&ids, ids_cim)?;
        put_wmi_property(&in_params, "AttackSurfaceReductionRules_Ids", &ids_var)?;

        let actions_cim = query_property_cim_type(&in_sig, "AttackSurfaceReductionRules_Actions")?;
        let actions_var = encode_u8_array_for_cim_type(&actions, actions_cim)?;
        put_wmi_property(&in_params, "AttackSurfaceReductionRules_Actions", &actions_var)?;

        let row =
            read_object_props(&in_params, &["AttackSurfaceReductionRules_Ids", "AttackSurfaceReductionRules_Actions"]);
        let rb_ids = row.get_str_slice("AttackSurfaceReductionRules_Ids").map(<[String]>::to_vec).unwrap_or_default();
        let rb_actions = row.get_u64_vec("AttackSurfaceReductionRules_Actions").unwrap_or_default();
        Ok((ids_cim, actions_cim, rb_ids, rb_actions))
    })
}

/// Invokes static `MSFT_MpPreference.Add` or `MSFT_MpPreference.Remove` for one of the 5 global exclusion
/// `StringArray` parameters (`P2.2c`, `DF-9`, `DF-28`, `DF-33`, `DF-34`, `DF-63`, §11 item 7).
///
/// Callers MUST perform `DF-38` read-back verification after `Ok(())`.
pub fn exec_defender_preference_global_exclusion(
    method_name: &str,
    param_name: &str,
    entries: &[String],
    timeout: Duration,
) -> Result<(), WmiError> {
    if entries.is_empty() {
        return Ok(());
    }
    if !matches!(method_name, "Add" | "Remove") {
        return Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH));
    }
    let method_owned = method_name.to_owned();
    let param_owned = param_name.to_owned();
    let entries_owned = entries.to_vec();

    run_on_com_thread(timeout, move || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        let pref_class = svc.get_object("MSFT_MpPreference")?;
        let in_sig = get_method_in_signature(&pref_class, &method_owned)?;
        let in_params = spawn_wmi_instance(&in_sig)?;

        let cim_type = query_property_cim_type(&in_sig, &param_owned)?;
        let var = encode_string_array_for_cim_type(&entries_owned, cim_type)?;
        put_wmi_property(&in_params, &param_owned, &var)?;

        exec_mp_preference_method(&svc, &method_owned, &in_params)
    })
}

/// Invokes static `MSFT_MpPreference.Add` for one per-rule ASR exclusion (`AttackSurfaceReductionRules_RuleSpecificExclusions_Id`
/// and `AttackSurfaceReductionRules_RuleSpecificExclusions`, `VT_ARRAY | VT_BSTR`, `Q-28`, `Q-105`, §11 item 8).
///
/// Writes strictly to Defender's local store without touching GPO or global `AttackSurfaceReductionOnlyExclusions`.
/// Callers MUST perform `DF-38` read-back verification after `Ok(())`.
pub fn exec_defender_preference_add_asr_rule_exclusion(
    rule_guid: &str,
    entry: &str,
    timeout: Duration,
) -> Result<(), WmiError> {
    if rule_guid.is_empty() || entry.is_empty() {
        return Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH));
    }
    let guid_owned = rule_guid.to_ascii_lowercase();
    let entry_owned = entry.to_owned();

    run_on_com_thread(timeout, move || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        let pref_class = svc.get_object("MSFT_MpPreference")?;
        let in_sig = get_method_in_signature(&pref_class, "Add")?;
        let in_params = spawn_wmi_instance(&in_sig)?;

        let id_cim = query_property_cim_type(&in_sig, "AttackSurfaceReductionRules_RuleSpecificExclusions_Id")?;
        let id_var = encode_string_or_array_for_cim_type(&guid_owned, id_cim)?;
        put_wmi_property(&in_params, "AttackSurfaceReductionRules_RuleSpecificExclusions_Id", &id_var)?;

        let excl_cim = query_property_cim_type(&in_sig, "AttackSurfaceReductionRules_RuleSpecificExclusions")?;
        let excl_var = encode_string_or_array_for_cim_type(&entry_owned, excl_cim)?;
        put_wmi_property(&in_params, "AttackSurfaceReductionRules_RuleSpecificExclusions", &excl_var)?;

        exec_mp_preference_method(&svc, "Add", &in_params)
    })
}

/// Invokes static `MSFT_MpPreference.Remove` for one per-rule ASR exclusion using scalar `VT_BSTR` parameters
/// (`AttackSurfaceReductionRules_RuleSpecificExclusions_Id` AND `AttackSurfaceReductionRules_RuleSpecificExclusions`,
/// §11 item 8, `Q-105`).
///
/// Always supplies BOTH `rule_guid` and `entry` so only that single path is removed and sibling paths on the
/// rule remain untouched. Callers MUST perform `DF-38` read-back verification after `Ok(())`.
pub fn exec_defender_preference_remove_asr_rule_exclusion(
    rule_guid: &str,
    entry: &str,
    timeout: Duration,
) -> Result<(), WmiError> {
    if rule_guid.is_empty() || entry.is_empty() {
        return Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH));
    }
    let guid_owned = rule_guid.to_ascii_lowercase();
    let entry_owned = entry.to_owned();

    run_on_com_thread(timeout, move || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        let pref_class = svc.get_object("MSFT_MpPreference")?;
        let in_sig = get_method_in_signature(&pref_class, "Remove")?;
        let in_params = spawn_wmi_instance(&in_sig)?;

        let id_cim = query_property_cim_type(&in_sig, "AttackSurfaceReductionRules_RuleSpecificExclusions_Id")?;
        let id_var = encode_string_or_array_for_cim_type(&guid_owned, id_cim)?;
        put_wmi_property(&in_params, "AttackSurfaceReductionRules_RuleSpecificExclusions_Id", &id_var)?;

        let excl_cim = query_property_cim_type(&in_sig, "AttackSurfaceReductionRules_RuleSpecificExclusions")?;
        let excl_var = encode_string_or_array_for_cim_type(&entry_owned, excl_cim)?;
        put_wmi_property(&in_params, "AttackSurfaceReductionRules_RuleSpecificExclusions", &excl_var)?;

        exec_mp_preference_method(&svc, "Remove", &in_params)
    })
}

/// Strictly read-only schema check result returned by
/// [`verify_defender_family3_exclusion_param_encoding_readonly`] (`P2.2c`, `DF-7`, `Q-105`, §11 items 7–8).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Family3ParamSchemaCheck {
    /// `(param_name, add_cim_type, remove_cim_type)` for all 5 global exclusion sets.
    pub global_params: Vec<(&'static str, i32, i32)>,
    /// Per-rule ASR exclusion `CIMTYPE`s when the machine exposes them:
    /// `(add_id_cim, add_excl_cim, remove_id_cim, remove_excl_cim)`.
    pub per_rule_cims: Option<(i32, i32, i32, i32)>,
}

/// Strictly read-only test helper verifying `MSFT_MpPreference.Add` and `Remove` exclusion parameter `CIMTYPE`
/// discovery, `VT_ARRAY | VT_BSTR` / scalar `VT_BSTR` `Put`, and round-trip extraction WITHOUT calling
/// `ExecMethod` (`P2.2c`, `DF-7`, `Q-105`, §11 items 7–8).
#[cfg(test)]
pub fn verify_defender_family3_exclusion_param_encoding_readonly(
    timeout: Duration,
) -> Result<Family3ParamSchemaCheck, WmiError> {
    run_on_com_thread(timeout, || {
        let svc = WmiServices::connect_private(DEFENDER_WMI_NAMESPACE)?;
        let pref_class = svc.get_object("MSFT_MpPreference")?;
        let add_sig = get_method_in_signature(&pref_class, "Add")?;
        let remove_sig = get_method_in_signature(&pref_class, "Remove")?;

        let global_names = [
            "ExclusionPath",
            "ExclusionExtension",
            "ExclusionProcess",
            "ExclusionIpAddress",
            "AttackSurfaceReductionOnlyExclusions",
        ];
        let sample = vec![r"C:\OwnRMMReadOnlySchemaTest\".to_owned()];
        let mut global_params = Vec::with_capacity(global_names.len());
        for &name in &global_names {
            let add_cim = query_property_cim_type(&add_sig, name)?;
            let add_inst = spawn_wmi_instance(&add_sig)?;
            let add_var = encode_string_array_for_cim_type(&sample, add_cim)?;
            put_wmi_property(&add_inst, name, &add_var)?;
            let add_row = read_object_props(&add_inst, &[name]);
            if add_row.get_str_slice(name) != Some(sample.as_slice()) {
                return Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH));
            }

            let rem_cim = query_property_cim_type(&remove_sig, name)?;
            let rem_inst = spawn_wmi_instance(&remove_sig)?;
            let rem_var = encode_string_array_for_cim_type(&sample, rem_cim)?;
            put_wmi_property(&rem_inst, name, &rem_var)?;
            let rem_row = read_object_props(&rem_inst, &[name]);
            if rem_row.get_str_slice(name) != Some(sample.as_slice()) {
                return Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH));
            }
            global_params.push((name, add_cim, rem_cim));
        }

        let id_param = "AttackSurfaceReductionRules_RuleSpecificExclusions_Id";
        let excl_param = "AttackSurfaceReductionRules_RuleSpecificExclusions";
        let per_rule_cims = match (
            query_property_cim_type(&add_sig, id_param),
            query_property_cim_type(&add_sig, excl_param),
            query_property_cim_type(&remove_sig, id_param),
            query_property_cim_type(&remove_sig, excl_param),
        ) {
            (Ok(add_id_cim), Ok(add_excl_cim), Ok(rem_id_cim), Ok(rem_excl_cim)) => {
                let sample_guid = "d1e49aac-8f56-4280-b9ba-993a6d77406c";
                let sample_path = r"C:\OwnRMMReadOnlySchemaTest\tool.exe";

                let add_inst = spawn_wmi_instance(&add_sig)?;
                put_wmi_property(&add_inst, id_param, &encode_string_or_array_for_cim_type(sample_guid, add_id_cim)?)?;
                put_wmi_property(
                    &add_inst,
                    excl_param,
                    &encode_string_or_array_for_cim_type(sample_path, add_excl_cim)?,
                )?;

                let rem_inst = spawn_wmi_instance(&remove_sig)?;
                put_wmi_property(&rem_inst, id_param, &encode_string_or_array_for_cim_type(sample_guid, rem_id_cim)?)?;
                put_wmi_property(
                    &rem_inst,
                    excl_param,
                    &encode_string_or_array_for_cim_type(sample_path, rem_excl_cim)?,
                )?;
                let rem_row = read_object_props(&rem_inst, &[id_param, excl_param]);
                if rem_id_cim == CIM_STRING && rem_row.get_str(id_param) != Some(sample_guid) {
                    return Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH));
                }
                if rem_excl_cim == CIM_STRING && rem_row.get_str(excl_param) != Some(sample_path) {
                    return Err(WmiError::Unavailable(WBEM_E_TYPE_MISMATCH));
                }

                Some((add_id_cim, add_excl_cim, rem_id_cim, rem_excl_cim))
            }
            _ => None,
        };

        Ok(Family3ParamSchemaCheck { global_params, per_rule_cims })
    })
}

// ---------------------------------------------------------------------------------------------------------
// Windows Security Center (`IWSCProductList` / `IWscProduct`, `iwscapi.h`, `DF-48`, §11 item 12)
// Instantiated via `ole32.dll`'s `CoCreateInstance`; NEVER statically imports `wscapi.dll`.
// ---------------------------------------------------------------------------------------------------------

#[repr(C)]
struct IWSCProductListVtbl {
    base: IDispatchVtbl,
    initialize: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    get_count: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    get_item: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct IWscProductVtbl {
    base: IDispatchVtbl,
    get_product_name: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
    get_product_state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    get_signature_status: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    get_remediation_path: *const c_void,
    get_product_state_timestamp: *const c_void,
    get_product_guid: *const c_void,
    get_product_is_default: *const c_void,
}

/// Result of querying Windows Security Center `IWSCProductList` for registered antivirus products (`DF-48`,
/// `H03-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WscAntivirusQuery {
    /// Cleanly decoded antivirus products (bounded to `MAX_REPORT_REGISTERED_AV`).
    pub products: Vec<RegisteredAntivirus>,
    /// `true` if enumeration truncated above `MAX_REPORT_REGISTERED_AV` or any item failed `get_Item`,
    /// `get_ProductName`, or decoded as [`WscProductDecodeOutcome::UnreadableProduct`].
    pub partial_read_error: bool,
}

/// Queries registered antivirus products through Windows Security Center's documented COM interface
/// (`IWSCProductList` with `WSC_SECURITY_PROVIDER_ANTIVIRUS = 4`) on a bounded COM MTA worker thread
/// (`DF-48`, §11 item 12).
///
/// On Windows Server (`wscapi.dll` absent), `CoCreateInstance` returns `REGDB_E_CLASSNOTREG`, mapped cleanly
/// to `Err(WmiError::NotApplicable)` with zero static dependency on `wscapi.dll`.
pub fn query_wsc_antivirus_products(timeout: Duration) -> Result<WscAntivirusQuery, WmiError> {
    run_on_com_thread(timeout, || {
        let mut raw_list: *mut c_void = ptr::null_mut();
        // SAFETY: COM MTA is initialized; `CLSID_WSC_PRODUCT_LIST` and `IID_IWSC_PRODUCT_LIST` are verified
        // SDK GUIDs (§11 item 12). `CLSCTX_INPROC_SERVER` loads `wscapi.dll` via COM only on client OSes.
        let hr = unsafe {
            CoCreateInstance(
                &CLSID_WSC_PRODUCT_LIST,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IWSC_PRODUCT_LIST,
                &mut raw_list,
            )
        };
        if hr < 0 {
            return Err(WmiError::from_hresult(hr));
        }
        let list = ComPtr::new(raw_list).ok_or(WmiError::Unavailable(hr))?;

        // SAFETY: `list` is a valid `IWSCProductList` interface pointer; `initialize` is slot 7.
        let init_hr = unsafe {
            let vtbl = *(list.as_ptr().cast::<*const IWSCProductListVtbl>());
            ((*vtbl).initialize)(list.as_ptr(), WSC_SECURITY_PROVIDER_ANTIVIRUS)
        };
        if init_hr < 0 {
            return Err(WmiError::from_hresult(init_hr));
        }

        let mut count: i32 = 0;
        // SAFETY: `list` is initialized; `get_count` is slot 8.
        let count_hr = unsafe {
            let vtbl = *(list.as_ptr().cast::<*const IWSCProductListVtbl>());
            ((*vtbl).get_count)(list.as_ptr(), &mut count)
        };
        if count_hr < 0 {
            return Err(WmiError::from_hresult(count_hr));
        }
        if count < 0 {
            return Err(WmiError::Unavailable(E_UNEXPECTED));
        }

        let raw_count = usize::try_from(count).unwrap_or(0);
        let mut partial_read_error = raw_count > MAX_REPORT_REGISTERED_AV;
        let bounded = raw_count.min(MAX_REPORT_REGISTERED_AV);
        let mut out = Vec::with_capacity(bounded);
        for idx in 0..bounded {
            let mut raw_item: *mut c_void = ptr::null_mut();
            // SAFETY: `list` is valid; `get_item` is slot 9.
            let item_hr = unsafe {
                let vtbl = *(list.as_ptr().cast::<*const IWSCProductListVtbl>());
                ((*vtbl).get_item)(list.as_ptr(), u32::try_from(idx).unwrap_or(0), &mut raw_item)
            };
            if item_hr < 0 {
                partial_read_error = true;
                continue;
            }
            let Some(item) = ComPtr::new(raw_item) else {
                partial_read_error = true;
                continue;
            };

            let mut raw_name: BSTR = ptr::null_mut();
            // SAFETY: `item` is a valid `IWscProduct`; `get_product_name` is slot 7; freed via `OwnedBstr`.
            let name_hr = unsafe {
                let vtbl = *(item.as_ptr().cast::<*const IWscProductVtbl>());
                ((*vtbl).get_product_name)(item.as_ptr(), &mut raw_name)
            };
            let Some(name_bstr) = (name_hr >= 0).then(|| OwnedBstr::from_raw(raw_name)).flatten() else {
                partial_read_error = true;
                continue;
            };
            let name = name_bstr.to_rust_string();

            let mut raw_state: i32 = -1;
            // SAFETY: `item` is a valid `IWscProduct`; `get_product_state` is slot 8.
            let state_hr = unsafe {
                let vtbl = *(item.as_ptr().cast::<*const IWscProductVtbl>());
                ((*vtbl).get_product_state)(item.as_ptr(), &mut raw_state)
            };
            let state_code = (state_hr >= 0).then_some(raw_state);

            let mut raw_sig: i32 = -1;
            // SAFETY: `item` is a valid `IWscProduct`; `get_signature_status` is slot 9.
            let sig_hr = unsafe {
                let vtbl = *(item.as_ptr().cast::<*const IWscProductVtbl>());
                ((*vtbl).get_signature_status)(item.as_ptr(), &mut raw_sig)
            };
            let sig_code = (sig_hr >= 0).then_some(raw_sig);

            match decode_wsc_product_fields(&name, state_code, sig_code) {
                WscProductDecodeOutcome::Decoded(product) => out.push(product),
                WscProductDecodeOutcome::UnreadableDefenderState => {}
                WscProductDecodeOutcome::UnreadableProduct => partial_read_error = true,
            }
        }

        Ok(WscAntivirusQuery { products: out, partial_read_error })
    })
}
