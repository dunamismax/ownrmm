//! RAII wrappers for Win32 handles and heap allocations, wide-string helpers, and volatile secret zeroization.
//!
//! Every Win32 handle (`HANDLE`, `SC_HANDLE`, `HLOCAL`) acquired by the Windows backend lives inside one of
//! these guards so no handle or sensitive heap allocation can leak on an early return or panic (`TM-16`).

#![expect(
    unsafe_code,
    reason = "Win32 FFI resource-cleanup wrappers live exclusively under crates/ownrmm-agent/src/os/"
)]

use std::ffi::c_void;
use std::fmt;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::System::Services::{CloseServiceHandle, SC_HANDLE};

/// Overwrites every byte in `buf` with zero using volatile writes and a compiler fence so the optimizer
/// cannot elide secret erasure (`TM-1`, `D-11`).
pub fn secure_zero(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, mutable reference inside `buf`.
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites every UTF-16 code unit in `buf` with zero using volatile writes and a compiler fence
/// (used to erase UTF-16 child environment blocks that may contain secret script parameters, `PR-144`).
pub fn secure_zero_u16(buf: &mut [u16]) {
    for unit in buf.iter_mut() {
        // SAFETY: `unit` is a valid, aligned, mutable reference inside `buf`.
        unsafe {
            ptr::write_volatile(unit, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Converts a UTF-8 string to a NUL-terminated UTF-16 vector, rejecting embedded NUL characters.
pub fn to_wide_null(s: &str) -> Result<Vec<u16>, &'static str> {
    if s.contains('\0') {
        return Err("string contains an embedded NUL character");
    }
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Converts an OS [`Path`] to a NUL-terminated UTF-16 vector, rejecting embedded NUL characters.
pub fn path_to_wide_null(path: &Path) -> Result<Vec<u16>, &'static str> {
    let mut wide = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        if unit == 0 {
            return Err("path contains an embedded NUL character");
        }
        wide.push(unit);
    }
    wide.push(0);
    Ok(wide)
}

/// Decodes a NUL-terminated UTF-16 pointer into a Rust [`String`] (replacing unpaired surrogates lossily).
///
/// # Safety
///
/// `ptr` must be null or point to a valid NUL-terminated UTF-16 buffer of at most `max_units` code units.
pub unsafe fn wide_ptr_to_string(ptr: *const u16, max_units: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < max_units {
        // SAFETY: caller guarantees `ptr` points to a readable NUL-terminated UTF-16 buffer.
        let unit = unsafe { *ptr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` code units were verified readable above.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(slice))
}

/// Owned Win32 `HANDLE` closed deterministically via `CloseHandle` on drop.
pub struct OwnedHandle(HANDLE);

impl fmt::Debug for OwnedHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnedHandle").field(&self.0).finish()
    }
}

// SAFETY: Win32 kernel handles are process-wide identifiers safe to move or share across threads when
// synchronized appropriately by the owning abstraction.
unsafe impl Send for OwnedHandle {}
// SAFETY: Win32 kernel handles (such as manual-reset events) are thread-safe to wait/signal concurrently.
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// Wraps a freshly acquired `HANDLE`, returning `None` if it is null or `INVALID_HANDLE_VALUE`.
    #[must_use]
    pub fn new(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE { None } else { Some(Self(raw)) }
    }

    /// Raw Win32 handle value (borrowed for the lifetime of `self`).
    #[must_use]
    pub fn raw(&self) -> HANDLE {
        self.0
    }

    /// Consumes `self` and returns the raw Win32 handle without closing it (transfers ownership to caller).
    #[must_use]
    pub fn into_raw(mut self) -> HANDLE {
        let raw = self.0;
        self.0 = ptr::null_mut();
        raw
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an exclusively owned valid kernel handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// Owned Win32 Service Control Manager `SC_HANDLE` closed via `CloseServiceHandle` on drop.
pub struct OwnedScHandle(SC_HANDLE);

impl fmt::Debug for OwnedScHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnedScHandle").field(&self.0).finish()
    }
}

impl OwnedScHandle {
    /// Wraps a freshly acquired `SC_HANDLE`, returning `None` if null.
    #[must_use]
    pub fn new(raw: SC_HANDLE) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    /// Raw `SC_HANDLE` value.
    #[must_use]
    pub fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for OwnedScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an exclusively owned valid service handle.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// Owned Win32 `LocalAlloc` buffer released via `LocalFree` on drop.
pub struct OwnedLocalAlloc(HLOCAL);

impl fmt::Debug for OwnedLocalAlloc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnedLocalAlloc").field(&self.0).finish()
    }
}

impl OwnedLocalAlloc {
    /// Wraps a non-null pointer allocated by a Win32 API that requires `LocalFree`.
    #[must_use]
    pub fn new(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    /// Raw pointer to the allocation.
    #[must_use]
    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for OwnedLocalAlloc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by Win32 `LocalAlloc` and is exclusively owned here.
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// Owned `LocalAlloc` buffer containing secret bytes (e.g. DPAPI plaintext): zeroes every byte before
/// calling `LocalFree` (`TM-1`, `D-11`).
pub struct OwnedSecretLocalAlloc {
    ptr: *mut u8,
    len: usize,
}

impl fmt::Debug for OwnedSecretLocalAlloc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSecretLocalAlloc").field("len", &self.len).finish()
    }
}

impl OwnedSecretLocalAlloc {
    /// Wraps a secret `LocalAlloc` buffer of `len` bytes.
    #[must_use]
    pub fn new(ptr: *mut u8, len: usize) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self { ptr, len }) }
    }

    /// Borrows the secret bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: `self.ptr` is non-null and valid for `self.len` bytes until drop.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for OwnedSecretLocalAlloc {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            if self.len > 0 {
                // SAFETY: `self.ptr` is valid and exclusively owned for `self.len` mutable bytes.
                let slice = unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) };
                secure_zero(slice);
            }
            // SAFETY: `self.ptr` was allocated by `LocalAlloc` (via `CryptProtectData`/`CryptUnprotectData`).
            unsafe {
                let _ = LocalFree(self.ptr.cast::<c_void>());
            }
            self.ptr = ptr::null_mut();
            self.len = 0;
        }
    }
}
