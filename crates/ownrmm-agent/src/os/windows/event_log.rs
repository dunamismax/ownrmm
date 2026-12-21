//! Native Windows Event Log reader using `wevtapi.dll` (`EvtQuery`, `EvtNext`, `EvtCreateRenderContext`,
//! `EvtRender`, `EvtClose`, `PR-178`, `AL-2`, `AL-12`).
//!
//! Strictly reads system-header metadata (`EvtRenderContextSystem`: provider name, unqualified 16-bit
//! `EventID`, `Level`, `TimeCreated`, and `EventRecordID`). Never calls `EvtFormatMessage` and never reads
//! user-data XML payloads or raw event message text (`AL-2`).

#![expect(
    unsafe_code,
    reason = "Win32 Event Log FFI (`wevtapi.dll`) lives exclusively under crates/ownrmm-agent/src/os/windows/"
)]

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use ownrmm_agent_core::event_log::{RawEventLogRecord, aggregate_event_log_matches};
use ownrmm_proto::event_log::{EventLogRuleObservation, EventLogWatchSpec};
use ownrmm_proto::inventory::ObservationStatus;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, GetLastError};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_VARIANT, EVT_VARIANT_TYPE_MASK, EvtClose, EvtCreateRenderContext, EvtNext, EvtQuery,
    EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderContextSystem, EvtRenderEventValues,
    EvtSystemEventID, EvtSystemEventRecordId, EvtSystemLevel, EvtSystemPropertyIdEND, EvtSystemProviderName,
    EvtSystemTimeCreated, EvtVarTypeByte, EvtVarTypeFileTime, EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt32,
    EvtVarTypeUInt64,
};

use super::handle::to_wide_null;
use crate::os::event_log_parse::{build_event_log_xpath, filetime_to_unix_ms, map_evt_win32_error};

/// Maximum `EvtNext` handles fetched per Win32 call.
const EVT_NEXT_BATCH: usize = 64;

/// Bounded per-call timeout on `EvtNext` (5 seconds).
const EVT_NEXT_TIMEOUT_MS: u32 = 5_000;

/// Maximum buffer size accepted from `EvtRender(EvtRenderEventValues)` (`64 KiB`).
const MAX_EVT_RENDER_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum UTF-16 code units scanned when reading a NUL-terminated `EvtSystemProviderName` string.
const MAX_PROVIDER_WIDE_UNITS: usize = 512;

/// RAII wrapper around a Win32 `EVT_HANDLE` ensuring `EvtClose` runs on every exit path.
#[derive(Debug)]
struct OwnedEvtHandle(EVT_HANDLE);

impl OwnedEvtHandle {
    fn new(raw: EVT_HANDLE) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    const fn raw(&self) -> EVT_HANDLE {
        self.0
    }
}

impl Drop for OwnedEvtHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is a valid non-zero `EVT_HANDLE` owned exclusively by `self`.
            unsafe {
                let _ = EvtClose(self.0);
            }
            self.0 = 0;
        }
    }
}

fn empty_observation(spec: &EventLogWatchSpec, status: ObservationStatus) -> EventLogRuleObservation {
    EventLogRuleObservation {
        rule_key: spec.rule_key.clone(),
        channel: spec.channel.clone(),
        status,
        window_ms: spec.match_window_ms,
        match_count: 0,
        truncated: false,
        matched_event_ids: Vec::new(),
        latest_event_ms: None,
        latest_record_id: None,
        sample_providers: Vec::new(),
    }
}

/// Safely reads a NUL-terminated UTF-16 `PCWSTR` up to `MAX_PROVIDER_WIDE_UNITS` code units.
///
/// # Safety
///
/// `ptr` must be a valid NUL-terminated UTF-16 pointer owned by the live `EVT_VARIANT` render buffer.
unsafe fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < MAX_PROVIDER_WIDE_UNITS {
        // SAFETY: caller guarantees `ptr` points to a NUL-terminated wide string within the render buffer.
        let unit = unsafe { *ptr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` code units starting at `ptr` were just verified valid and NUL-bounded.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(slice))
}

/// Renders system-header properties (`EvtRenderContextSystem`) for one event handle without touching event
/// message text or user data (`PR-178`, `AL-2`).
fn render_system_record(context: &OwnedEvtHandle, event: &OwnedEvtHandle) -> Option<RawEventLogRecord> {
    let mut buffer_used: u32 = 0;
    let mut property_count: u32 = 0;

    // SAFETY: probe call with zero buffer returns `FALSE` and populates `buffer_used`.
    let first = unsafe {
        EvtRender(
            context.raw(),
            event.raw(),
            EvtRenderEventValues,
            0,
            ptr::null_mut(),
            &mut buffer_used,
            &mut property_count,
        )
    };
    if first != 0 {
        return None;
    }
    // SAFETY: thread-local Win32 error code immediately after `EvtRender`.
    let probe_err = unsafe { GetLastError() };
    if probe_err != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }

    let needed = usize::try_from(buffer_used).ok()?;
    if needed == 0 || needed > MAX_EVT_RENDER_BUFFER_BYTES {
        return None;
    }

    // Allocate an aligned `Vec<EVT_VARIANT>` large enough to hold the variants and trailing string data.
    let elem_size = size_of::<EVT_VARIANT>().max(1);
    let elem_count = needed.div_ceil(elem_size);
    let alloc_bytes = elem_count.checked_mul(elem_size)?;
    let alloc_bytes_u32 = u32::try_from(alloc_bytes).ok()?;
    let mut buf: Vec<EVT_VARIANT> = vec![EVT_VARIANT::default(); elem_count];

    // SAFETY: `buf` is aligned for `EVT_VARIANT` and has `alloc_bytes_u32` writable bytes.
    let ok = unsafe {
        EvtRender(
            context.raw(),
            event.raw(),
            EvtRenderEventValues,
            alloc_bytes_u32,
            buf.as_mut_ptr().cast::<c_void>(),
            &mut buffer_used,
            &mut property_count,
        )
    };
    if ok == 0 {
        return None;
    }

    let count = usize::try_from(property_count).ok()?.min(buf.len());
    let min_needed = usize::try_from(EvtSystemPropertyIdEND).ok()?;
    if count < min_needed {
        return None;
    }

    let prop_type = |v: &EVT_VARIANT| (v.Type & EVT_VARIANT_TYPE_MASK) as i32;

    let id_var = &buf[EvtSystemEventID as usize];
    let id_ty = prop_type(id_var);
    let event_id: u32 = if id_ty == EvtVarTypeUInt16 {
        // SAFETY: `Type` tag matches `UInt16Val`.
        u32::from(unsafe { id_var.Anonymous.UInt16Val })
    } else if id_ty == EvtVarTypeUInt32 {
        // SAFETY: `Type` tag matches `UInt32Val`.
        unsafe { id_var.Anonymous.UInt32Val & 0xFFFF }
    } else {
        return None;
    };

    let level_var = &buf[EvtSystemLevel as usize];
    let level: u8 = if prop_type(level_var) == EvtVarTypeByte {
        // SAFETY: `Type` tag matches `ByteVal`.
        unsafe { level_var.Anonymous.ByteVal }
    } else {
        0
    };

    let time_var = &buf[EvtSystemTimeCreated as usize];
    let time_created_ms = if prop_type(time_var) == EvtVarTypeFileTime {
        // SAFETY: `Type` tag matches `FileTimeVal`.
        filetime_to_unix_ms(unsafe { time_var.Anonymous.FileTimeVal })
    } else {
        None
    };

    let rec_var = &buf[EvtSystemEventRecordId as usize];
    let record_id = if prop_type(rec_var) == EvtVarTypeUInt64 {
        // SAFETY: `Type` tag matches `UInt64Val`.
        Some(unsafe { rec_var.Anonymous.UInt64Val })
    } else {
        None
    };

    let prov_var = &buf[EvtSystemProviderName as usize];
    let provider = if prop_type(prov_var) == EvtVarTypeString {
        // SAFETY: `Type` tag matches `StringVal`, pointing inside `buf` which stays alive here.
        unsafe { wide_ptr_to_string(prov_var.Anonymous.StringVal) }
    } else {
        None
    };

    Some(RawEventLogRecord { event_id, level, time_created_ms, record_id, provider })
}

/// Evaluates one [`EventLogWatchSpec`] against the local Windows Event Log (`wevtapi.dll`) with strict scan
/// bounds and fail-closed status mapping (`PR-178`, `AL-2`, `AL-12`).
#[must_use]
pub fn query_windows_event_log_rule(
    spec: &EventLogWatchSpec,
    local_wall_now_ms: u64,
    scan_cap: u32,
) -> EventLogRuleObservation {
    let Ok(channel_w) = to_wide_null(&spec.channel) else {
        return empty_observation(spec, ObservationStatus::NotApplicable);
    };
    let xpath = build_event_log_xpath(spec);
    let Ok(xpath_w) = to_wide_null(&xpath) else {
        return empty_observation(spec, ObservationStatus::Unavailable);
    };

    // SAFETY: local session (`0`), NUL-terminated UTF-16 channel & XPath, reverse channel query.
    let raw_query =
        unsafe { EvtQuery(0, channel_w.as_ptr(), xpath_w.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection) };
    let Some(query) = OwnedEvtHandle::new(raw_query) else {
        // SAFETY: thread-local Win32 error code immediately after `EvtQuery`.
        let err = unsafe { GetLastError() };
        return empty_observation(spec, map_evt_win32_error(err));
    };

    // SAFETY: system-only render context (zero user data / zero message text).
    let raw_ctx = unsafe { EvtCreateRenderContext(0, ptr::null(), EvtRenderContextSystem) };
    let Some(ctx) = OwnedEvtHandle::new(raw_ctx) else {
        return empty_observation(spec, ObservationStatus::Unavailable);
    };

    let cap = usize::try_from(scan_cap.max(1)).unwrap_or(1_000);
    let mut records: Vec<RawEventLogRecord> = Vec::new();
    let mut hit_cap = false;

    while records.len() < cap {
        let remaining = cap - records.len();
        let batch_want = remaining.min(EVT_NEXT_BATCH);
        let batch_want_u32 = u32::try_from(batch_want).unwrap_or(64);
        let mut raw_handles = [0isize; EVT_NEXT_BATCH];
        let mut returned: u32 = 0;

        // SAFETY: `query` is valid, `raw_handles` holds at least `batch_want` slots, `returned` is a valid out ptr.
        let ok = unsafe {
            EvtNext(query.raw(), batch_want_u32, raw_handles.as_mut_ptr(), EVT_NEXT_TIMEOUT_MS, 0, &mut returned)
        };
        if ok == 0 {
            // SAFETY: thread-local Win32 error code immediately after `EvtNext`.
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            return empty_observation(spec, ObservationStatus::Partial);
        }

        let got = usize::try_from(returned).unwrap_or(0).min(batch_want);
        if got == 0 {
            break;
        }
        // Wrap all returned handles immediately in RAII guards so none can ever leak.
        let owned: Vec<OwnedEvtHandle> = raw_handles[..got].iter().copied().filter_map(OwnedEvtHandle::new).collect();
        for ev in &owned {
            if let Some(rec) = render_system_record(&ctx, ev) {
                records.push(rec);
            }
            if records.len() >= cap {
                break;
            }
        }
    }

    if records.len() >= cap {
        // Probe for 1 additional item to tell an exact cap-sized result apart from true truncation.
        let mut probe_handle = [0isize; 1];
        let mut probe_returned: u32 = 0;
        // SAFETY: `query` is valid, `probe_handle` has 1 slot.
        let ok =
            unsafe { EvtNext(query.raw(), 1, probe_handle.as_mut_ptr(), EVT_NEXT_TIMEOUT_MS, 0, &mut probe_returned) };
        if ok != 0 && probe_returned > 0 {
            let _drop_guard = OwnedEvtHandle::new(probe_handle[0]);
            hit_cap = true;
        }
    }

    aggregate_event_log_matches(spec, &records, local_wall_now_ms, scan_cap, hit_cap)
}

/// Evaluates every watch spec in `rules` against the local Windows Event Log (`PR-178`, `AL-12`).
#[must_use]
pub fn poll_windows_event_log_matches(
    rules: &[EventLogWatchSpec],
    local_wall_now_ms: u64,
    scan_cap: u32,
) -> Vec<EventLogRuleObservation> {
    rules.iter().map(|spec| query_windows_event_log_rule(spec, local_wall_now_ms, scan_cap)).collect()
}
