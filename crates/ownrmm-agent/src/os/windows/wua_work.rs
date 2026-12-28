//! Downloads and installs through the Windows Update Agent (`docs/spec/patching.md`, `WU-26`, `WU-40` to `WU-45`,
//! `WU-114`, `WU-117`; `P3.1c`).
//!
//! **Not part of a shipped agent yet.** This file is compiled only with the feature `windows-updates`, until `P3.2d5`
//! turns it on by default, after the hold on Windows' own updating is there (`WU-4`, `WU-16`).
//!
//! It runs on `wua`'s thread. It prepares an operation, says what it read, and waits for an order. Every decision is
//! the engine's. Nothing here restarts the machine, and an install that needs a restart only says so.

#![expect(unsafe_code, reason = "raw COM and registry calls live only under crates/ownrmm-agent/src/os/")]

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};

use ownrmm_agent_core::patch::{
    PatchEvent, RawFault, RawItem, RawMachine, RawOperation, RawReady, RawWork, WorkOrder, WorkRequest, chosen_entry,
};
use ownrmm_proto::patch::{OperationKind, UpdateIdentity};
use windows_sys::Win32::Foundation::{E_NOINTERFACE, E_POINTER};
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::Com::{CLSCTX_ALL, CoCreateInstance};
use windows_sys::Win32::System::Variant::VT_UNKNOWN;
use windows_sys::core::{GUID, HRESULT};

use super::boot_id::name_boot;
use super::handle::to_wide_null;
use super::local_clock::is_on_battery;
use super::wmi::{
    CLSID_NETWORK_LIST_MANAGER, ComApartmentGuard, ComPtr, IID_INETWORK_LIST_MANAGER, IUnknownVtbl, OwnedVariant,
    WmiError,
};
use super::wua::{
    Callback, Command, Fault, Object, criteria_for, fault, fault_of, new_session, read_environment, search, variant_of,
    wait_for,
};
use crate::os::inventory_net_accounts_parse::classify_nlm_connection_cost;

/// `Microsoft.Update.UpdateColl`.
const CLSID_UPDATE_COLLECTION: GUID = GUID::from_u128(0x13639463_00db_4646_803d_528026140d88);
/// `IDownloadCompletedCallback` and the rest, as Windows registers them (read on the lab machines, 2026-12-22).
const IID_DOWNLOAD_COMPLETED: GUID = GUID::from_u128(0x77254866_9f5b_4c8e_b9e2_c77a8530d64b);
const IID_DOWNLOAD_PROGRESS: GUID = GUID::from_u128(0x8c3f1cdd_6173_4591_aebd_a56a53ca77c1);
const IID_INSTALL_COMPLETED: GUID = GUID::from_u128(0x45f4f6f3_d602_4f98_9a8a_3efa152ad2d3);
const IID_INSTALL_PROGRESS: GUID = GUID::from_u128(0xe01402d5_f8da_43ba_a012_38894bd048f1);
/// `INetworkCostManager` (`netlistmgr.h`).
const IID_NETWORK_COST_MANAGER: GUID = GUID::from_u128(0xdcb00008_570f_4a9b_8d69_199fdba5723b);

/// How often a running download looks at what the connection costs (`WU-45`).
const COST_INTERVAL: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------------------------------------
// What the machine is like now
// ---------------------------------------------------------------------------------------------------------

#[repr(C)]
struct CostManagerVtbl {
    base: IUnknownVtbl,
    get_cost: unsafe extern "system" fn(*mut c_void, *mut u32, *const c_void) -> HRESULT,
}

/// Whether the machine's connection costs money (`WU-45`). `None` if nobody knows.
fn read_metered() -> Option<bool> {
    // In two steps. Asked for the costs at once, Windows Server 2019 answered this process "class not registered",
    // which says nothing about costs.
    let mut raw = ptr::null_mut();
    // SAFETY: the thread has a COM apartment, and `raw` is a valid place for the pointer.
    let hr = unsafe {
        CoCreateInstance(&CLSID_NETWORK_LIST_MANAGER, ptr::null_mut(), CLSCTX_ALL, &IID_INETWORK_LIST_MANAGER, &mut raw)
    };
    let networks = ComPtr::new(raw).filter(|_| hr >= 0)?;
    let mut raw = ptr::null_mut();
    // SAFETY: `networks` is a live interface pointer, whose first method is `QueryInterface`.
    let hr = unsafe {
        let vtbl = *networks.as_ptr().cast::<*const IUnknownVtbl>();
        ((*vtbl).query_interface)(networks.as_ptr(), &IID_NETWORK_COST_MANAGER, &mut raw)
    };
    if hr == E_NOINTERFACE {
        // Windows Server 2019 has the network list and no costs: nothing on it can be metered.
        return Some(false);
    }
    let manager = ComPtr::new(raw).filter(|_| hr >= 0)?;
    let mut cost = 0;
    // SAFETY: `manager` is a live `INetworkCostManager`, whose first own method is `GetCost`. No destination asks for
    // the machine's connection as a whole.
    let hr = unsafe {
        let vtbl = *manager.as_ptr().cast::<*const CostManagerVtbl>();
        ((*vtbl).get_cost)(manager.as_ptr(), &mut cost, ptr::null())
    };
    if hr >= 0 { classify_nlm_connection_cost(cost) } else { None }
}

/// Free bytes on the volume of the Windows directory.
fn read_free_bytes() -> Option<u64> {
    let root = std::env::var_os("SystemRoot")?;
    let wide = to_wide_null(root.to_str()?).ok()?;
    let mut free = 0;
    // SAFETY: the path is NUL-terminated and `free` is a valid place. The other two answers are not asked for.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, ptr::null_mut(), ptr::null_mut()) };
    (ok != 0).then_some(free)
}

// ---------------------------------------------------------------------------------------------------------
// The operation
// ---------------------------------------------------------------------------------------------------------

/// The live objects of one operation.
struct Prepared {
    session: Object,
    /// Each update that was found, with whether its licence terms are open.
    updates: Vec<(UpdateIdentity, Object, bool)>,
}

fn prepare(request: &WorkRequest, abort: &AtomicU64) -> Result<(RawMachine, Prepared), Fault> {
    let session = new_session()?;
    let mut found = Vec::new();
    let mut updates = Vec::new();
    for wanted in &request.updates {
        // Windows' own store has what the last scan found, and answers in under a second (`WU-117`).
        let (raw, items) = search(&session, &criteria_for(wanted), false, request.number, abort)?;
        if let Some(index) = chosen_entry(&raw, wanted)
            && let (Some(item), Some(entry)) = (items.get(index), raw.updates.get(index))
        {
            updates.push((wanted.clone(), Object::from_variant(item)?, entry.licence_accepted != Some(true)));
        }
        found.push(raw);
    }
    let install = request.kind == OperationKind::Install;
    if install {
        name_boot();
    }
    let installer = Object::from_variant(&session.call("CreateUpdateInstaller", Vec::new())?)?;
    let machine = RawMachine {
        environment: read_environment(false),
        busy: installer.flag("IsBusy"),
        restart_first: installer.flag("RebootRequiredBeforeInstallation"),
        free_bytes: read_free_bytes(),
        metered: if install { None } else { read_metered() },
        on_battery: is_on_battery(),
        found,
    };
    Ok((machine, Prepared { session, updates }))
}

/// Does what was ordered. Each error says how far it came (`WU-33`).
fn carry_out(
    request: &WorkRequest,
    prepared: &Prepared,
    order: &WorkOrder,
    abort: &AtomicU64,
    outbox: &SyncSender<PatchEvent>,
    licences_accepted: &mut Vec<UpdateIdentity>,
) -> Result<RawOperation, RawFault> {
    let refused = |error: Fault| RawFault::Refused(Some(error));
    let collection = Object::create(&CLSID_UPDATE_COLLECTION).map_err(refused)?;
    for wanted in &order.updates {
        let found = prepared.updates.iter().find(|(update, ..)| update == wanted);
        let Some((_, update, licence_open)) = found else { return Err(RawFault::Refused(None)) };
        if *licence_open && order.accept_licences {
            update.call("AcceptEula", Vec::new()).map_err(|error| RawFault::Licence(Some(error)))?;
            licences_accepted.push(wanted.clone());
        }
        collection.call("Add", vec![update.to_variant()]).map_err(refused)?;
    }

    let install = request.kind == OperationKind::Install;
    let (maker, begin, end, completed, progress) = if install {
        ("CreateUpdateInstaller", "BeginInstall", "EndInstall", IID_INSTALL_COMPLETED, IID_INSTALL_PROGRESS)
    } else {
        ("CreateUpdateDownloader", "BeginDownload", "EndDownload", IID_DOWNLOAD_COMPLETED, IID_DOWNLOAD_PROGRESS)
    };
    let worker = prepared.session.call(maker, Vec::new()).and_then(|made| Object::from_variant(&made));
    let worker = worker.map_err(refused)?;
    worker.set("Updates", collection.to_variant()).map_err(refused)?;
    worker.set("IsForced", OwnedVariant::from_bool(false)).map_err(refused)?;
    if install {
        // `WU-44`.
        worker.set("AllowSourcePrompts", OwnedVariant::from_bool(false)).map_err(refused)?;
        worker.set("ForceQuiet", OwnedVariant::from_bool(true)).map_err(refused)?;
    }

    let (done, finished) = mpsc::sync_channel(1);
    let (progress_made, _nobody_listens) = mpsc::sync_channel(1);
    let nothing = || RawFault::Refused(Some(fault(E_POINTER)));
    let completed = Callback::create(completed, done).ok_or_else(nothing)?;
    let progress = Callback::create(progress, progress_made).ok_or_else(nothing)?;
    let arguments = vec![
        variant_of(progress.as_ptr(), VT_UNKNOWN),
        variant_of(completed.as_ptr(), VT_UNKNOWN),
        OwnedVariant::new(),
    ];
    // From here on the machine may change.
    let job = worker.call(begin, arguments).map_err(refused)?;
    let lost = |error: Fault| RawFault::Lost(Some(error));
    let job = Object::from_variant(&job).map_err(|error| RawFault::Adrift(Some(error)))?;
    let mut looked = Instant::now();
    let mut told = false;
    wait_for(&job, &finished, request.number, abort, || {
        if request.watch_cost && !told && looked.elapsed() >= COST_INTERVAL {
            looked = Instant::now();
            // What cannot be read counts as costing money. A full channel is tried again.
            told = read_metered() != Some(false) && outbox.try_send(PatchEvent::Metered(request.number)).is_ok();
        }
    });
    let result = worker.call(end, vec![job.to_variant()]).and_then(|result| Object::from_variant(&result));
    let _ = job.call("CleanUp", Vec::new());
    let result = result.map_err(lost)?;

    let items = (0..order.updates.len()).map(|index| {
        let index = i32::try_from(index).unwrap_or(i32::MAX);
        let own = result.call("GetUpdateResult", vec![OwnedVariant::from_i32(index)]);
        // One that cannot be read has no result, and that is what its outcome says (`WU-32`).
        own.and_then(|own| Object::from_variant(&own)).map_or_else(
            |_| RawItem::default(),
            |own| RawItem {
                code: own.int("ResultCode"),
                hresult: own.int("HResult").map(i32::cast_unsigned),
                restart_required: if install { own.flag("RebootRequired") } else { Some(false) },
            },
        )
    });
    Ok(RawOperation {
        code: result.int("ResultCode"),
        items: items.collect(),
        restart_required: if install { result.flag("RebootRequired") } else { Some(false) },
    })
}

/// Prepares an operation, waits for the order, and carries it out. `false` if there is nobody left to tell.
pub(super) fn run(
    request: &WorkRequest,
    apartment: Result<ComApartmentGuard, WmiError>,
    abort: &AtomicU64,
    inbox: &Receiver<Command>,
    outbox: &SyncSender<PatchEvent>,
) -> bool {
    let number = request.number;
    let ready = |machine| PatchEvent::Ready(Box::new(RawReady { number, machine }));
    let _apartment = match apartment {
        Ok(apartment) => apartment,
        Err(error) => return outbox.send(ready(Err(fault_of(&error)))).is_ok(),
    };
    let prepared = match prepare(request, abort) {
        Ok((machine, prepared)) => {
            if outbox.send(ready(Ok(machine))).is_err() {
                return false;
            }
            prepared
        }
        Err(error) => return outbox.send(ready(Err(Some(error)))).is_ok(),
    };
    let order = loop {
        match inbox.recv() {
            Ok(Command::Go(order)) if order.number == number => break order,
            Ok(Command::StandDown(given_up)) if given_up == number => return true,
            // Left over from an earlier operation.
            Ok(Command::Go(_) | Command::StandDown(_)) => {}
            // Anything else means that the engine has moved on. Nothing was started, and nothing is.
            Ok(Command::Scan(..) | Command::Look(_) | Command::Hold(_) | Command::Work(_) | Command::NameBoot)
            | Err(_) => return false,
        }
    };
    let mut licences_accepted = Vec::new();
    let result = carry_out(request, &prepared, &order, abort, outbox, &mut licences_accepted);
    // The objects go before the apartment does.
    drop(prepared);
    let work = RawWork { number, result, licences_accepted, environment: read_environment(false) };
    outbox.send(PatchEvent::Worked(Box::new(work))).is_ok()
}
