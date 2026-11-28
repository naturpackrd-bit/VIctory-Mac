//! Event Tracing for Windows off Windows (the `api-ms-win-eventing-*` sets,
//! and `advapi32.dll`, which exports the same functions): no trace session
//! exists here, so none ever enables a provider. Providers register, get a
//! handle and write into nothing; their enable callbacks are never called.
#![allow(non_snake_case)]
// Title code calls these through its import table, passing pointers the real
// API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
// Windows' own type names, so that signatures read as its documentation.
#![allow(clippy::upper_case_acronyms)]
// Windows' signatures, as they are.
#![allow(clippy::too_many_arguments)]

use std::cell::Cell;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};

use super::win32::handles::set_last_error;
use super::xgameruntime::Guid;
use crate::{HleExport, hle_export};

type BOOL = i32;

const ERROR_SUCCESS: u32 = 0;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;

const EVENT_ACTIVITY_CTRL_GET_ID: u32 = 1;
const EVENT_ACTIVITY_CTRL_SET_ID: u32 = 2;
const EVENT_ACTIVITY_CTRL_CREATE_ID: u32 = 3;
const EVENT_ACTIVITY_CTRL_GET_SET_ID: u32 = 4;
const EVENT_ACTIVITY_CTRL_CREATE_SET_ID: u32 = 5;

/// `INVALID_HANDLE_VALUE` as a trace logger handle.
const INVALID_TRACE_HANDLE: u64 = u64::MAX;

const ZERO: Guid = Guid::new(0, 0, 0, [0; 8]);

/// The next registration handle, of both kinds; never 0.
static NEXT: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// The thread's current activity id.
    static ACTIVITY: Cell<Guid> = const { Cell::new(ZERO) };
}

/// A new registration handle written to `out`; `ERROR_INVALID_PARAMETER`
/// for a null `out`.
fn register(out: *mut u64) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; the title's output.
    unsafe { out.write_unaligned(NEXT.fetch_add(1, Ordering::Relaxed)) };
    ERROR_SUCCESS
}

// Manifest-based providers.

/// A handle from a counter; the callback is never called (no session
/// enables us).
pub extern "win64" fn EventRegister(
    _provider_id: *const Guid,
    _enable_callback: *const c_void,
    _callback_context: *mut c_void,
    reg_handle: *mut u64,
) -> u32 {
    register(reg_handle)
}

pub extern "win64" fn EventUnregister(reg_handle: u64) -> u32 {
    if reg_handle == 0 {
        return ERROR_INVALID_HANDLE;
    }
    ERROR_SUCCESS
}

/// Traits and the like are accepted and not kept.
pub extern "win64" fn EventSetInformation(
    _reg_handle: u64,
    _class: u32,
    _info: *const c_void,
    _size: u32,
) -> u32 {
    ERROR_SUCCESS
}

/// Nothing listens: nothing is written.
pub extern "win64" fn EventWrite(
    _reg_handle: u64,
    _descriptor: *const c_void,
    _count: u32,
    _data: *const c_void,
) -> u32 {
    ERROR_SUCCESS
}

/// See [`EventWrite`].
pub extern "win64" fn EventWriteTransfer(
    _reg_handle: u64,
    _descriptor: *const c_void,
    _activity_id: *const Guid,
    _related_id: *const Guid,
    _count: u32,
    _data: *const c_void,
) -> u32 {
    ERROR_SUCCESS
}

/// See [`EventWrite`].
pub extern "win64" fn EventWriteEx(
    _reg_handle: u64,
    _descriptor: *const c_void,
    _filter: u64,
    _flags: u32,
    _activity_id: *const Guid,
    _related_id: *const Guid,
    _count: u32,
    _data: *const c_void,
) -> u32 {
    ERROR_SUCCESS
}

/// See [`EventWrite`].
pub extern "win64" fn EventWriteString(
    _reg_handle: u64,
    _level: u8,
    _keyword: u64,
    _string: *const u16,
) -> u32 {
    ERROR_SUCCESS
}

/// No session enables any event.
pub extern "win64" fn EventEnabled(_reg_handle: u64, _descriptor: *const c_void) -> BOOL {
    0
}

/// See [`EventEnabled`].
pub extern "win64" fn EventProviderEnabled(_reg_handle: u64, _level: u8, _keyword: u64) -> BOOL {
    0
}

/// The thread's activity id: read, stored, created (`CoCreateGuid`'s
/// generator) or swapped.
pub extern "win64" fn EventActivityIdControl(code: u32, activity_id: *mut Guid) -> u32 {
    if activity_id.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let new = || {
        let mut guid = ZERO;
        super::rpcrt4::UuidCreate(&mut guid);
        guid
    };
    // SAFETY: checked non-null; the title's GUID, read and written.
    unsafe {
        match code {
            EVENT_ACTIVITY_CTRL_GET_ID => activity_id.write_unaligned(ACTIVITY.get()),
            EVENT_ACTIVITY_CTRL_SET_ID => ACTIVITY.set(activity_id.read_unaligned()),
            EVENT_ACTIVITY_CTRL_CREATE_ID => activity_id.write_unaligned(new()),
            EVENT_ACTIVITY_CTRL_GET_SET_ID => {
                let given = activity_id.read_unaligned();
                activity_id.write_unaligned(ACTIVITY.replace(given));
            }
            EVENT_ACTIVITY_CTRL_CREATE_SET_ID => {
                let created = new();
                ACTIVITY.set(created);
                activity_id.write_unaligned(created);
            }
            _ => return ERROR_INVALID_PARAMETER,
        }
    }
    ERROR_SUCCESS
}

// Classic providers.

/// A handle from the same counter as [`EventRegister`]'s.
pub extern "win64" fn RegisterTraceGuidsW(
    _callback: *const c_void,
    _context: *mut c_void,
    _control_guid: *const Guid,
    _guid_count: u32,
    _trace_guid_reg: *mut c_void,
    _mof_image_path: *const u16,
    _mof_resource_name: *const u16,
    reg_handle: *mut u64,
) -> u32 {
    register(reg_handle)
}

/// See [`RegisterTraceGuidsW`].
pub extern "win64" fn RegisterTraceGuidsA(
    _callback: *const c_void,
    _context: *mut c_void,
    _control_guid: *const Guid,
    _guid_count: u32,
    _trace_guid_reg: *mut c_void,
    _mof_image_path: *const i8,
    _mof_resource_name: *const i8,
    reg_handle: *mut u64,
) -> u32 {
    register(reg_handle)
}

pub extern "win64" fn UnregisterTraceGuids(_reg_handle: u64) -> u32 {
    ERROR_SUCCESS
}

/// Only an enabling session has a logger handle; there is none.
pub extern "win64" fn GetTraceLoggerHandle(_buffer: *mut c_void) -> u64 {
    set_last_error(ERROR_INVALID_PARAMETER);
    INVALID_TRACE_HANDLE
}

/// See [`GetTraceLoggerHandle`].
pub extern "win64" fn GetTraceEnableFlags(_handle: u64) -> u32 {
    0
}

/// See [`GetTraceLoggerHandle`].
pub extern "win64" fn GetTraceEnableLevel(_handle: u64) -> u8 {
    0
}

/// Variadic in C: the arguments past these four are not read.
pub extern "win64" fn TraceMessage(
    _handle: u64,
    _flags: u32,
    _guid: *const Guid,
    _number: u16,
) -> u32 {
    ERROR_SUCCESS
}

/// See [`EventWrite`].
pub extern "win64" fn TraceEvent(_handle: u64, _header: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

/// Also part of the module that serves `advapi32.dll`.
pub(crate) fn exports() -> Vec<HleExport> {
    vec![
        hle_export!(EventRegister),
        hle_export!(EventUnregister),
        hle_export!(EventSetInformation),
        hle_export!(EventWrite),
        hle_export!(EventWriteTransfer),
        hle_export!(EventWriteEx),
        hle_export!(EventWriteString),
        hle_export!(EventEnabled),
        hle_export!(EventProviderEnabled),
        hle_export!(EventActivityIdControl),
        hle_export!(RegisterTraceGuidsW),
        hle_export!(RegisterTraceGuidsA),
        hle_export!(UnregisterTraceGuids),
        hle_export!(GetTraceLoggerHandle),
        hle_export!(GetTraceEnableFlags),
        hle_export!(GetTraceEnableLevel),
        hle_export!(TraceMessage),
        hle_export!(TraceEvent),
    ]
}

pub(crate) fn module() -> crate::HleModule {
    crate::HleModule {
        name: "etw",
        dlls: &["api-ms-win-eventing-*"],
        exports: exports(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::win32::handles::last_error;

    fn null<T>() -> *mut T {
        std::ptr::null_mut()
    }

    fn none<T>() -> *const T {
        std::ptr::null()
    }

    #[test]
    fn providers_register_write_and_unregister() {
        let (mut a, mut b) = (0, 0);
        assert_eq!(EventRegister(none(), none(), null(), &mut a), ERROR_SUCCESS);
        assert_eq!(EventRegister(none(), none(), null(), &mut b), ERROR_SUCCESS);
        assert!(a != 0 && b != 0 && a != b);
        assert_eq!(
            EventRegister(none(), none(), null(), std::ptr::null_mut()),
            ERROR_INVALID_PARAMETER
        );
        assert_eq!(EventSetInformation(a, 2, none(), 0), ERROR_SUCCESS);
        assert_eq!(EventWrite(a, none(), 0, none()), ERROR_SUCCESS);
        assert_eq!(
            EventWriteTransfer(a, none(), none(), none(), 0, none()),
            ERROR_SUCCESS
        );
        assert_eq!(
            EventWriteEx(a, none(), 0, 0, none(), none(), 0, none()),
            ERROR_SUCCESS
        );
        assert_eq!(EventWriteString(a, 4, 0, none()), ERROR_SUCCESS);
        assert_eq!(EventEnabled(a, none()), 0);
        assert_eq!(EventProviderEnabled(a, 5, u64::MAX), 0);
        assert_eq!(EventUnregister(a), ERROR_SUCCESS);
        assert_eq!(EventUnregister(0), ERROR_INVALID_HANDLE);
    }

    #[test]
    fn activity_ids_are_created_and_round_trip() {
        std::thread::spawn(|| {
            let mut id = Guid::new(9, 9, 9, [9; 8]);
            assert_eq!(EventActivityIdControl(1, &mut id), ERROR_SUCCESS);
            assert_eq!(id, ZERO, "zero at start");
            assert_eq!(EventActivityIdControl(3, &mut id), ERROR_SUCCESS);
            let created = id;
            assert_ne!(created, ZERO);
            assert_eq!(EventActivityIdControl(2, &mut id), ERROR_SUCCESS);
            let mut read = ZERO;
            assert_eq!(EventActivityIdControl(1, &mut read), ERROR_SUCCESS);
            assert_eq!(read, created);
            let mut swap = Guid::new(1, 2, 3, [4; 8]);
            assert_eq!(EventActivityIdControl(4, &mut swap), ERROR_SUCCESS);
            assert_eq!(swap, created);
            assert_eq!(EventActivityIdControl(1, &mut read), ERROR_SUCCESS);
            assert_eq!(read, Guid::new(1, 2, 3, [4; 8]));
            let mut fresh = ZERO;
            assert_eq!(EventActivityIdControl(5, &mut fresh), ERROR_SUCCESS);
            assert_ne!(fresh, ZERO);
            assert_eq!(EventActivityIdControl(1, &mut read), ERROR_SUCCESS);
            assert_eq!(read, fresh);
            assert_eq!(
                EventActivityIdControl(6, &mut read),
                ERROR_INVALID_PARAMETER
            );
        })
        .join()
        .unwrap();
    }

    #[test]
    fn classic_providers_have_their_values() {
        victory_loader::teb::attach_current_thread();
        let mut handle = 0;
        let w = RegisterTraceGuidsW(
            none(),
            null(),
            none(),
            0,
            null(),
            none(),
            none(),
            &mut handle,
        );
        assert_eq!(w, ERROR_SUCCESS);
        assert_ne!(handle, 0);
        let mut other = 0;
        let a = RegisterTraceGuidsA(
            none(),
            null(),
            none(),
            0,
            null(),
            none(),
            none(),
            &mut other,
        );
        assert_eq!(a, ERROR_SUCCESS);
        assert_ne!(other, handle);
        assert_eq!(GetTraceLoggerHandle(null()), u64::MAX);
        assert_eq!(last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(GetTraceEnableFlags(handle), 0);
        assert_eq!(GetTraceEnableLevel(handle), 0);
        assert_eq!(TraceMessage(handle, 0, none(), 1), ERROR_SUCCESS);
        assert_eq!(TraceEvent(handle, null()), ERROR_SUCCESS);
        assert_eq!(UnregisterTraceGuids(handle), ERROR_SUCCESS);
    }

    #[test]
    fn every_export_is_listed() {
        assert_eq!(exports().len(), 18);
    }
}
