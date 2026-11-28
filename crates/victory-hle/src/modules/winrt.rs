//! The Windows Runtime's base API off Windows (the `api-ms-win-core-winrt-*`
//! sets, and `combase.dll`, which `com` serves too under other names):
//! `HSTRING`s, initialisation (COM's apartments), activation of the classes
//! the title registers itself (no system class exists here), and error
//! origination, which is logged and not retained.
#![allow(non_snake_case)]
// Title code calls these through its import table, passing pointers the real
// API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
// Windows' own type names, so that signatures read as its documentation.
#![allow(clippy::upper_case_acronyms, non_camel_case_types)]

use std::alloc::Layout;
use std::ffi::c_void;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use super::com::{CoInitializeEx, CoUninitialize};
use super::xgameruntime::Guid;
use crate::{HleExport, HleModule, hle_export};

type HRESULT = i32;
type BOOL = i32;
type HSTRING = *mut Header;
type HSTRING_BUFFER = *mut Header;
/// `PFNGETACTIVATIONFACTORY`.
type GetFactory = extern "win64" fn(HSTRING, *mut *mut c_void) -> HRESULT;

const S_OK: HRESULT = 0;
const S_FALSE: HRESULT = 1;
const E_BOUNDS: HRESULT = 0x8000_000B_u32 as i32;
const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;
const E_INVALIDARG: HRESULT = 0x8007_0057_u32 as i32;
const E_OUTOFMEMORY: HRESULT = 0x8007_000E_u32 as i32;
const REGDB_E_CLASSNOTREG: HRESULT = 0x8004_0154_u32 as i32;

const RO_INIT_SINGLETHREADED: u32 = 0;
const RO_INIT_MULTITHREADED: u32 = 1;
const COINIT_APARTMENTTHREADED: u32 = 2;
const COINIT_MULTITHREADED: u32 = 0;

/// `HSTRING_HEADER`'s flag of a string reference (the caller owns the
/// text).
const REFERENCE: u32 = 1;

/// `HSTRING_HEADER` as x64 lays it out; what an `HSTRING` points at.
#[repr(C)]
pub struct Header {
    flags: u32,
    /// In units, without the NUL.
    length: u32,
    padding: [u32; 2],
    data: *const u16,
}

const _: () = assert!(std::mem::size_of::<Header>() == 24);

/// A string of ours: one `std::alloc` block holding this, then the units
/// and a NUL; its layout follows from its length ([`layout`]).
#[repr(C)]
struct Heap {
    header: Header,
    refs: AtomicI32,
}

/// The units start after the [`Heap`] part.
const UNITS: usize = std::mem::size_of::<Heap>();

fn layout(length: u32) -> Option<Layout> {
    let units = (length as usize).checked_add(1)?.checked_mul(2)?;
    Layout::from_size_align(UNITS.checked_add(units)?, std::mem::align_of::<Heap>()).ok()
}

/// A new string of ours of `length` units (zeroed) and a NUL, 1 reference.
fn allocate(length: u32) -> Result<*mut Heap, HRESULT> {
    let layout = layout(length).ok_or(E_OUTOFMEMORY)?;
    // SAFETY: the layout is not zero-sized.
    let block = unsafe { std::alloc::alloc_zeroed(layout) }.cast::<Heap>();
    if block.is_null() {
        return Err(E_OUTOFMEMORY);
    }
    // SAFETY: a new block of the layout: the `Heap` part, then the units.
    unsafe {
        let data = block.cast::<u8>().add(UNITS).cast::<u16>();
        block.write(Heap {
            header: Header {
                flags: 0,
                length,
                padding: [0; 2],
                data,
            },
            refs: AtomicI32::new(1),
        });
    }
    Ok(block)
}

/// Frees a string of ours, whatever its count.
///
/// # Safety
/// `string` is a live string of [`allocate`].
unsafe fn free(string: *mut Heap) {
    // SAFETY: the caller's string; its layout follows from its length.
    unsafe {
        if let Some(layout) = layout((*string).header.length) {
            std::alloc::dealloc(string.cast(), layout);
        }
    }
}

/// A string of ours holding `units`; null for none.
fn create(units: &[u16]) -> Result<HSTRING, HRESULT> {
    if units.is_empty() {
        return Ok(std::ptr::null_mut());
    }
    let length = u32::try_from(units.len()).map_err(|_| E_OUTOFMEMORY)?;
    let string = allocate(length)?;
    // SAFETY: a new string of `length` units.
    unsafe {
        let data = (*string).header.data.cast_mut();
        std::ptr::copy_nonoverlapping(units.as_ptr(), data, units.len());
    }
    Ok(string.cast())
}

/// The units of a string (none for null).
fn units<'a>(string: HSTRING) -> &'a [u16] {
    if string.is_null() {
        return &[];
    }
    // SAFETY: the title's string: a header of ours or its own reference
    // header, whose text it keeps alive while it uses the string.
    unsafe {
        let header = &*string;
        if header.data.is_null() || header.length == 0 {
            return &[];
        }
        std::slice::from_raw_parts(header.data, header.length as usize)
    }
}

fn is_reference(string: HSTRING) -> bool {
    // SAFETY: a non-null string's header (see `units`).
    !string.is_null() && unsafe { (*string).flags } & REFERENCE != 0
}

/// Writes the result of `make` to `out`.
fn output(out: *mut HSTRING, make: impl FnOnce() -> Result<HSTRING, HRESULT>) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let (string, hr) = match make() {
        Ok(string) => (string, S_OK),
        Err(hr) => (std::ptr::null_mut(), hr),
    };
    // SAFETY: checked non-null; the title's output.
    unsafe { out.write(string) };
    hr
}

// Strings.

/// A string of ours copying `length` units of `source`.
pub extern "win64" fn WindowsCreateString(
    source: *const u16,
    length: u32,
    out: *mut HSTRING,
) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    if length != 0 && source.is_null() {
        return E_POINTER;
    }
    output(out, || {
        if length == 0 {
            return Ok(std::ptr::null_mut());
        }
        // SAFETY: checked non-null; the title's `length` units.
        create(unsafe { std::slice::from_raw_parts(source, length as usize) })
    })
}

/// A string over the caller's NUL-terminated text, in the caller's header.
pub extern "win64" fn WindowsCreateStringReference(
    source: *const u16,
    length: u32,
    header: *mut Header,
    out: *mut HSTRING,
) -> HRESULT {
    if header.is_null() || out.is_null() || (source.is_null() && length != 0) {
        return E_INVALIDARG;
    }
    // SAFETY: the title's text of `length` units and its NUL.
    if !source.is_null() && unsafe { *source.add(length as usize) } != 0 {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; the title's header and output.
    unsafe {
        header.write(Header {
            flags: REFERENCE,
            length,
            padding: [0; 2],
            data: source,
        });
        out.write(if length == 0 {
            std::ptr::null_mut()
        } else {
            header
        });
    }
    S_OK
}

/// One reference fewer to a string of ours; nothing for null or a
/// reference.
pub extern "win64" fn WindowsDeleteString(string: HSTRING) -> HRESULT {
    if string.is_null() || is_reference(string) {
        return S_OK;
    }
    let heap = string.cast::<Heap>();
    // SAFETY: a string of ours, alive while it has references.
    if unsafe { (*heap).refs.fetch_sub(1, Ordering::AcqRel) } == 1 {
        // SAFETY: that was the last reference.
        unsafe { free(heap) };
    }
    S_OK
}

/// A reference more to a string of ours; a copy of ours of a reference.
pub extern "win64" fn WindowsDuplicateString(string: HSTRING, out: *mut HSTRING) -> HRESULT {
    output(out, || {
        if string.is_null() {
            return Ok(string);
        }
        if is_reference(string) {
            return create(units(string));
        }
        // SAFETY: a string of ours (see `WindowsDeleteString`).
        unsafe {
            (*string.cast::<Heap>())
                .refs
                .fetch_add(1, Ordering::Relaxed)
        };
        Ok(string)
    })
}

/// The text of the empty string.
static EMPTY: [u16; 1] = [0];

/// The text and its length; the empty text for null.
pub extern "win64" fn WindowsGetStringRawBuffer(string: HSTRING, length: *mut u32) -> *const u16 {
    let (data, len) = if string.is_null() {
        (EMPTY.as_ptr(), 0)
    } else {
        // SAFETY: a non-null string's header (see `units`).
        unsafe { ((*string).data, (*string).length) }
    };
    if !length.is_null() {
        // SAFETY: checked non-null; the title's output.
        unsafe { length.write(len) };
    }
    data
}

pub extern "win64" fn WindowsGetStringLen(string: HSTRING) -> u32 {
    units(string).len() as u32
}

pub extern "win64" fn WindowsIsStringEmpty(string: HSTRING) -> BOOL {
    BOOL::from(units(string).is_empty())
}

pub extern "win64" fn WindowsStringHasEmbeddedNull(string: HSTRING, has: *mut BOOL) -> HRESULT {
    if has.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; the title's output.
    unsafe { has.write(BOOL::from(units(string).contains(&0))) };
    S_OK
}

/// By code unit: -1, 0 or 1.
pub extern "win64" fn WindowsCompareStringOrdinal(
    a: HSTRING,
    b: HSTRING,
    result: *mut i32,
) -> HRESULT {
    if result.is_null() {
        return E_INVALIDARG;
    }
    let order = units(a).cmp(units(b)) as i32;
    // SAFETY: checked non-null; the title's output.
    unsafe { result.write(order) };
    S_OK
}

pub extern "win64" fn WindowsConcatString(a: HSTRING, b: HSTRING, out: *mut HSTRING) -> HRESULT {
    output(out, || create(&[units(a), units(b)].concat()))
}

/// From `start` to the end; `E_BOUNDS` past it.
pub extern "win64" fn WindowsSubstring(string: HSTRING, start: u32, out: *mut HSTRING) -> HRESULT {
    let text = units(string);
    output(out, || match text.get(start as usize..) {
        Some(part) => create(part),
        None => Err(E_BOUNDS),
    })
}

/// `length` units from `start`; `E_BOUNDS` past the end.
pub extern "win64" fn WindowsSubstringWithSpecifiedLength(
    string: HSTRING,
    start: u32,
    length: u32,
    out: *mut HSTRING,
) -> HRESULT {
    let text = units(string);
    let (start, length) = (start as usize, length as usize);
    output(out, || {
        match text.get(start..start.saturating_add(length)) {
            Some(part) => create(part),
            None => Err(E_BOUNDS),
        }
    })
}

/// Every `old` replaced by `new`; an empty `old` is `E_INVALIDARG`.
pub extern "win64" fn WindowsReplaceString(
    string: HSTRING,
    old: HSTRING,
    new: HSTRING,
    out: *mut HSTRING,
) -> HRESULT {
    let (text, old, new) = (units(string), units(old), units(new));
    output(out, || {
        if old.is_empty() {
            return Err(E_INVALIDARG);
        }
        let mut result = Vec::with_capacity(text.len());
        let mut i = 0;
        while i < text.len() {
            if text[i..].starts_with(old) {
                result.extend_from_slice(new);
                i += old.len();
            } else {
                result.push(text[i]);
                i += 1;
            }
        }
        create(&result)
    })
}

/// The units of `trim` removed from the start; an empty `trim` is
/// `E_INVALIDARG`.
pub extern "win64" fn WindowsTrimStringStart(
    string: HSTRING,
    trim: HSTRING,
    out: *mut HSTRING,
) -> HRESULT {
    let (text, trim) = (units(string), units(trim));
    output(out, || {
        if trim.is_empty() {
            return Err(E_INVALIDARG);
        }
        let start = text
            .iter()
            .position(|u| !trim.contains(u))
            .unwrap_or(text.len());
        create(&text[start..])
    })
}

/// See [`WindowsTrimStringStart`]: from the end.
pub extern "win64" fn WindowsTrimStringEnd(
    string: HSTRING,
    trim: HSTRING,
    out: *mut HSTRING,
) -> HRESULT {
    let (text, trim) = (units(string), units(trim));
    output(out, || {
        if trim.is_empty() {
            return Err(E_INVALIDARG);
        }
        let end = text
            .iter()
            .rposition(|u| !trim.contains(u))
            .map_or(0, |i| i + 1);
        create(&text[..end])
    })
}

/// A string of ours of `length` units for the caller to fill: its text and
/// the string itself as the buffer.
pub extern "win64" fn WindowsPreallocateStringBuffer(
    length: u32,
    chars: *mut *mut u16,
    buffer: *mut HSTRING_BUFFER,
) -> HRESULT {
    if chars.is_null() || buffer.is_null() {
        return E_POINTER;
    }
    match allocate(length) {
        // SAFETY: checked non-null; the title's outputs.
        Ok(string) => unsafe {
            chars.write((*string).header.data.cast_mut());
            buffer.write(string.cast());
            S_OK
        },
        Err(hr) => hr,
    }
}

/// The buffer as a string, its NUL still in place.
pub extern "win64" fn WindowsPromoteStringBuffer(
    buffer: HSTRING_BUFFER,
    out: *mut HSTRING,
) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    if buffer.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: a buffer of `WindowsPreallocateStringBuffer`: its text has
    // room for the NUL.
    let terminated = unsafe { *(*buffer).data.add((*buffer).length as usize) } == 0;
    if !terminated {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; the title's output.
    unsafe { out.write(buffer) };
    S_OK
}

/// Frees a buffer that was not promoted.
pub extern "win64" fn WindowsDeleteStringBuffer(buffer: HSTRING_BUFFER) -> HRESULT {
    if !buffer.is_null() {
        // SAFETY: a buffer of `WindowsPreallocateStringBuffer`.
        unsafe { free(buffer.cast()) };
    }
    S_OK
}

// Initialisation and activation.

/// COM's apartment of the kind: `S_OK`, `S_FALSE` again,
/// `RPC_E_CHANGED_MODE` for the other kind.
pub extern "win64" fn RoInitialize(init_type: u32) -> HRESULT {
    match init_type {
        RO_INIT_SINGLETHREADED => CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED),
        RO_INIT_MULTITHREADED => CoInitializeEx(std::ptr::null_mut(), COINIT_MULTITHREADED),
        _ => E_INVALIDARG,
    }
}

pub extern "win64" fn RoUninitialize() {
    CoUninitialize();
}

/// The title's own classes, by registration cookie.
static FACTORIES: Mutex<Vec<(usize, Vec<(String, GetFactory)>)>> = Mutex::new(Vec::new());
static NEXT_COOKIE: AtomicUsize = AtomicUsize::new(1);

fn text(string: HSTRING) -> String {
    String::from_utf16_lossy(units(string))
}

/// Keeps the classes and their factory callbacks under a new cookie.
pub extern "win64" fn RoRegisterActivationFactories(
    ids: *const HSTRING,
    callbacks: *const GetFactory,
    count: u32,
    cookie: *mut usize,
) -> HRESULT {
    if cookie.is_null() || (count != 0 && (ids.is_null() || callbacks.is_null())) {
        return E_INVALIDARG;
    }
    let classes = (0..count as usize)
        // SAFETY: the title's arrays of `count` entries, checked non-null.
        .map(|i| unsafe { (text(*ids.add(i)), *callbacks.add(i)) })
        .collect();
    let id = NEXT_COOKIE.fetch_add(1, Ordering::Relaxed);
    let mut factories = FACTORIES.lock().unwrap_or_else(PoisonError::into_inner);
    factories.push((id, classes));
    // SAFETY: checked non-null; the title's output.
    unsafe { cookie.write(id) };
    S_OK
}

pub extern "win64" fn RoRevokeActivationFactories(cookie: usize) {
    let mut factories = FACTORIES.lock().unwrap_or_else(PoisonError::into_inner);
    factories.retain(|(id, _)| *id != cookie);
}

/// Logs `what` at `message` the first time it is seen.
fn warn_once(what: String, message: &str) {
    static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let mut seen = SEEN.lock().unwrap_or_else(PoisonError::into_inner);
    if !seen.contains(&what) {
        tracing::warn!(what, "{message}");
        seen.push(what);
    }
}

/// Method `slot` of a COM interface.
///
/// # Safety
/// `object` is a live interface pointer and `F` the slot's signature.
unsafe fn method<F: Copy>(object: *mut c_void, slot: usize) -> F {
    // SAFETY: the caller's interface: its first word is its method table.
    unsafe {
        let table = *object.cast::<*const usize>();
        std::mem::transmute_copy(&*table.add(slot))
    }
}

/// The factory of a registered class (an `IActivationFactory` reference
/// for the caller), or `REGDB_E_CLASSNOTREG`.
fn factory(class: HSTRING) -> Result<*mut c_void, HRESULT> {
    let name = text(class);
    let callback = {
        let factories = FACTORIES.lock().unwrap_or_else(PoisonError::into_inner);
        let mut classes = factories.iter().rev().flat_map(|(_, classes)| classes);
        classes.find(|(n, _)| *n == name).map(|&(_, f)| f)
    };
    let Some(callback) = callback else {
        warn_once(name, "a WinRT class that is not here (no system classes)");
        return Err(REGDB_E_CLASSNOTREG);
    };
    let mut factory = std::ptr::null_mut();
    let hr = callback(class, &mut factory);
    if hr < 0 {
        return Err(hr);
    }
    if factory.is_null() {
        return Err(E_POINTER);
    }
    Ok(factory)
}

type QueryInterface = extern "win64" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HRESULT;
type Release = extern "win64" fn(*mut c_void) -> u32;
type ActivateInstance = extern "win64" fn(*mut c_void, *mut *mut c_void) -> HRESULT;

/// The registered class's factory as `iid`.
pub extern "win64" fn RoGetActivationFactory(
    class: HSTRING,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: checked non-null; the title's output.
    unsafe { out.write(std::ptr::null_mut()) };
    match factory(class) {
        // SAFETY: the factory the class's callback handed out: slots 0 and
        // 2 are `QueryInterface` and `Release`.
        Ok(factory) => unsafe {
            let hr = method::<QueryInterface>(factory, 0)(factory, iid, out);
            method::<Release>(factory, 2)(factory);
            hr
        },
        Err(hr) => hr,
    }
}

/// A new instance of a registered class, by its factory's
/// `ActivateInstance` (slot 6: after IUnknown's and IInspectable's three).
pub extern "win64" fn RoActivateInstance(class: HSTRING, out: *mut *mut c_void) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: checked non-null; the title's output.
    unsafe { out.write(std::ptr::null_mut()) };
    match factory(class) {
        // SAFETY: an `IActivationFactory` of the class's callback.
        Ok(factory) => unsafe {
            let hr = method::<ActivateInstance>(factory, 6)(factory, out);
            method::<Release>(factory, 2)(factory);
            hr
        },
        Err(hr) => hr,
    }
}

/// One apartment identifier per thread (the multi-threaded apartment's
/// too).
fn apartment() -> u64 {
    u64::from(super::win32::handles::GetCurrentThreadId()) | 1 << 32
}

/// Accepted; never called back (apartments end with their threads).
pub extern "win64" fn RoRegisterForApartmentShutdown(
    _callback: *mut c_void,
    identifier: *mut u64,
    cookie: *mut usize,
) -> HRESULT {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    if identifier.is_null() || cookie.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; the title's outputs.
    unsafe {
        identifier.write(apartment());
        cookie.write(NEXT.fetch_add(1, Ordering::Relaxed));
    }
    S_OK
}

pub extern "win64" fn RoUnregisterForApartmentShutdown(_cookie: usize) -> HRESULT {
    S_OK
}

pub extern "win64" fn RoGetApartmentIdentifier(id: *mut u64) -> HRESULT {
    if id.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; the title's output.
    unsafe { id.write(apartment()) };
    S_OK
}

// Errors.

/// Logs an originated error, once per (code, message).
fn originated(hr: HRESULT, message: String) -> BOOL {
    let code = format!("{:#010x}", hr as u32);
    warn_once(
        format!("{code} {message}"),
        "the title originated a WinRT error",
    );
    1
}

/// `length` units of `message`, or up to its NUL for 0.
fn message_w(length: u32, message: *const u16) -> String {
    if message.is_null() {
        return String::new();
    }
    // SAFETY: the title's text, of `length` units or NUL-terminated.
    unsafe {
        let len = match length {
            0 => (0..).take_while(|&i| *message.add(i) != 0).count(),
            n => n as usize,
        };
        String::from_utf16_lossy(std::slice::from_raw_parts(message, len))
    }
}

/// Logged (these say what failed); not retained.
pub extern "win64" fn RoOriginateError(hr: HRESULT, message: HSTRING) -> BOOL {
    originated(hr, text(message))
}

/// See [`RoOriginateError`].
pub extern "win64" fn RoOriginateErrorW(hr: HRESULT, length: u32, message: *const u16) -> BOOL {
    originated(hr, message_w(length, message))
}

/// See [`RoOriginateError`]: the exception is not retained (no `AddRef`).
pub extern "win64" fn RoOriginateLanguageException(
    hr: HRESULT,
    message: HSTRING,
    _exception: *mut c_void,
) -> BOOL {
    originated(hr, text(message))
}

pub extern "win64" fn RoTransformError(_old: HRESULT, _new: HRESULT, _message: HSTRING) -> BOOL {
    1
}

pub extern "win64" fn RoTransformErrorW(
    _old: HRESULT,
    _new: HRESULT,
    _length: u32,
    _message: *const u16,
) -> BOOL {
    1
}

/// None is retained: `S_FALSE`, null.
pub extern "win64" fn GetRestrictedErrorInfo(info: *mut *mut c_void) -> HRESULT {
    if info.is_null() {
        return E_POINTER;
    }
    // SAFETY: checked non-null; the title's output.
    unsafe { info.write(std::ptr::null_mut()) };
    S_FALSE
}

/// Not retained; no reference is taken.
pub extern "win64" fn SetRestrictedErrorInfo(_info: *mut c_void) -> HRESULT {
    S_OK
}

pub extern "win64" fn RoCaptureErrorContext(_hr: HRESULT) -> HRESULT {
    S_OK
}

pub extern "win64" fn RoGetErrorReportingFlags(flags: *mut u32) -> HRESULT {
    if flags.is_null() {
        return E_POINTER;
    }
    // SAFETY: checked non-null; the title's output.
    unsafe { flags.write(0) };
    S_OK
}

pub extern "win64" fn RoSetErrorReportingFlags(_flags: u32) -> HRESULT {
    S_OK
}

pub extern "win64" fn RoReportUnhandledError(_info: *mut c_void) -> HRESULT {
    S_OK
}

pub extern "win64" fn IsErrorPropagationEnabled() -> BOOL {
    0
}

pub extern "win64" fn RoClearError() {}

/// Ends the process as `__fastfail` does, with
/// `STATUS_FAIL_FAST_EXCEPTION`; no exit hooks run.
pub extern "win64" fn RoFailFastWithErrorContext(hr: HRESULT) -> ! {
    tracing::error!(
        hr = format_args!("{:#010x}", hr as u32),
        "the title failed fast (RoFailFastWithErrorContext)"
    );
    // SAFETY: null record and context: a `STATUS_FAIL_FAST_EXCEPTION`
    // reported as unhandled, as `__fastfail` ends the process.
    unsafe { victory_loader::seh::fail_fast(std::ptr::null(), std::ptr::null()) }
}

fn exports() -> Vec<HleExport> {
    vec![
        hle_export!(WindowsCreateString),
        hle_export!(WindowsCreateStringReference),
        hle_export!(WindowsDeleteString),
        hle_export!(WindowsDuplicateString),
        hle_export!(WindowsGetStringRawBuffer),
        hle_export!(WindowsGetStringLen),
        hle_export!(WindowsIsStringEmpty),
        hle_export!(WindowsStringHasEmbeddedNull),
        hle_export!(WindowsCompareStringOrdinal),
        hle_export!(WindowsConcatString),
        hle_export!(WindowsSubstring),
        hle_export!(WindowsSubstringWithSpecifiedLength),
        hle_export!(WindowsReplaceString),
        hle_export!(WindowsTrimStringStart),
        hle_export!(WindowsTrimStringEnd),
        hle_export!(WindowsPreallocateStringBuffer),
        hle_export!(WindowsPromoteStringBuffer),
        hle_export!(WindowsDeleteStringBuffer),
        hle_export!(RoInitialize),
        hle_export!(RoUninitialize),
        hle_export!(RoRegisterActivationFactories),
        hle_export!(RoRevokeActivationFactories),
        hle_export!(RoGetActivationFactory),
        hle_export!(RoActivateInstance),
        hle_export!(RoRegisterForApartmentShutdown),
        hle_export!(RoUnregisterForApartmentShutdown),
        hle_export!(RoGetApartmentIdentifier),
        hle_export!(RoOriginateError),
        hle_export!(RoOriginateErrorW),
        hle_export!(RoOriginateLanguageException),
        hle_export!(RoTransformError),
        hle_export!(RoTransformErrorW),
        hle_export!(GetRestrictedErrorInfo),
        hle_export!(SetRestrictedErrorInfo),
        hle_export!(RoCaptureErrorContext),
        hle_export!(RoGetErrorReportingFlags),
        hle_export!(RoSetErrorReportingFlags),
        hle_export!(RoReportUnhandledError),
        hle_export!(IsErrorPropagationEnabled),
        hle_export!(RoClearError),
        hle_export!(RoFailFastWithErrorContext),
    ]
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "winrt",
        dlls: &["api-ms-win-core-winrt-*", "combase.dll"],
        exports: exports(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use super::*;
    use crate::modules::xgameruntime::Methods;

    fn w(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn make(text: &str) -> HSTRING {
        let units = w(text);
        let mut out = std::ptr::dangling_mut();
        assert_eq!(
            WindowsCreateString(units.as_ptr(), units.len() as u32, &mut out),
            S_OK
        );
        out
    }

    fn refs(string: HSTRING) -> i32 {
        // SAFETY: a string of ours.
        unsafe { (*string.cast::<Heap>()).refs.load(Ordering::Relaxed) }
    }

    fn read(string: HSTRING) -> String {
        String::from_utf16(units(string)).unwrap()
    }

    #[test]
    fn strings_count_their_references() {
        let a = make("text");
        assert_eq!(refs(a), 1);
        let mut b = std::ptr::null_mut();
        assert_eq!(WindowsDuplicateString(a, &mut b), S_OK);
        assert_eq!((b, refs(a)), (a, 2));
        assert_eq!(WindowsDeleteString(b), S_OK);
        assert_eq!(refs(a), 1);

        let source: Vec<u16> = w("ref").into_iter().chain(Some(0)).collect();
        // SAFETY: zero is a value of every field.
        let mut header: Header = unsafe { std::mem::zeroed() };
        let mut r = std::ptr::null_mut();
        assert_eq!(
            WindowsCreateStringReference(source.as_ptr(), 3, &mut header, &mut r),
            S_OK
        );
        assert_eq!(r, &raw mut header);
        assert_eq!(read(r), "ref");
        let unterminated = w("refs");
        assert_eq!(
            WindowsCreateStringReference(unterminated.as_ptr(), 3, &mut header, &mut r),
            E_INVALIDARG
        );
        let mut r = &raw mut header;
        let mut copy = std::ptr::null_mut();
        assert_eq!(WindowsDuplicateString(r, &mut copy), S_OK);
        assert_ne!(copy, r, "a reference is copied");
        assert_eq!((read(copy), refs(copy)), ("ref".to_owned(), 1));
        assert_eq!(WindowsDeleteString(r), S_OK);
        assert_eq!(WindowsDeleteString(copy), S_OK);
        assert_eq!(WindowsDeleteString(a), S_OK);
        let empty = [0u16];
        assert_eq!(
            WindowsCreateStringReference(empty.as_ptr(), 0, &mut header, &mut r),
            S_OK
        );
        assert!(r.is_null());

        let mut out = std::ptr::dangling_mut();
        assert_eq!(WindowsCreateString(std::ptr::null(), 0, &mut out), S_OK);
        assert!(out.is_null());
        assert_eq!(
            WindowsCreateString(std::ptr::null(), 2, &mut out),
            E_POINTER
        );
        assert_eq!(
            WindowsCreateString(std::ptr::null(), 0, std::ptr::null_mut()),
            E_INVALIDARG
        );
        let mut len = 9;
        let data = WindowsGetStringRawBuffer(std::ptr::null_mut(), &mut len);
        // SAFETY: the empty text.
        assert_eq!((unsafe { *data }, len), (0, 0));
        assert_eq!(WindowsIsStringEmpty(std::ptr::null_mut()), 1);
    }

    #[test]
    fn strings_compare_concatenate_and_cut() {
        let (a, b) = (make("abc"), make("abd"));
        let mut order = 9;
        assert_eq!(WindowsCompareStringOrdinal(a, b, &mut order), S_OK);
        assert_eq!(order, -1);
        assert_eq!(WindowsCompareStringOrdinal(b, a, &mut order), S_OK);
        assert_eq!(order, 1);
        assert_eq!(WindowsCompareStringOrdinal(a, a, &mut order), S_OK);
        assert_eq!(order, 0);
        assert_eq!(
            WindowsCompareStringOrdinal(std::ptr::null_mut(), a, &mut order),
            S_OK
        );
        assert_eq!(order, -1);

        let mut joined = std::ptr::null_mut();
        assert_eq!(WindowsConcatString(a, b, &mut joined), S_OK);
        assert_eq!(read(joined), "abcabd");
        assert_eq!(WindowsGetStringLen(joined), 6);
        let mut part = std::ptr::null_mut();
        assert_eq!(WindowsSubstring(joined, 4, &mut part), S_OK);
        assert_eq!(read(part), "bd");
        WindowsDeleteString(part);
        assert_eq!(WindowsSubstring(joined, 6, &mut part), S_OK);
        assert!(part.is_null());
        assert_eq!(WindowsSubstring(joined, 7, &mut part), E_BOUNDS);
        assert_eq!(
            WindowsSubstringWithSpecifiedLength(joined, 1, 3, &mut part),
            S_OK
        );
        assert_eq!(read(part), "bca");
        WindowsDeleteString(part);
        assert_eq!(
            WindowsSubstringWithSpecifiedLength(joined, 4, 3, &mut part),
            E_BOUNDS
        );
        let (old, new) = (make("ab"), make("X"));
        assert_eq!(WindowsReplaceString(joined, old, new, &mut part), S_OK);
        assert_eq!(read(part), "XcXd");
        WindowsDeleteString(part);
        let trim = make("ad");
        assert_eq!(WindowsTrimStringStart(joined, trim, &mut part), S_OK);
        assert_eq!(read(part), "bcabd");
        WindowsDeleteString(part);
        assert_eq!(WindowsTrimStringEnd(joined, trim, &mut part), S_OK);
        assert_eq!(read(part), "abcab");
        WindowsDeleteString(part);
        let mut has = 9;
        assert_eq!(WindowsStringHasEmbeddedNull(joined, &mut has), S_OK);
        assert_eq!(has, 0);
        for s in [a, b, joined, old, new, trim] {
            WindowsDeleteString(s);
        }
    }

    #[test]
    fn buffers_are_preallocated_and_promoted() {
        let (mut chars, mut buffer) = (std::ptr::null_mut(), std::ptr::null_mut());
        assert_eq!(
            WindowsPreallocateStringBuffer(3, &mut chars, &mut buffer),
            S_OK
        );
        // SAFETY: room for 3 units.
        unsafe { std::ptr::copy_nonoverlapping(w("abc").as_ptr(), chars, 3) };
        let mut string = std::ptr::null_mut();
        assert_eq!(WindowsPromoteStringBuffer(buffer, &mut string), S_OK);
        assert_eq!(read(string), "abc");
        WindowsDeleteString(string);
        assert_eq!(
            WindowsPreallocateStringBuffer(2, &mut chars, &mut buffer),
            S_OK
        );
        // SAFETY: the NUL overwritten.
        unsafe { chars.add(2).write(u16::from(b'!')) };
        assert_eq!(
            WindowsPromoteStringBuffer(buffer, &mut string),
            E_INVALIDARG
        );
        assert_eq!(WindowsDeleteStringBuffer(buffer), S_OK);
    }

    #[test]
    fn initialisation_is_com_s() {
        std::thread::spawn(|| {
            assert_eq!(RoInitialize(1), S_OK);
            assert_eq!(RoInitialize(1), S_FALSE);
            assert_eq!(RoInitialize(0), 0x8001_0106_u32 as i32);
            RoUninitialize();
            RoUninitialize();
            let (mut a, mut b, mut cookie) = (0, 0, 0);
            assert_eq!(RoGetApartmentIdentifier(&mut a), S_OK);
            let null = std::ptr::null_mut();
            assert_eq!(
                RoRegisterForApartmentShutdown(null, &mut b, &mut cookie),
                S_OK
            );
            assert_eq!(a, b);
            assert_eq!(a >> 32, 1);
            assert_eq!(RoUnregisterForApartmentShutdown(cookie), S_OK);
        })
        .join()
        .unwrap();
    }

    /// A test factory: `QueryInterface` answers anything with itself;
    /// `ActivateInstance` hands out [`INSTANCE`].
    #[repr(C)]
    struct Object {
        vtable: *const *const (),
        refs: AtomicU32,
    }

    // SAFETY: the table is a static array of function addresses.
    unsafe impl Sync for Object {}

    extern "win64" fn query(this: *mut Object, _: *const Guid, out: *mut *mut c_void) -> HRESULT {
        add_ref(this);
        // SAFETY: the caller's output.
        unsafe { out.write(this.cast()) };
        S_OK
    }

    extern "win64" fn add_ref(this: *mut Object) -> u32 {
        // SAFETY: a test object.
        unsafe { (*this).refs.fetch_add(1, Ordering::Relaxed) + 1 }
    }

    extern "win64" fn release(this: *mut Object) -> u32 {
        // SAFETY: a test object.
        unsafe { (*this).refs.fetch_sub(1, Ordering::Relaxed) - 1 }
    }

    extern "win64" fn activate(_: *mut Object, out: *mut *mut c_void) -> HRESULT {
        add_ref((&raw const INSTANCE).cast_mut());
        // SAFETY: the caller's output.
        unsafe { out.write((&raw const INSTANCE).cast_mut().cast()) };
        S_OK
    }

    static FACTORY_METHODS: Methods<7> = Methods([
        query as *const (),
        add_ref as *const (),
        release as *const (),
        std::ptr::null(),
        std::ptr::null(),
        std::ptr::null(),
        activate as *const (),
    ]);

    static FACTORY: Object = Object {
        vtable: FACTORY_METHODS.0.as_ptr(),
        refs: AtomicU32::new(1),
    };
    static INSTANCE: Object = Object {
        vtable: FACTORY_METHODS.0.as_ptr(),
        refs: AtomicU32::new(1),
    };

    extern "win64" fn get_factory(_class: HSTRING, out: *mut *mut c_void) -> HRESULT {
        add_ref((&raw const FACTORY).cast_mut());
        // SAFETY: the caller's output.
        unsafe { out.write((&raw const FACTORY).cast_mut().cast()) };
        S_OK
    }

    #[test]
    fn registered_factories_activate() {
        let class = make("Test.Class");
        let callbacks: [GetFactory; 1] = [get_factory];
        let mut cookie = 0;
        assert_eq!(
            RoRegisterActivationFactories(&class, callbacks.as_ptr(), 1, &mut cookie),
            S_OK
        );
        let iid_unknown = Guid::new(0, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
        let mut out = std::ptr::null_mut();
        assert_eq!(RoGetActivationFactory(class, &iid_unknown, &mut out), S_OK);
        assert_eq!(out, (&raw const FACTORY).cast_mut().cast());
        assert_eq!(FACTORY.refs.load(Ordering::Relaxed), 2, "the caller's");
        release(out.cast());
        assert_eq!(RoActivateInstance(class, &mut out), S_OK);
        assert_eq!(out, (&raw const INSTANCE).cast_mut().cast());
        assert_eq!(FACTORY.refs.load(Ordering::Relaxed), 1);
        assert_eq!(INSTANCE.refs.load(Ordering::Relaxed), 2);
        release(out.cast());

        let other = make("Windows.Other");
        assert_eq!(
            RoGetActivationFactory(other, &iid_unknown, &mut out),
            REGDB_E_CLASSNOTREG
        );
        assert!(out.is_null());
        assert_eq!(RoActivateInstance(other, &mut out), REGDB_E_CLASSNOTREG);
        RoRevokeActivationFactories(cookie);
        assert_eq!(
            RoGetActivationFactory(class, &iid_unknown, &mut out),
            REGDB_E_CLASSNOTREG
        );
        WindowsDeleteString(class);
        WindowsDeleteString(other);
    }

    #[test]
    fn errors_are_logged_not_retained() {
        let mut info = std::ptr::dangling_mut();
        assert_eq!(GetRestrictedErrorInfo(&mut info), S_FALSE);
        assert!(info.is_null());
        assert_eq!(SetRestrictedErrorInfo(std::ptr::null_mut()), S_OK);
        let message = make("what failed");
        assert_eq!(RoOriginateError(E_INVALIDARG, message), 1);
        let wide: Vec<u16> = w("again").into_iter().chain(Some(0)).collect();
        assert_eq!(RoOriginateErrorW(E_INVALIDARG, 0, wide.as_ptr()), 1);
        assert_eq!(RoTransformError(E_INVALIDARG, E_BOUNDS, message), 1);
        let mut flags = 9;
        assert_eq!(RoGetErrorReportingFlags(&mut flags), S_OK);
        assert_eq!(flags, 0);
        assert_eq!(IsErrorPropagationEnabled(), 0);
        WindowsDeleteString(message);
    }

    #[test]
    fn every_export_is_listed() {
        assert_eq!(exports().len(), 41);
    }
}
