//! The process's command line and start-up information, and the thread's
//! stack bounds (`api-ms-win-core-processenvironment-*`,
//! `api-ms-win-core-processthreads-*`): what MSVC's start-up code asks for
//! before `main`. Also the process's environment block, thread attribute
//! lists, `EncodePointer` and `FlushProcessWriteBuffers`.
//!
//! Limits: the environment block is ours and starts empty (nothing reads
//! the host's); the C runtime's `_putenv` family writes through to it, as
//! the UCRT does, but `getenv` reads the C runtime's own copy, which does
//! not see `SetEnvironmentVariable` (as on Windows). An attribute list is
//! kept and ignored (`CreateRemoteThreadEx` takes none of it).
//! `FlushProcessWriteBuffers` is a sequentially consistent fence: Windows
//! interrupts every processor, which we cannot.
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]
// Windows' own type names, so that signatures read as its documentation.
#![allow(clippy::upper_case_acronyms)]

use std::collections::BTreeMap;
use std::ffi::{c_char, c_void};
use std::mem::size_of;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::handles::{ERROR_INVALID_PARAMETER, set_last_error};
use crate::modules::ucrt::runtime::{__p__acmdln, __p__wcmdln};
use crate::modules::ucrt::string::{narrow_bytes, wide_units};
use crate::{HleExport, hle_export};

type BOOL = i32;

const TRUE: BOOL = 1;
const FALSE: BOOL = 0;

/// A device attached to the system is not functioning: a full attribute
/// list.
const ERROR_GEN_FAILURE: u32 = 31;
/// The buffer is too small: an attribute list's size is the answer.
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
/// No environment variable of that name.
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;

/// The command line as the C runtime's `_wcmdln`: the program's path in the
/// title's form and its arguments, quoted as `CommandLineToArgvW` reads
/// them.
pub extern "win64" fn GetCommandLineW() -> *mut u16 {
    // SAFETY: `__p__wcmdln` gives the address of the runtime's pointer.
    unsafe { *__p__wcmdln() }
}

/// See [`GetCommandLineW`].
pub extern "win64" fn GetCommandLineA() -> *mut c_char {
    // SAFETY: as above.
    unsafe { *__p__acmdln() }
}

/// `STARTUPINFOW` and `STARTUPINFOA` (the same layout on x64, 104 bytes).
#[repr(C)]
pub struct StartupInfo {
    pub cb: u32,
    pad: u32,
    pub reserved: usize,
    pub desktop: usize,
    pub title: usize,
    pub x: u32,
    pub y: u32,
    pub x_size: u32,
    pub y_size: u32,
    pub x_count_chars: u32,
    pub y_count_chars: u32,
    pub fill_attribute: u32,
    pub flags: u32,
    pub show_window: u16,
    pub reserved2: u16,
    pad2: u32,
    pub reserved2_pointer: usize,
    pub std_input: usize,
    pub std_output: usize,
    pub std_error: usize,
}

const _: () = assert!(size_of::<StartupInfo>() == 104);

/// Everything zero but `cb`: no window position, no `STARTF_USESHOWWINDOW`
/// (so `__scrt_get_show_window_mode` gives `SW_SHOWDEFAULT`), no redirected
/// standard handles (the console streams are the title's own).
fn startup_info(info: *mut StartupInfo) {
    if info.is_null() {
        return;
    }
    // SAFETY: zero is a value of every field.
    let mut value: StartupInfo = unsafe { std::mem::zeroed() };
    value.cb = size_of::<StartupInfo>() as u32;
    // SAFETY: checked non-null; the title's structure.
    unsafe { info.write_unaligned(value) };
}

pub extern "win64" fn GetStartupInfoW(info: *mut StartupInfo) {
    startup_info(info);
}

pub extern "win64" fn GetStartupInfoA(info: *mut StartupInfo) {
    startup_info(info);
}

/// The calling thread's stack, as its TEB has it: `StackLimit` (the lowest
/// address) and `StackBase` (one past the highest).
pub extern "win64" fn GetCurrentThreadStackLimits(low: *mut usize, high: *mut usize) {
    let teb = victory_loader::teb::current_teb()
        .unwrap_or_else(victory_loader::teb::attach_current_thread);
    // SAFETY: our TEB: `StackBase` at 0x08 and `StackLimit` at 0x10.
    let (base, limit) = unsafe {
        let words = teb as *const u64;
        (*words.add(1) as usize, *words.add(2) as usize)
    };
    if !low.is_null() {
        // SAFETY: checked non-null; the title's output.
        unsafe { low.write_unaligned(limit) };
    }
    if !high.is_null() {
        // SAFETY: as above.
        unsafe { high.write_unaligned(base) };
    }
}

// Thread attribute lists.

/// An attribute list's header: entries in use, entries it has room for.
#[repr(C)]
#[derive(Clone, Copy)]
struct AttributeList {
    present: u32,
    count: u32,
    capacity: u32,
    pad: u32,
}

/// One attribute: its id, the size of its value and the value's address.
#[repr(C)]
#[derive(Clone, Copy)]
struct AttributeEntry {
    attribute: usize,
    size: usize,
    value: usize,
}

const _: () = assert!(size_of::<AttributeList>() == 16 && size_of::<AttributeEntry>() == 24);

/// The bytes a list of `count` attributes takes.
fn attribute_list_size(count: u32) -> usize {
    size_of::<AttributeList>() + size_of::<AttributeEntry>() * count as usize
}

/// Makes `list` a list with room for `count` attributes; with a null list
/// or a `*size` too small, FALSE and `ERROR_INSUFFICIENT_BUFFER` with the
/// size needed in `*size` (the protocol: ask, allocate, call again).
pub extern "win64" fn InitializeProcThreadAttributeList(
    list: *mut c_void,
    count: u32,
    _flags: u32,
    size: *mut usize,
) -> BOOL {
    if size.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    let needed = attribute_list_size(count);
    // SAFETY: checked non-null; the title's size.
    let given = unsafe { size.read_unaligned() };
    // SAFETY: as above.
    unsafe { size.write_unaligned(needed) };
    if list.is_null() || given < needed {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    let header = AttributeList {
        present: 0,
        count: 0,
        capacity: count,
        pad: 0,
    };
    // SAFETY: the title's buffer of `needed` bytes at least.
    unsafe { list.cast::<AttributeList>().write_unaligned(header) };
    TRUE
}

/// Appends an attribute to the list (FALSE and `ERROR_GEN_FAILURE` when it
/// is full); the previous value and the return size are not used.
pub extern "win64" fn UpdateProcThreadAttribute(
    list: *mut c_void,
    _flags: u32,
    attribute: usize,
    value: *mut c_void,
    size: usize,
    _previous: *mut c_void,
    _return_size: *mut usize,
) -> BOOL {
    if list.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    let header = list.cast::<AttributeList>();
    // SAFETY: a list `InitializeProcThreadAttributeList` made.
    let mut fields = unsafe { header.read_unaligned() };
    if fields.count >= fields.capacity {
        set_last_error(ERROR_GEN_FAILURE);
        return FALSE;
    }
    let entry = AttributeEntry {
        attribute,
        size,
        value: value as usize,
    };
    // SAFETY: entry `count` is below `capacity`, inside the list.
    unsafe {
        let entries = header.add(1).cast::<AttributeEntry>();
        entries.add(fields.count as usize).write_unaligned(entry);
    }
    fields.count += 1;
    fields.present |= 1;
    // SAFETY: as above.
    unsafe { header.write_unaligned(fields) };
    TRUE
}

/// Nothing to free: the title owns the list's memory.
pub extern "win64" fn DeleteProcThreadAttributeList(_list: *mut c_void) {}

/// Makes this thread's writes visible to every processor: a sequentially
/// consistent fence (Windows interrupts every processor; we cannot).
pub extern "win64" fn FlushProcessWriteBuffers() {
    std::sync::atomic::fence(Ordering::SeqCst);
}

// Pointer encoding.

/// The process's cookie for `EncodePointer`: random, non-zero, fixed at
/// first use.
fn cookie() -> usize {
    static COOKIE: AtomicUsize = AtomicUsize::new(0);
    let known = COOKIE.load(Ordering::Acquire);
    if known != 0 {
        return known;
    }
    // Random bytes as `CoCreateGuid` gets them, mixed with the clock and an
    // address should that fail.
    let mut guid = std::mem::MaybeUninit::<crate::modules::xgameruntime::Guid>::zeroed();
    crate::modules::rpcrt4::UuidCreate(guid.as_mut_ptr());
    // SAFETY: 16 bytes, zeroed or filled.
    let [a, b] = unsafe { guid.as_ptr().cast::<[u64; 2]>().read_unaligned() };
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let place = &raw const guid as u64;
    let mixed = (a ^ b.rotate_left(17) ^ clock.rotate_left(31) ^ place) as usize;
    let fresh = if mixed == 0 {
        0x5649_4354_4f52_5900
    } else {
        mixed
    };
    match COOKIE.compare_exchange(0, fresh, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => fresh,
        Err(other) => other,
    }
}

/// The pointer XORed with the process's cookie.
pub extern "win64" fn EncodePointer(pointer: *mut c_void) -> *mut c_void {
    (pointer as usize ^ cookie()) as *mut c_void
}

/// The inverse of [`EncodePointer`], which is the same operation.
pub extern "win64" fn DecodePointer(pointer: *mut c_void) -> *mut c_void {
    EncodePointer(pointer)
}

// The environment block.

/// The process's environment variables: by upper-case name, the name as
/// set and the value. Empty at start.
static ENVIRONMENT: Mutex<BTreeMap<String, (String, String)>> = Mutex::new(BTreeMap::new());

fn environment() -> MutexGuard<'static, BTreeMap<String, (String, String)>> {
    ENVIRONMENT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A variable's value; none when it is not set.
pub(crate) fn environment_variable(name: &str) -> Option<String> {
    environment()
        .get(&name.to_uppercase())
        .map(|(_, value)| value.clone())
}

/// Sets a variable (a `None` value removes it); the error code for an empty
/// name or one with `=` after its first character, and for removing one
/// that is not set. The C runtime's `_putenv` family calls this too.
pub(crate) fn set_environment_variable(name: &str, value: Option<&str>) -> Result<(), u32> {
    if name.is_empty() || name.chars().skip(1).any(|c| c == '=') {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let key = name.to_uppercase();
    let mut environment = environment();
    match value {
        Some(value) => {
            environment.insert(key, (name.to_owned(), value.to_owned()));
            Ok(())
        }
        None => environment
            .remove(&key)
            .map(drop)
            .ok_or(ERROR_ENVVAR_NOT_FOUND),
    }
}

/// `GetEnvironmentVariable`'s contract over a value's units (no NUL): the
/// length without the NUL when it fits in `size`, else the length with it;
/// 0 and `ERROR_ENVVAR_NOT_FOUND` when not set.
fn copy_value<T: Copy + Default>(value: Option<Vec<T>>, buffer: *mut T, size: u32) -> u32 {
    let Some(units) = value else {
        set_last_error(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    };
    let len = units.len() as u32;
    if buffer.is_null() || size <= len {
        return len + 1;
    }
    // SAFETY: the title's buffer of `size` (more than `len`) units.
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), buffer, units.len());
        buffer.add(units.len()).write(T::default());
    }
    len
}

/// A title's wide string; none for null.
fn wide(text: *const u16) -> Option<String> {
    // SAFETY: the title's NUL-terminated string, if non-null.
    (!text.is_null()).then(|| String::from_utf16_lossy(unsafe { wide_units(text) }))
}

/// A title's narrow string (UTF-8, as our ANSI code page); none for null.
fn narrow(text: *const c_char) -> Option<String> {
    // SAFETY: the title's NUL-terminated string, if non-null.
    (!text.is_null()).then(|| String::from_utf8_lossy(unsafe { narrow_bytes(text) }).into_owned())
}

/// A variable's value into `buffer` of `size` units (see [`copy_value`]).
pub extern "win64" fn GetEnvironmentVariableW(
    name: *const u16,
    buffer: *mut u16,
    size: u32,
) -> u32 {
    let Some(name) = wide(name) else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let value = environment_variable(&name).map(|v| v.encode_utf16().collect());
    copy_value(value, buffer, size)
}

/// See [`GetEnvironmentVariableW`]; in bytes.
pub extern "win64" fn GetEnvironmentVariableA(
    name: *const c_char,
    buffer: *mut c_char,
    size: u32,
) -> u32 {
    let Some(name) = narrow(name) else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let value = environment_variable(&name).map(String::into_bytes);
    copy_value(value, buffer.cast::<u8>(), size)
}

/// Sets a variable, or removes it for a null `value` (FALSE and
/// `ERROR_ENVVAR_NOT_FOUND` when it was not set); an empty name or one with
/// `=` after its first character is `ERROR_INVALID_PARAMETER`.
fn set_variable(name: Option<String>, value: Option<String>) -> BOOL {
    let Some(name) = name else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    };
    match set_environment_variable(&name, value.as_deref()) {
        Ok(()) => TRUE,
        Err(code) => {
            set_last_error(code);
            FALSE
        }
    }
}

/// See [`set_variable`].
pub extern "win64" fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> BOOL {
    set_variable(wide(name), wide(value))
}

/// See [`set_variable`].
pub extern "win64" fn SetEnvironmentVariableA(name: *const c_char, value: *const c_char) -> BOOL {
    set_variable(narrow(name), narrow(value))
}

pub(crate) fn exports() -> Vec<HleExport> {
    vec![
        hle_export!(GetCommandLineW),
        hle_export!(GetCommandLineA),
        hle_export!(GetStartupInfoW),
        hle_export!(GetStartupInfoA),
        hle_export!(GetCurrentThreadStackLimits),
        hle_export!(InitializeProcThreadAttributeList),
        hle_export!(UpdateProcThreadAttribute),
        hle_export!(DeleteProcThreadAttributeList),
        hle_export!(FlushProcessWriteBuffers),
        hle_export!(EncodePointer),
        hle_export!(DecodePointer),
        hle_export!(GetEnvironmentVariableW),
        hle_export!(GetEnvironmentVariableA),
        hle_export!(SetEnvironmentVariableW),
        hle_export!(SetEnvironmentVariableA),
    ]
}

#[cfg(test)]
mod tests {
    use super::super::handles::CloseHandle;
    use super::super::handles::last_error;
    use super::super::sync::{WAIT_OBJECT_0, WaitForSingleObject};
    use super::super::threads::CreateThread;
    use super::*;

    #[test]
    fn command_line_startup_info_and_stack_limits() {
        victory_loader::teb::attach_current_thread();
        let line = GetCommandLineW();
        assert!(!line.is_null());
        // SAFETY: the runtime's pointer.
        assert_eq!(line, unsafe { *__p__wcmdln() });
        assert!(!GetCommandLineA().is_null());
        // SAFETY: zero is a value of every field.
        let mut info: StartupInfo = unsafe { std::mem::zeroed() };
        info.flags = 0xFFFF;
        GetStartupInfoW(&mut info);
        assert_eq!((info.cb, info.flags, info.show_window), (104, 0, 0));
        let (mut low, mut high) = (0usize, 0usize);
        GetCurrentThreadStackLimits(&mut low, &mut high);
        let here = &raw const low as usize;
        assert!(low < here && here < high, "{low:#x} {here:#x} {high:#x}");
    }

    /// The thread's stack when a commit size is given: a megabyte at least,
    /// as Windows reserves; with the reservation flag, the size itself.
    #[test]
    fn a_commit_size_reserves_a_megabyte() {
        static SIZE: AtomicUsize = AtomicUsize::new(0);
        extern "win64" fn measure(_: *mut c_void) -> u32 {
            let (mut low, mut high) = (0usize, 0usize);
            GetCurrentThreadStackLimits(&mut low, &mut high);
            SIZE.store(high - low, Ordering::Release);
            0
        }
        victory_loader::teb::attach_current_thread();
        let mut id = 0;
        let thread = CreateThread(
            std::ptr::null_mut(),
            64 * 1024,
            measure as *mut c_void,
            std::ptr::null_mut(),
            0,
            &mut id,
        );
        assert!(!thread.is_null());
        assert_eq!(WaitForSingleObject(thread, 5000), WAIT_OBJECT_0);
        assert_eq!(CloseHandle(thread), 1);
        assert!(
            SIZE.load(Ordering::Acquire) >= 1 << 20,
            "{:#x}",
            SIZE.load(Ordering::Acquire)
        );
    }

    fn null<T>() -> *mut T {
        std::ptr::null_mut()
    }

    fn w(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    #[test]
    fn attribute_lists_are_asked_for_made_and_filled() {
        victory_loader::teb::attach_current_thread();
        let mut size = 0usize;
        assert_eq!(
            InitializeProcThreadAttributeList(null(), 1, 0, &mut size),
            FALSE
        );
        assert_eq!(last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(size, 16 + 24);
        let mut small = size - 1;
        let mut list = vec![0u64; size / 8];
        let at = list.as_mut_ptr().cast::<c_void>();
        assert_eq!(
            InitializeProcThreadAttributeList(at, 1, 0, &mut small),
            FALSE
        );
        assert_eq!(InitializeProcThreadAttributeList(at, 1, 0, &mut size), TRUE);
        let mut value = 7usize;
        let value_at = (&raw mut value).cast::<c_void>();
        assert_eq!(
            UpdateProcThreadAttribute(at, 0, 0x2_0000, value_at, 8, null(), null()),
            TRUE
        );
        assert_eq!(list[0], 1 | 1 << 32);
        assert_eq!((list[2], list[3], list[4]), (0x2_0000, 8, value_at as u64));
        assert_eq!(
            UpdateProcThreadAttribute(at, 0, 0x2_0001, value_at, 8, null(), null()),
            FALSE
        );
        assert_eq!(last_error(), ERROR_GEN_FAILURE);
        DeleteProcThreadAttributeList(at);
    }

    #[test]
    fn environment_variables_are_set_read_and_removed() {
        victory_loader::teb::attach_current_thread();
        let name = w("Victory_Test_Env");
        let other_case = w("VICTORY_TEST_ENV");
        assert_eq!(GetEnvironmentVariableW(name.as_ptr(), null(), 0), 0);
        assert_eq!(last_error(), ERROR_ENVVAR_NOT_FOUND);
        let abc = w("abc");
        assert_eq!(SetEnvironmentVariableW(name.as_ptr(), abc.as_ptr()), TRUE);
        assert_eq!(GetEnvironmentVariableW(other_case.as_ptr(), null(), 0), 4);
        let mut small = [0u16; 3];
        assert_eq!(
            GetEnvironmentVariableW(name.as_ptr(), small.as_mut_ptr(), 3),
            4
        );
        let mut buffer = [0xFFFFu16; 8];
        assert_eq!(
            GetEnvironmentVariableW(other_case.as_ptr(), buffer.as_mut_ptr(), 8),
            3
        );
        assert_eq!(&buffer[..4], &abc[..]);
        let mut bytes = [0 as c_char; 8];
        let lower = c"victory_test_env";
        assert_eq!(
            GetEnvironmentVariableA(lower.as_ptr(), bytes.as_mut_ptr(), 8),
            3
        );
        assert_eq!(SetEnvironmentVariableW(name.as_ptr(), null()), TRUE);
        assert_eq!(GetEnvironmentVariableW(name.as_ptr(), null(), 0), 0);
        assert_eq!(SetEnvironmentVariableW(name.as_ptr(), null()), FALSE);
        assert_eq!(last_error(), ERROR_ENVVAR_NOT_FOUND);
        assert_eq!(SetEnvironmentVariableW(w("").as_ptr(), abc.as_ptr()), FALSE);
        assert_eq!(last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(
            SetEnvironmentVariableA(c"A=B".as_ptr(), c"x".as_ptr()),
            FALSE
        );
        assert_eq!(last_error(), ERROR_INVALID_PARAMETER);

        // The C runtime writes through.
        let entry = c"VICTORY_TEST_V=1";
        assert_eq!(crate::modules::ucrt::locale::_putenv(entry.as_ptr()), 0);
        let mut bytes = [0 as c_char; 8];
        let name = c"VICTORY_TEST_V";
        assert_eq!(
            GetEnvironmentVariableA(name.as_ptr(), bytes.as_mut_ptr(), 8),
            1
        );
        assert_eq!(bytes[0], b'1' as c_char);
    }

    #[test]
    fn pointers_are_encoded_and_decoded() {
        let pointer = 0x1234_5678usize as *mut c_void;
        let encoded = EncodePointer(pointer);
        assert_ne!(encoded, pointer);
        assert_eq!(DecodePointer(encoded), pointer);
        assert_eq!(EncodePointer(pointer), encoded);
    }

    #[test]
    fn every_export_is_listed() {
        assert_eq!(exports().len(), 15);
    }
}
