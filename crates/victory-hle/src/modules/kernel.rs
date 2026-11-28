//! Overrides of shared Windows APIs whose console meaning differs.
//!
//! Only the differences live here; everything else passes through to the
//! host (see `HostPolicy`).
#![allow(non_snake_case)]
// Title code calls these through its import table, passing pointers the real
// API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, c_char, c_void};

use crate::{HleModule, HostPolicy, hle_export, registry, runtime};

/// `GetModuleHandleW(NULL)` must return the title's image, not our exe;
/// title images and our console modules are found by name.
pub extern "win64" fn GetModuleHandleW(name: *const u16) -> *mut c_void {
    if name.is_null() {
        return runtime::main_image().unwrap_or(0) as *mut c_void;
    }
    find_module(&wide(name), false).unwrap_or_else(|| host::get_module_handle_w(name))
}

/// See [`GetModuleHandleW`].
pub extern "win64" fn GetModuleHandleA(name: *const u8) -> *mut c_void {
    if name.is_null() {
        return runtime::main_image().unwrap_or(0) as *mut c_void;
    }
    find_module(&narrow(name), false).unwrap_or_else(|| host::get_module_handle_a(name))
}

/// Off Windows, where the host has none: the module `name` names (as
/// [`GetModuleHandleW`]), or with `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS`
/// the image holding the address `name` is. Reference counts are not kept:
/// title images stay loaded.
#[cfg(not(windows))]
pub extern "win64" fn GetModuleHandleExW(
    flags: u32,
    name: *const u16,
    out: *mut *mut c_void,
) -> i32 {
    module_handle_ex(flags, name.cast(), out, || GetModuleHandleW(name))
}

/// See [`GetModuleHandleExW`].
#[cfg(not(windows))]
pub extern "win64" fn GetModuleHandleExA(
    flags: u32,
    name: *const u8,
    out: *mut *mut c_void,
) -> i32 {
    module_handle_ex(flags, name.cast(), out, || GetModuleHandleA(name))
}

/// `GetModuleHandleEx`'s body; `by_name` looks the name up.
#[cfg(not(windows))]
fn module_handle_ex(
    flags: u32,
    name: *const c_void,
    out: *mut *mut c_void,
    by_name: impl FnOnce() -> *mut c_void,
) -> i32 {
    use crate::modules::win32::handles::{ERROR_INVALID_PARAMETER, set_last_error};
    const PIN: u32 = 1;
    const UNCHANGED_REFCOUNT: u32 = 2;
    const FROM_ADDRESS: u32 = 4;
    if out.is_null() || flags & (PIN | UNCHANGED_REFCOUNT) == PIN | UNCHANGED_REFCOUNT {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let module = if flags & FROM_ADDRESS != 0 {
        // A title image holding the address, else the pseudo module of one
        // of our exports (a title passing `&GetProcAddress` to find
        // kernel32).
        victory_loader::images::find(name as usize)
            .map(|image| image.base as *mut c_void)
            .or_else(|| {
                registry()
                    .iter()
                    .find(|m| m.exports.iter().any(|e| e.address == name as usize))
                    .map(handle)
            })
            .unwrap_or(std::ptr::null_mut())
    } else {
        by_name()
    };
    // SAFETY: checked non-null; the title's output.
    unsafe { out.write(module) };
    if module.is_null() {
        set_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    1
}

/// A NUL-terminated string from the title.
fn narrow(text: *const u8) -> String {
    // SAFETY: the title passes a NUL-terminated string.
    unsafe { CStr::from_ptr(text.cast()) }
        .to_string_lossy()
        .into_owned()
}

/// See [`narrow`].
fn wide(text: *const u16) -> String {
    // SAFETY: the title passes a NUL-terminated string.
    unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
}

/// A title image's path is its original file, not our cache copy;
/// `NULL` means the title's exe.
pub extern "win64" fn GetModuleFileNameW(module: *mut c_void, out: *mut u16, size: u32) -> u32 {
    let Some(path) = title_path(module) else {
        return host::get_module_file_name_w(module, out, size);
    };
    let wide: Vec<u16> = path.encode_utf16().collect();
    copy_truncated(&wide, title_buffer(out, size))
}

/// See [`GetModuleFileNameW`].
pub extern "win64" fn GetModuleFileNameA(module: *mut c_void, out: *mut u8, size: u32) -> u32 {
    let Some(path) = title_path(module) else {
        return host::get_module_file_name_a(module, out, size);
    };
    copy_truncated(path.as_bytes(), title_buffer(out, size))
}

/// The title's buffer of `size` elements; none for a null pointer (a slice
/// may not start at null, even an empty one, so `(NULL, 0)` would be
/// undefined behaviour).
fn title_buffer<'a, T>(out: *mut T, size: u32) -> &'a mut [T] {
    if out.is_null() {
        return &mut [];
    }
    // SAFETY: the title passes a buffer of `size` elements.
    unsafe { std::slice::from_raw_parts_mut(out, size as usize) }
}

fn title_path(module: *mut c_void) -> Option<String> {
    let base = if module.is_null() {
        runtime::main_image()?
    } else {
        module as usize
    };
    Some(runtime::image_path(base)?.to_string_lossy().into_owned())
}

/// `GetModuleFileName`'s contract: copy with a NUL; if it does not fit,
/// truncate to the buffer, report `ERROR_INSUFFICIENT_BUFFER` and return
/// the buffer size.
fn copy_truncated<T: Copy + Default>(text: &[T], out: &mut [T]) -> u32 {
    let Some(room) = out.len().checked_sub(1) else {
        host::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    };
    let n = text.len().min(room);
    out[..n].copy_from_slice(&text[..n]);
    out[n] = T::default();
    if n < text.len() {
        host::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return out.len() as u32;
    }
    n as u32
}

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Console-only DLLs we implement load as a pseudo handle (titles load
/// `xgameruntime.dll` this way), the title's DLLs as the images we map
/// (on first use if nothing imports them); anything else loads on the host.
pub extern "win64" fn LoadLibraryExA(
    name: *const u8,
    file: *mut c_void,
    flags: u32,
) -> *mut c_void {
    if !name.is_null()
        && let Some(handle) = find_module(&narrow(name), runs_code(flags))
    {
        return handle;
    }
    host::load_library_ex_a(name, file, flags)
}

/// See [`LoadLibraryExA`].
pub extern "win64" fn LoadLibraryExW(
    name: *const u16,
    file: *mut c_void,
    flags: u32,
) -> *mut c_void {
    if !name.is_null()
        && let Some(handle) = find_module(&wide(name), runs_code(flags))
    {
        return handle;
    }
    host::load_library_ex_w(name, file, flags)
}

/// False for loads as data or resources (`DONT_RESOLVE_DLL_REFERENCES`,
/// `LOAD_LIBRARY_AS_DATAFILE(_EXCLUSIVE)`, `AS_IMAGE_RESOURCE`): those run
/// no code, so a title DLL we have not mapped can go to the host.
fn runs_code(flags: u32) -> bool {
    flags & (0x1 | 0x2 | 0x20 | 0x40) == 0
}

pub extern "win64" fn LoadLibraryA(name: *const u8) -> *mut c_void {
    LoadLibraryExA(name, std::ptr::null_mut(), 0)
}

pub extern "win64" fn LoadLibraryW(name: *const u16) -> *mut c_void {
    LoadLibraryExW(name, std::ptr::null_mut(), 0)
}

/// Looks up our implementations behind a pseudo handle; real modules go to
/// the host.
pub extern "win64" fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void {
    // `NULL` is the process's exe, which for the title is its own image.
    let module = if module.is_null() {
        runtime::main_image().unwrap_or(0) as *mut c_void
    } else {
        module
    };
    let Some(m) = registry().iter().find(|m| handle(m) == module) else {
        // A title image we mapped: no host loader knows its exports.
        #[cfg(not(windows))]
        if runtime::image_path(module as usize).is_some() {
            return title_export(module, name);
        }
        return host_override(module, name).unwrap_or_else(|| host::get_proc_address(module, name));
    };
    // Values below 0x10000 are ordinals; we export by name only.
    if (name as usize) < 0x1_0000 {
        tracing::warn!(
            module = m.name,
            ordinal = name as usize,
            "GetProcAddress by ordinal"
        );
        return std::ptr::null_mut();
    }
    // SAFETY: not an ordinal, so the title passes a NUL-terminated name.
    let name = unsafe { CStr::from_ptr(name.cast()) }.to_string_lossy();
    // A DLL may be served by several modules (kernel32 by this one and by
    // `win32`): the handle is the first's, the export may be any's.
    let shared = |other: &&HleModule| other.dlls.iter().any(|d| m.dlls.contains(d));
    let export = registry()
        .iter()
        .filter(shared)
        .flat_map(|other| other.exports.iter())
        .find(|e| e.name == name);
    match export {
        Some(e) => e.address as *mut c_void,
        None => {
            tracing::warn!(module = m.name, %name, "GetProcAddress: not implemented");
            std::ptr::null_mut()
        }
    }
}

/// The export `name` of the title image `module` (`runtime::export_of`);
/// null for one it lacks and for an ordinal (we look exports up by name).
#[cfg(not(windows))]
fn title_export(module: *mut c_void, name: *const u8) -> *mut c_void {
    if (name as usize) < 0x1_0000 {
        tracing::warn!(
            module = module as usize,
            ordinal = name as usize,
            "GetProcAddress by ordinal"
        );
        return std::ptr::null_mut();
    }
    let name = narrow(name);
    match runtime::export_of(module as usize, &name) {
        Some(address) => address as *mut c_void,
        None => {
            tracing::warn!(module = module as usize, %name, "GetProcAddress: no such export");
            std::ptr::null_mut()
        }
    }
}

/// What a host module's `name` (or ordinal) is bound to at import binding
/// when we override it: a title that looks a function up by name must not
/// get past our overrides (the network guard, path rewriting).
fn host_override(module: *mut c_void, name: *const u8) -> Option<*mut c_void> {
    if module.is_null() || runtime::image_path(module as usize).is_some() {
        return None;
    }
    let symbol = if (name as usize) < 0x1_0000 {
        format!("#{}", name as usize)
    } else {
        narrow(name)
    };
    let mut path = [0u16; 260];
    let len = host::get_module_file_name_w(module, path.as_mut_ptr(), path.len() as u32) as usize;
    let path = String::from_utf16_lossy(&path[..len.min(path.len())]);
    let file = path.rsplit('\\').next()?;
    crate::registry::lookup(file, &symbol).map(|address| address as *mut c_void)
}

/// Our pseudo modules and the title's images stay loaded: `LoadLibrary`
/// took no reference on them, so the host's count must not drop.
pub extern "win64" fn FreeLibrary(module: *mut c_void) -> i32 {
    if registry().iter().any(|m| handle(m) == module)
        || runtime::image_path(module as usize).is_some()
    {
        return 1;
    }
    host::free_library(module)
}

/// Title images hear of thread starts and ends from us, not from the
/// Windows loader (`victory_loader::disable_thread_calls`).
pub extern "win64" fn DisableThreadLibraryCalls(module: *mut c_void) -> i32 {
    host::disable_thread_library_calls(module)
}

/// Title debug output goes to our log (no debugger needs to be attached).
pub extern "win64" fn OutputDebugStringA(text: *const u8) {
    if !text.is_null() {
        let text = narrow(text);
        host::note_title_output(text.trim());
        tracing::info!(target: "title", "{}", text.trim_end());
    }
}

/// See [`OutputDebugStringA`].
pub extern "win64" fn OutputDebugStringW(text: *const u16) {
    if !text.is_null() {
        let text = wide(text);
        host::note_title_output(text.trim());
        tracing::info!(target: "title", "{}", text.trim_end());
    }
}

/// The CRT's `exit`, through which the title's entry point returns: logs
/// the code and the caller, then exits on the host.
pub extern "win64" fn exit(code: i32) -> ! {
    tracing::warn!(code, from = %host::callers(), "title exits");
    host::exit(code)
}

/// The CRT's `abort` (also reached from `terminate`): logged like [`exit`].
pub extern "win64" fn abort() -> ! {
    tracing::error!(from = %host::callers(), "title aborts");
    host::abort()
}

/// The CRT's `terminate` and the STL's invalid-argument exit: logged, then
/// the host's `abort`.
pub extern "win64" fn terminate() -> ! {
    tracing::error!(from = %host::callers(), "title calls terminate");
    host::abort()
}

/// See [`terminate`].
pub extern "win64" fn _invalid_parameter_noinfo_noreturn() -> ! {
    tracing::error!(from = %host::callers(), "title passed an invalid parameter");
    host::abort()
}

/// The title's unhandled-exception filter. Ours stands in front of it and
/// reports the crash first; the title still gets its own back.
static TITLE_FILTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub extern "win64" fn SetUnhandledExceptionFilter(filter: usize) -> usize {
    host::set_unhandled_exception_filter(report_unhandled);
    TITLE_FILTER.swap(filter, std::sync::atomic::Ordering::AcqRel)
}

/// The host calls it (Windows' unhandled-exception filter): its convention.
extern "system" fn report_unhandled(info: *const c_void) -> i32 {
    host::report_unhandled(info);
    match TITLE_FILTER.load(std::sync::atomic::Ordering::Acquire) {
        0 => 0, // EXCEPTION_CONTINUE_SEARCH
        filter => {
            type Filter = extern "win64" fn(*const c_void) -> i32;
            // SAFETY: the title registered this filter.
            let filter: Filter = unsafe { std::mem::transmute(filter) };
            filter(info)
        }
    }
}

/// Off Windows, where the host has none: logged like [`exit`], then the
/// process ends with `code`. As on Windows, no `atexit` function runs
/// (titles call this to skip their static destructors; `exit` runs them);
/// the C streams are flushed, as the C runtime's detach does.
#[cfg(not(windows))]
pub extern "win64" fn ExitProcess(code: u32) -> ! {
    tracing::warn!(code, from = %host::callers(), "title exits the process");
    crate::modules::ucrt::stdio::_flushall();
    std::process::exit(code as i32)
}

/// See [`exit`]; only the current process is logged.
pub extern "win64" fn TerminateProcess(process: *mut c_void, code: u32) -> i32 {
    if process as isize == -1 {
        tracing::warn!(code, from = %host::callers(), "title terminates the process");
    }
    host::terminate_process(process, code)
}

/// The pseudo handle of one of our modules: its address, never a real image.
fn handle(m: &HleModule) -> *mut c_void {
    m as *const HleModule as *mut c_void
}

/// The title's images and our console modules by name; `None` leaves the
/// name to the host, which only DLLs `HostPolicy` passes through get (as at
/// import binding); others fail. With `load`, a title DLL not mapped yet is
/// mapped now.
fn find_module(path: &str, load: bool) -> Option<*mut c_void> {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    // As the Windows loader does, a name without extension means a DLL.
    let file = if file.contains('.') {
        file.to_owned()
    } else {
        format!("{file}.dll")
    };
    // Loads go through the title DLL loader first: it waits for a DLL that
    // another thread is still initialising, as the Windows loader lock does.
    if load {
        match runtime::load_title_dll(&file) {
            Ok(Some(base)) => return Some(base as *mut c_void),
            Ok(None) => {}
            // Not the host: it would load the unpatched DLL from the title's folder.
            Err(error) => {
                tracing::error!(dll = file, %error, "mapping a title DLL failed");
                host::set_last_error(ERROR_MOD_NOT_FOUND);
                return Some(std::ptr::null_mut());
            }
        }
    }
    if let Some(base) = runtime::image_named(&file) {
        return Some(base as *mut c_void);
    }
    // DLLs the host has too are real host modules, whatever `--strict` says.
    // Off Windows there are no host modules: ours stand in for them.
    let host_dll = cfg!(windows) && HostPolicy::default().allows(&file);
    if !host_dll && let Some(m) = registry().iter().find(|m| m.serves(&file)) {
        if load {
            tracing::info!(dll = file, "loaded as a pseudo module");
        }
        return Some(handle(m));
    }
    if host_dll {
        return None;
    }
    // Any other host DLL (wininet, urlmon, ...) is beyond what we guard, and
    // the console does not have it.
    refuse(&file);
    host::set_last_error(ERROR_MOD_NOT_FOUND);
    Some(std::ptr::null_mut())
}

/// Logs a DLL name the title is refused, once.
fn refuse(file: &str) {
    static REFUSED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let file = file.to_ascii_lowercase();
    let mut refused = REFUSED.lock().unwrap_or_else(|e| e.into_inner());
    if !refused.contains(&file) {
        tracing::warn!(dll = file, "a host DLL outside the host policy: refused");
        refused.push(file);
    }
}

const ERROR_MOD_NOT_FOUND: u32 = 126;

#[cfg(not(windows))]
use resources::{
    FindResourceA, FindResourceExW, FindResourceW, FreeResource, LoadResource, LockResource,
    SizeofResource,
};

/// Off Windows, where the host has none: resources, read from the mapped
/// image's resource directory (the loader maps the headers at the base,
/// so the directory is found through them).
///
/// The tree is type, name, language. A language is matched exactly, else
/// the neutral one (0), else the first entry (Windows tries a longer list:
/// the thread's, the user's and the system's languages). An `HRSRC` is the
/// address of the `IMAGE_RESOURCE_DATA_ENTRY`, as on Windows; nothing is
/// loaded or freed.
#[cfg(not(windows))]
mod resources {
    use std::ffi::{CStr, c_char, c_void};

    use crate::modules::win32::handles::set_last_error;
    use crate::runtime;

    /// A malformed image or resource tree.
    const ERROR_INVALID_DATA: u32 = 13;
    /// The image has no resource directory.
    const ERROR_RESOURCE_DATA_NOT_FOUND: u32 = 1812;
    const ERROR_RESOURCE_TYPE_NOT_FOUND: u32 = 1813;
    const ERROR_RESOURCE_NAME_NOT_FOUND: u32 = 1814;
    const ERROR_RESOURCE_LANG_NOT_FOUND: u32 = 1815;
    /// `IMAGE_DIRECTORY_ENTRY_RESOURCE`.
    const RESOURCE_DIRECTORY: usize = 2;
    /// An entry's high bit: a name that is a string, a target that is a
    /// directory.
    const HIGH_BIT: u32 = 0x8000_0000;
    /// The headers a mapped image has at least.
    const HEADER_PAGE: usize = 0x1000;

    /// A mapped image: its base and `SizeOfImage`, which every read stays
    /// within.
    struct Image {
        base: usize,
        size: usize,
    }

    impl Image {
        /// The image at `base`, from its headers.
        fn at(base: usize) -> Result<Image, u32> {
            let headers = Image {
                base,
                size: HEADER_PAGE,
            };
            let malformed = ERROR_INVALID_DATA;
            if base == 0 || headers.u16(0) != Some(0x5A4D) {
                return Err(malformed);
            }
            let pe = headers.u32(0x3C).ok_or(malformed)? as usize;
            if headers.u32(pe) != Some(0x0000_4550) {
                return Err(malformed);
            }
            let optional = pe + 24;
            // PE32+ only: an x64 image.
            if headers.u16(optional) != Some(0x20B) {
                return Err(malformed);
            }
            let size = headers.u32(optional + 56).ok_or(malformed)? as usize;
            Ok(Image { base, size })
        }

        fn read<T: Copy>(&self, rva: usize) -> Option<T> {
            let end = rva.checked_add(size_of::<T>())?;
            if end > self.size {
                return None;
            }
            // SAFETY: inside the mapped image, checked above.
            Some(unsafe { ((self.base + rva) as *const T).read_unaligned() })
        }

        fn u16(&self, rva: usize) -> Option<u16> {
            self.read(rva)
        }

        fn u32(&self, rva: usize) -> Option<u32> {
            self.read(rva)
        }

        /// The resource directory's RVA.
        fn resources(&self) -> Result<usize, u32> {
            let pe = self.u32(0x3C).ok_or(ERROR_INVALID_DATA)? as usize;
            let optional = pe + 24;
            let count = self.u32(optional + 108).ok_or(ERROR_INVALID_DATA)? as usize;
            if count <= RESOURCE_DIRECTORY {
                return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
            }
            let entry = optional + 112 + 8 * RESOURCE_DIRECTORY;
            let rva = self.u32(entry).ok_or(ERROR_INVALID_DATA)? as usize;
            let size = self.u32(entry + 4).ok_or(ERROR_INVALID_DATA)?;
            if rva == 0 || size == 0 {
                return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
            }
            Ok(rva)
        }
    }

    /// A resource type or name as the title gives it.
    enum Key {
        Id(u16),
        Name(Vec<u16>),
    }

    /// A key from a `*const u16`: an integer id below 0x10000
    /// (`MAKEINTRESOURCE`), `#n` as the id `n`, else a name.
    fn wide_key(text: *const u16) -> Key {
        if (text as usize) < 0x1_0000 {
            return Key::Id(text as usize as u16);
        }
        // SAFETY: not an id, so the title's NUL-terminated string.
        let units = unsafe { crate::modules::ucrt::string::wide_units(text) }.to_vec();
        let name = String::from_utf16_lossy(&units);
        match name.strip_prefix('#').and_then(|n| n.parse().ok()) {
            Some(id) => Key::Id(id),
            None => Key::Name(units),
        }
    }

    /// The upper case of a name, for comparisons that ignore case.
    fn upper(units: &[u16]) -> String {
        String::from_utf16_lossy(units).to_uppercase()
    }

    /// The target of the entry `key` names in the directory at `dir` (an
    /// offset in the resource tree at `root`); none when there is none.
    fn find(image: &Image, root: usize, dir: usize, key: &Key) -> Result<Option<u32>, u32> {
        let malformed = ERROR_INVALID_DATA;
        let at = root.checked_add(dir).ok_or(malformed)?;
        let named = image.u16(at + 12).ok_or(malformed)? as usize;
        let ids = image.u16(at + 14).ok_or(malformed)? as usize;
        let wanted = match key {
            Key::Name(units) => Some(upper(units)),
            Key::Id(_) => None,
        };
        // Name entries come first, then id entries.
        let range = match key {
            Key::Name(_) => 0..named,
            Key::Id(_) => named..named + ids,
        };
        for index in range {
            let entry = at + 16 + 8 * index;
            let name = image.u32(entry).ok_or(malformed)?;
            let target = image.u32(entry + 4).ok_or(malformed)?;
            let hit = match (key, &wanted) {
                (Key::Id(id), _) => name & HIGH_BIT == 0 && name == u32::from(*id),
                (Key::Name(_), Some(wanted)) => {
                    if name & HIGH_BIT == 0 {
                        return Err(malformed);
                    }
                    let string = root + (name & !HIGH_BIT) as usize;
                    let len = image.u16(string).ok_or(malformed)? as usize;
                    let units = (0..len)
                        .map(|i| image.u16(string + 2 + 2 * i))
                        .collect::<Option<Vec<u16>>>()
                        .ok_or(malformed)?;
                    upper(&units) == *wanted
                }
                (Key::Name(_), None) => false,
            };
            if hit {
                return Ok(Some(target));
            }
        }
        Ok(None)
    }

    /// The subdirectory an entry's target names; malformed for a leaf.
    fn subdirectory(target: u32) -> Result<usize, u32> {
        if target & HIGH_BIT == 0 {
            return Err(ERROR_INVALID_DATA);
        }
        Ok((target & !HIGH_BIT) as usize)
    }

    /// The data entry's RVA for (type, name, language) in the image at
    /// `base`, or the error code.
    fn lookup(base: usize, kind: &Key, name: &Key, language: u16) -> Result<usize, u32> {
        let image = Image::at(base)?;
        let root = image.resources()?;
        let names = find(&image, root, 0, kind)?.ok_or(ERROR_RESOURCE_TYPE_NOT_FOUND)?;
        let names = subdirectory(names)?;
        let languages = find(&image, root, names, name)?.ok_or(ERROR_RESOURCE_NAME_NOT_FOUND)?;
        let languages = subdirectory(languages)?;
        let mut leaf = find(&image, root, languages, &Key::Id(language))?;
        if leaf.is_none() {
            leaf = find(&image, root, languages, &Key::Id(0))?;
        }
        if leaf.is_none() {
            // The first entry, of either kind.
            let at = root + languages;
            let count = image.u16(at + 12).ok_or(ERROR_INVALID_DATA)?
                + image.u16(at + 14).ok_or(ERROR_INVALID_DATA)?;
            if count > 0 {
                leaf = Some(image.u32(at + 16 + 4).ok_or(ERROR_INVALID_DATA)?);
            }
        }
        let leaf = leaf.ok_or(ERROR_RESOURCE_LANG_NOT_FOUND)?;
        if leaf & HIGH_BIT != 0 {
            return Err(ERROR_INVALID_DATA);
        }
        let entry = root + leaf as usize;
        // The data entry, and the data it names, lie inside the image.
        let data = image.u32(entry).ok_or(ERROR_INVALID_DATA)? as usize;
        let size = image.u32(entry + 4).ok_or(ERROR_INVALID_DATA)? as usize;
        image.u32(entry + 12).ok_or(ERROR_INVALID_DATA)?;
        if data.checked_add(size).is_none_or(|end| end > image.size) {
            return Err(ERROR_INVALID_DATA);
        }
        Ok(entry)
    }

    /// The image base a module handle names: null is the title's
    /// executable.
    fn base_of(module: *mut c_void) -> usize {
        if module.is_null() {
            runtime::main_image().unwrap_or(0)
        } else {
            module as usize
        }
    }

    /// The resource of that type, name and language: its data entry's
    /// address, or null with the error (`ERROR_RESOURCE_*_NOT_FOUND`,
    /// `ERROR_INVALID_DATA` for a malformed tree).
    pub extern "win64" fn FindResourceExW(
        module: *mut c_void,
        kind: *const u16,
        name: *const u16,
        language: u16,
    ) -> *mut c_void {
        let base = base_of(module);
        match lookup(base, &wide_key(kind), &wide_key(name), language) {
            Ok(entry) => (base + entry) as *mut c_void,
            Err(code) => {
                set_last_error(code);
                std::ptr::null_mut()
            }
        }
    }

    /// [`FindResourceExW`] in the neutral language (names first, then
    /// the type, as Windows orders them).
    pub extern "win64" fn FindResourceW(
        module: *mut c_void,
        name: *const u16,
        kind: *const u16,
    ) -> *mut c_void {
        FindResourceExW(module, kind, name, 0)
    }

    /// An ANSI name as a wide one, kept alive by `storage`; ids pass as
    /// they are.
    fn widen(text: *const c_char, storage: &mut Vec<u16>) -> *const u16 {
        if (text as usize) < 0x1_0000 {
            return text.cast();
        }
        // SAFETY: not an id, so the title's NUL-terminated string.
        let text = unsafe { CStr::from_ptr(text) }.to_string_lossy();
        *storage = text.encode_utf16().chain([0]).collect();
        storage.as_ptr()
    }

    /// See [`FindResourceW`]; the names in ANSI (UTF-8 here).
    pub extern "win64" fn FindResourceA(
        module: *mut c_void,
        name: *const c_char,
        kind: *const c_char,
    ) -> *mut c_void {
        let (mut name_units, mut kind_units) = (Vec::new(), Vec::new());
        let name = widen(name, &mut name_units);
        let kind = widen(kind, &mut kind_units);
        FindResourceExW(module, kind, name, 0)
    }

    /// The resource's data: the image base plus the entry's `OffsetToData`
    /// (nothing is loaded: the image is mapped).
    pub extern "win64" fn LoadResource(module: *mut c_void, resource: *mut c_void) -> *mut c_void {
        let base = base_of(module);
        let entry = (resource as usize).wrapping_sub(base);
        let data = Image::at(base)
            .ok()
            .and_then(|image| image.u32(entry).zip(image.u32(entry + 4)));
        match data {
            Some((offset, _)) if !resource.is_null() => (base + offset as usize) as *mut c_void,
            _ => {
                set_last_error(ERROR_INVALID_DATA);
                std::ptr::null_mut()
            }
        }
    }

    /// The data's address, which [`LoadResource`] gave.
    pub extern "win64" fn LockResource(data: *mut c_void) -> *mut c_void {
        data
    }

    /// The resource's size in bytes; 0 for one that is not.
    pub extern "win64" fn SizeofResource(module: *mut c_void, resource: *mut c_void) -> u32 {
        let base = base_of(module);
        let entry = (resource as usize).wrapping_sub(base);
        let size = Image::at(base).ok().and_then(|image| image.u32(entry + 4));
        match size {
            Some(size) if !resource.is_null() => size,
            _ => {
                set_last_error(ERROR_INVALID_DATA);
                0
            }
        }
    }

    /// Nothing to free: FALSE, as Windows answers.
    pub extern "win64" fn FreeResource(_data: *mut c_void) -> i32 {
        0
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::modules::win32::handles::last_error;

        fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
            image[at..at + bytes.len()].copy_from_slice(bytes);
        }

        fn put32(image: &mut [u8], at: usize, value: u32) {
            put(image, at, &value.to_le_bytes());
        }

        fn put16(image: &mut [u8], at: usize, value: u16) {
            put(image, at, &value.to_le_bytes());
        }

        /// An image of 8 KiB with headers and one resource tree at 0x1000:
        /// type 10, names "DATA" and 1 (the same language directory),
        /// language 0x409, the 5 bytes "hello" at 0x1100.
        fn image() -> Vec<u64> {
            let mut bytes = vec![0u8; 0x2000];
            let image = bytes.as_mut_slice();
            put(image, 0, b"MZ");
            put32(image, 0x3C, 0x40);
            put(image, 0x40, b"PE\0\0");
            put16(image, 0x44, 0x8664);
            put16(image, 0x44 + 16, 240);
            let optional = 0x58;
            put16(image, optional, 0x20B);
            put32(image, optional + 56, 0x2000);
            put32(image, optional + 108, 16);
            put32(image, optional + 112 + 16, 0x1000);
            put32(image, optional + 112 + 20, 0x200);
            let root = 0x1000;
            // The types: one id entry, 10, to the names at 0x18.
            put16(image, root + 14, 1);
            put32(image, root + 16, 10);
            put32(image, root + 20, HIGH_BIT | 0x18);
            // The names: "DATA" (its string at 0x80) and 1.
            put16(image, root + 0x18 + 12, 1);
            put16(image, root + 0x18 + 14, 1);
            put32(image, root + 0x28, HIGH_BIT | 0x80);
            put32(image, root + 0x2C, HIGH_BIT | 0x38);
            put32(image, root + 0x30, 1);
            put32(image, root + 0x34, HIGH_BIT | 0x38);
            // The languages: 0x409, to the data entry at 0x58.
            put16(image, root + 0x38 + 14, 1);
            put32(image, root + 0x48, 0x409);
            put32(image, root + 0x4C, 0x58);
            put32(image, root + 0x58, 0x1100);
            put32(image, root + 0x5C, 5);
            put16(image, root + 0x80, 4);
            for (i, unit) in "DATA".encode_utf16().enumerate() {
                put16(image, root + 0x82 + 2 * i, unit);
            }
            put(image, 0x1100, b"hello");
            // In 8-byte words, aligned as the loader's mapping is.
            bytes
                .chunks(8)
                .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
                .collect()
        }

        fn id(value: usize) -> *const u16 {
            value as *const u16
        }

        #[test]
        fn resources_are_found_by_type_name_and_language() {
            victory_loader::teb::attach_current_thread();
            let image = image();
            let base = image.as_ptr() as usize;
            let module = base as *mut c_void;
            let found = FindResourceExW(module, id(10), id(1), 0x409);
            assert_eq!(found as usize, base + 0x1058);
            assert_eq!(SizeofResource(module, found), 5);
            let data = LoadResource(module, found);
            assert_eq!(data as usize, base + 0x1100);
            assert_eq!(LockResource(data), data);
            // SAFETY: 5 bytes inside `image`.
            let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), 5) };
            assert_eq!(bytes, b"hello");
            assert_eq!(FreeResource(data), 0);

            assert!(FindResourceExW(module, id(10), id(2), 0x409).is_null());
            assert_eq!(last_error(), ERROR_RESOURCE_NAME_NOT_FOUND);
            assert!(FindResourceExW(module, id(11), id(1), 0x409).is_null());
            assert_eq!(last_error(), ERROR_RESOURCE_TYPE_NOT_FOUND);
            // No 0x407 and no neutral entry: the first.
            assert_eq!(FindResourceExW(module, id(10), id(1), 0x407), found);

            let name: Vec<u16> = "data".encode_utf16().chain([0]).collect();
            assert_eq!(FindResourceW(module, name.as_ptr(), id(10)), found);
            let ansi = FindResourceA(module, c"Data".as_ptr(), 10 as *const c_char);
            assert_eq!(ansi, found);
            let numbered = FindResourceA(module, c"#1".as_ptr(), c"#10".as_ptr());
            assert_eq!(numbered, found);

            let mut broken = image.clone();
            // The type entry's target is past the image.
            broken[0x1014 / 8] = u64::from(HIGH_BIT | 0x7000) << 32 | 10;
            let module = broken.as_ptr() as *mut c_void;
            assert!(FindResourceExW(module, id(10), id(1), 0x409).is_null());
            assert_eq!(last_error(), ERROR_INVALID_DATA);
        }
    }
}

/// The title's argument list: the program, then what was given after `--`.
/// The host's own would be ours (`victory run <exe> ...`), and the title
/// looks at fixed places in it (`-skipToIIS` only as the first argument).
struct TitleArgv {
    count: std::cell::UnsafeCell<i32>,
    list: std::cell::UnsafeCell<*mut *mut c_char>,
}

// SAFETY: never written here after it was made; the title's C runtime start
// reads it once, on one thread.
unsafe impl Send for TitleArgv {}
// SAFETY: as above.
unsafe impl Sync for TitleArgv {}

/// Kept for the whole run: the title holds on to the pointers.
fn title_argv(program: &str, args: &[String]) -> TitleArgv {
    let list: Vec<*mut c_char> = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .filter_map(|a| std::ffi::CString::new(a).ok())
        .map(std::ffi::CString::into_raw)
        .collect();
    let count = list.len() as i32;
    // `argv[argc]` is null.
    let list: Box<[*mut c_char]> = list.into_iter().chain(Some(std::ptr::null_mut())).collect();
    TitleArgv {
        count: count.into(),
        list: Box::leak(list).as_mut_ptr().into(),
    }
}

fn argv() -> &'static TitleArgv {
    static ARGV: std::sync::OnceLock<TitleArgv> = std::sync::OnceLock::new();
    ARGV.get_or_init(|| {
        let host = || {
            std::env::args_os()
                .next()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        };
        // On Windows the program's name is the host's, as before; off it the
        // title's own path (`G:\game.exe`, as `__wargv[0]` and `_pgmptr`
        // give it), so that a title finding its folder from `argv[0]` finds
        // a drive we mount.
        #[cfg(windows)]
        let program = host();
        #[cfg(not(windows))]
        let program = runtime::main_image()
            .and_then(runtime::image_path)
            .map_or_else(host, |p| p.to_string_lossy().into_owned());
        let args = runtime::title_args();
        tracing::info!(?args, "the title's arguments");
        title_argv(&program, args)
    })
}

/// See [`TitleArgv`].
pub extern "win64" fn __p___argc() -> *mut i32 {
    argv().count.get()
}

/// See [`TitleArgv`].
pub extern "win64" fn __p___argv() -> *mut *mut *mut c_char {
    argv().list.get()
}

/// The title's thread priorities, but for the lowest two, which become
/// "below normal". Six of the title's threads run at "idle", the streaming
/// pager's among them; on the console they have what the rest of the title
/// leaves of its cores. A PC's processors are also wanted by other programs
/// and by our own workers (sixteen when pipelines are made): with every
/// one of them busy such a thread ran once in four seconds or so, when the
/// host's scheduler took pity, and the loading that waits for it with it
/// (run stream-3: loads seen to be done 1.1 s late on average, 4.8 s at
/// worst). `VICTORY_TITLE_PRIORITIES=0`: as the title sets them.
fn title_priority(asked: i32) -> i32 {
    const IDLE: i32 = -15;
    const LOWEST: i32 = -2;
    const BELOW_NORMAL: i32 = -1;
    match asked {
        IDLE..=LOWEST => BELOW_NORMAL,
        other => other,
    }
}

/// [`title_priority`].
pub extern "win64" fn SetThreadPriority(thread: *mut c_void, priority: i32) -> i32 {
    static AS_SET: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let as_set = *AS_SET.get_or_init(|| std::env::var_os("VICTORY_TITLE_PRIORITIES").is_some_and(|v| v == "0"));
    let priority = if as_set { priority } else { title_priority(priority) };
    host::set_thread_priority(thread, priority)
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "kernel",
        dlls: &[
            "kernel32.dll",
            "kernelbase.dll",
            "api-ms-win-core-libraryloader-*",
            "api-ms-win-core-processthreads-*",
            "api-ms-win-core-debug-*",
            "api-ms-win-core-errorhandling-*",
            "api-ms-win-crt-runtime-*",
        ],
        exports: vec![
            hle_export!(__p___argc),
            hle_export!(__p___argv),
            hle_export!(GetModuleHandleW),
            hle_export!(GetModuleHandleA),
            hle_export!(GetModuleFileNameW),
            hle_export!(GetModuleFileNameA),
            hle_export!(LoadLibraryExA),
            hle_export!(LoadLibraryExW),
            hle_export!(LoadLibraryA),
            hle_export!(LoadLibraryW),
            hle_export!(GetProcAddress),
            hle_export!(FreeLibrary),
            hle_export!(DisableThreadLibraryCalls),
            hle_export!(OutputDebugStringA),
            hle_export!(OutputDebugStringW),
            hle_export!(exit),
            hle_export!(abort),
            hle_export!(terminate),
            hle_export!(_invalid_parameter_noinfo_noreturn),
            hle_export!(TerminateProcess),
            hle_export!(SetUnhandledExceptionFilter),
            hle_export!(SetThreadPriority),
            #[cfg(not(windows))]
            hle_export!(ExitProcess),
            #[cfg(not(windows))]
            hle_export!(GetModuleHandleExW),
            #[cfg(not(windows))]
            hle_export!(GetModuleHandleExA),
            #[cfg(not(windows))]
            hle_export!(FindResourceExW),
            #[cfg(not(windows))]
            hle_export!(FindResourceW),
            #[cfg(not(windows))]
            hle_export!(FindResourceA),
            #[cfg(not(windows))]
            hle_export!(LoadResource),
            #[cfg(not(windows))]
            hle_export!(LockResource),
            #[cfg(not(windows))]
            hle_export!(SizeofResource),
            #[cfg(not(windows))]
            hle_export!(FreeResource),
        ],
    }
}

/// The return addresses above the caller, as `module+rva`, for logs.
#[cfg(feature = "diagnostics")]
pub(crate) fn callers() -> String {
    host::callers()
}

#[cfg(windows)]
mod host {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{FreeLibrary, SetLastError};
    use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;
    use windows_sys::Win32::System::LibraryLoader::{
        DisableThreadLibraryCalls, GetModuleFileNameA, GetModuleFileNameW, GetModuleHandleA,
        GetModuleHandleW, GetProcAddress, LoadLibraryExA, LoadLibraryExW,
    };
    use windows_sys::Win32::System::Threading::TerminateProcess;

    unsafe extern "C" {
        #[link_name = "exit"]
        fn crt_exit(code: i32) -> !;
        #[link_name = "abort"]
        fn crt_abort() -> !;
    }

    // SAFETY (every function): forwarding the title's own arguments to the
    // host API of the same name.

    pub(super) fn get_module_handle_w(name: *const u16) -> *mut c_void {
        // SAFETY: see above.
        unsafe { GetModuleHandleW(name) }
    }

    pub(super) fn get_module_handle_a(name: *const u8) -> *mut c_void {
        // SAFETY: see above.
        unsafe { GetModuleHandleA(name) }
    }

    pub(super) fn get_module_file_name_w(module: *mut c_void, out: *mut u16, size: u32) -> u32 {
        // SAFETY: see above.
        unsafe { GetModuleFileNameW(module, out, size) }
    }

    pub(super) fn get_module_file_name_a(module: *mut c_void, out: *mut u8, size: u32) -> u32 {
        // SAFETY: see above.
        unsafe { GetModuleFileNameA(module, out, size) }
    }

    pub(super) fn set_last_error(code: u32) {
        // SAFETY: see above.
        unsafe { SetLastError(code) }
    }

    pub(super) fn load_library_ex_a(name: *const u8, file: *mut c_void, flags: u32) -> *mut c_void {
        // SAFETY: see above.
        unsafe { LoadLibraryExA(name, file, flags) }
    }

    pub(super) fn load_library_ex_w(
        name: *const u16,
        file: *mut c_void,
        flags: u32,
    ) -> *mut c_void {
        // SAFETY: see above.
        unsafe { LoadLibraryExW(name, file, flags) }
    }

    pub(super) fn get_proc_address(module: *mut c_void, name: *const u8) -> *mut c_void {
        // SAFETY: see above.
        unsafe { GetProcAddress(module, name) }.map_or(std::ptr::null_mut(), |f| f as *mut c_void)
    }

    pub(super) fn free_library(module: *mut c_void) -> i32 {
        // SAFETY: see above.
        unsafe { FreeLibrary(module) }
    }

    pub(super) fn disable_thread_library_calls(module: *mut c_void) -> i32 {
        match victory_loader::disable_thread_calls(module as usize) {
            Some(done) => i32::from(done),
            // SAFETY: see above.
            None => unsafe { DisableThreadLibraryCalls(module) },
        }
    }

    pub(super) fn exit(code: i32) -> ! {
        // SAFETY: see above.
        unsafe { crt_exit(code) }
    }

    pub(super) fn abort() -> ! {
        // SAFETY: see above.
        unsafe { crt_abort() }
    }

    pub(super) fn terminate_process(process: *mut c_void, code: u32) -> i32 {
        // SAFETY: see above.
        unsafe { TerminateProcess(process, code) }
    }

    pub(super) fn set_thread_priority(thread: *mut c_void, priority: i32) -> i32 {
        // SAFETY: the title passes a thread handle.
        unsafe { windows_sys::Win32::System::Threading::SetThreadPriority(thread, priority) }
    }

    pub(super) fn set_unhandled_exception_filter(filter: extern "system" fn(*const c_void) -> i32) {
        // SAFETY: our filter takes the exception pointers as an opaque pointer.
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::SetUnhandledExceptionFilter(
                std::mem::transmute::<
                    extern "system" fn(*const c_void) -> i32,
                    windows_sys::Win32::System::Diagnostics::Debug::LPTOP_LEVEL_EXCEPTION_FILTER,
                >(filter),
            )
        };
    }

    pub(super) fn report_unhandled(info: *const c_void) {
        // SAFETY: the system's exception pointers, passed to the filter.
        unsafe { victory_loader::report_unhandled(info.cast()) };
    }

    pub(super) fn note_title_output(line: &str) {
        victory_loader::note_title_output(line);
    }

    /// Our caller's callers, as `module+rva`.
    pub(super) fn callers() -> String {
        let mut frames = [std::ptr::null_mut(); 12];
        // SAFETY: fills at most `frames.len()` return addresses.
        let n = unsafe {
            RtlCaptureStackBackTrace(
                2,
                frames.len() as u32,
                frames.as_mut_ptr(),
                std::ptr::null_mut(),
            )
        };
        let names: Vec<_> = frames[..usize::from(n)]
            .iter()
            .map(|&f| victory_loader::locate(f as usize))
            .collect();
        names.join(" < ")
    }
}

#[cfg(not(windows))]
mod host {
    use std::ffi::c_void;

    pub(super) fn get_module_handle_w(_: *const u16) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn get_module_handle_a(_: *const u8) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn load_library_ex_a(_: *const u8, _: *mut c_void, _: u32) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn get_module_file_name_w(_: *mut c_void, _: *mut u16, _: u32) -> u32 {
        0
    }

    pub(super) fn get_module_file_name_a(_: *mut c_void, _: *mut u8, _: u32) -> u32 {
        0
    }

    pub(super) fn set_last_error(_: u32) {}

    pub(super) fn load_library_ex_w(_: *const u16, _: *mut c_void, _: u32) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn get_proc_address(_: *mut c_void, _: *const u8) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn free_library(_: *mut c_void) -> i32 {
        0
    }

    pub(super) fn disable_thread_library_calls(_: *mut c_void) -> i32 {
        0
    }

    pub(super) fn exit(code: i32) -> ! {
        crate::modules::ucrt::runtime::run_exit_hooks();
        std::process::exit(code)
    }

    pub(super) fn abort() -> ! {
        std::process::abort()
    }

    pub(super) fn terminate_process(_: *mut c_void, code: u32) -> i32 {
        std::process::exit(code as i32)
    }

    pub(super) fn set_thread_priority(_: *mut c_void, _: i32) -> i32 {
        0
    }

    pub(super) fn set_unhandled_exception_filter(filter: extern "system" fn(*const c_void) -> i32) {
        victory_loader::seh::set_unhandled_filter(Some(filter));
    }

    pub(super) fn report_unhandled(_: *const c_void) {}

    pub(super) fn note_title_output(_: &str) {}

    pub(super) fn callers() -> String {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The title's idle and lowest threads run below normal; the others as
    /// it sets them.
    #[test]
    fn no_title_thread_waits_for_idle_processors() {
        let given: Vec<i32> = [-15, -2, -1, 0, 1, 2, 15].into_iter().map(title_priority).collect();
        assert_eq!(given, [-1, -1, -1, 0, 1, 2, 15]);
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadPriority};
            std::thread::spawn(|| {
                // SAFETY: plain calls on this thread.
                let thread = unsafe { GetCurrentThread() };
                assert_eq!(SetThreadPriority(thread, -15), 1);
                // SAFETY: as above.
                assert_eq!(unsafe { GetThreadPriority(thread) }, -1);
            })
            .join()
            .unwrap();
        }
    }

    #[test]
    fn title_images_report_their_original_path() {
        let base = 0x7000_0000_0000;
        runtime::set_image_path(base, std::path::Path::new(r"C:\title\game.exe"));
        let module = base as *mut c_void;
        let mut buf = [0xFFFFu16; 32];
        let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32);
        assert_eq!(
            String::from_utf16_lossy(&buf[..n as usize]),
            r"C:\title\game.exe"
        );
        assert_eq!(buf[n as usize], 0);

        // Too small: truncated, NUL-terminated, the buffer size returned.
        let mut small = [0u8; 4];
        assert_eq!(GetModuleFileNameA(module, small.as_mut_ptr(), 4), 4);
        assert_eq!(&small, &[b'C', b':', b'\\', 0]);
    }

    /// The title's arguments come right after the program, and the list ends
    /// in a null pointer; without any there is only the program.
    #[test]
    fn the_title_gets_its_own_arguments() {
        let read = |made: &TitleArgv| {
            // SAFETY: made above, kept for the whole run.
            unsafe {
                let (count, list) = (*made.count.get() as usize, *made.list.get());
                assert!((*list.add(count)).is_null());
                (0..count)
                    .map(|i| CStr::from_ptr(*list.add(i)).to_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            }
        };
        let some = title_argv("victory.exe", &["-skipToIIS".into(), "-x=1".into()]);
        assert_eq!(read(&some), ["victory.exe", "-skipToIIS", "-x=1"]);
        assert_eq!(read(&title_argv("victory.exe", &[])), ["victory.exe"]);
        // What the title is given: the same list every time.
        assert_eq!(__p___argc(), __p___argc());
        // SAFETY: as above.
        unsafe { assert_eq!((*__p___argc(), (**__p___argv()).is_null()), (1, false)) };
    }

    fn w(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    #[cfg(windows)]
    #[test]
    fn host_lookups_by_name_get_our_overrides() {
        let kernel32 = GetModuleHandleW(w("kernel32.dll").as_ptr());
        assert!(!kernel32.is_null());
        let ours = crate::registry::lookup("kernel32.dll", "CreateFileW").unwrap();
        assert_eq!(
            GetProcAddress(kernel32, c"CreateFileW".as_ptr().cast()) as usize,
            ours
        );
        // A plain name stays the host's.
        let host = host::get_proc_address(kernel32, c"GetTickCount".as_ptr().cast());
        assert!(!host.is_null());
        assert_eq!(
            GetProcAddress(kernel32, c"GetTickCount".as_ptr().cast()),
            host
        );
        // Host DLLs outside the host policy do not exist for the title.
        assert!(LoadLibraryW(w("wininet.dll").as_ptr()).is_null());
        assert!(LoadLibraryA(c"C:\\Windows\\System32\\urlmon".as_ptr().cast()).is_null());
        assert!(GetModuleHandleW(w("WININET.DLL").as_ptr()).is_null());
        assert_eq!(
            // SAFETY: reads this thread's last error.
            unsafe { windows_sys::Win32::Foundation::GetLastError() },
            ERROR_MOD_NOT_FOUND
        );
        assert!(!LoadLibraryW(w("kernel32").as_ptr()).is_null());
        // By ordinal too (ws2_32 #4 is `connect`).
        let ws2 = LoadLibraryW(w("ws2_32.dll").as_ptr());
        assert_eq!(
            GetProcAddress(ws2, 4 as *const u8) as usize,
            crate::registry::lookup("ws2_32.dll", "connect").unwrap()
        );
    }

    #[test]
    fn title_dlls_and_pseudo_modules_are_found_by_name() {
        let base = 0x7100_0000_0000usize;
        runtime::set_image_path(base, std::path::Path::new(r"C:\title\Mapped.dll"));
        runtime::set_title_dll_loader(Box::new(|file| match file {
            "late.dll" => Ok(Some(0x7200_0000_0000)),
            "broken.dll" => Err("bad image".into()),
            _ => Ok(None),
        }));
        let mapped = base as *mut c_void;
        assert_eq!(GetModuleHandleW(w("MAPPED").as_ptr()), mapped);
        assert_eq!(GetModuleHandleA(c"sub\\mapped.dll".as_ptr().cast()), mapped);
        assert_eq!(LoadLibraryW(w("mapped.dll").as_ptr()), mapped);
        assert_eq!(FreeLibrary(mapped), 1, "title images stay loaded");

        // Not mapped yet: `LoadLibrary` maps it, `GetModuleHandle` does not.
        assert!(GetModuleHandleW(w("late.dll").as_ptr()).is_null());
        assert_eq!(
            LoadLibraryA(c"late".as_ptr().cast()) as usize,
            0x7200_0000_0000
        );
        assert!(LoadLibraryA(c"broken.dll".as_ptr().cast()).is_null());
        // As data it runs no code, so the host loads it (and finds nothing).
        let data = LoadLibraryExW(w("late.dll").as_ptr(), std::ptr::null_mut(), 0x2);
        assert_ne!(data as usize, 0x7200_0000_0000);

        let runtime = LoadLibraryA(c"xgameruntime.dll".as_ptr().cast());
        assert!(!runtime.is_null());
        assert_eq!(GetModuleHandleW(w("XGameRuntime.dll").as_ptr()), runtime);
    }

    /// By name, as `GetModuleHandleW`; the address form needs a mapped
    /// image, which only the loader registers.
    #[cfg(not(windows))]
    #[test]
    fn module_handles_by_name_off_windows() {
        use crate::modules::win32::handles::last_error;
        victory_loader::teb::attach_current_thread();
        let base = 0x7400_0000_0000usize;
        runtime::set_image_path(base, std::path::Path::new(r"C:\title\Extra.dll"));
        let mut out = std::ptr::null_mut();
        assert_eq!(GetModuleHandleExW(0, w("extra.dll").as_ptr(), &mut out), 1);
        assert_eq!(out as usize, base);
        assert_eq!(GetModuleHandleExA(2, c"EXTRA".as_ptr().cast(), &mut out), 1);
        assert_eq!(out as usize, base);
        assert_eq!(GetModuleHandleExW(4, 0x10 as *const u16, &mut out), 0);
        assert_eq!(
            (out, last_error()),
            (std::ptr::null_mut(), ERROR_MOD_NOT_FOUND)
        );
        // One of our exports' addresses names its pseudo module.
        let ours = GetProcAddress as *const () as *const u16;
        assert_eq!(GetModuleHandleExW(4, ours, &mut out), 1);
        assert_eq!(out, GetModuleHandleW(w("kernel32.dll").as_ptr()));
        assert_eq!(
            GetModuleHandleExW(0, w("extra.dll").as_ptr(), std::ptr::null_mut()),
            0
        );
        assert_eq!(last_error(), 87);
    }

    /// No buffer: nothing written, the error says it was too small.
    #[test]
    fn a_title_image_name_into_no_buffer() {
        let base = 0x7300_0000_0000;
        runtime::set_image_path(base, std::path::Path::new(r"C:\title\game.exe"));
        let module = base as *mut c_void;
        assert_eq!(GetModuleFileNameW(module, std::ptr::null_mut(), 0), 0);
        assert_eq!(GetModuleFileNameA(module, std::ptr::null_mut(), 0), 0);
        #[cfg(windows)]
        {
            // SAFETY: reads this thread's last error.
            let last = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            assert_eq!(last, ERROR_INSUFFICIENT_BUFFER);
        }
    }
}
