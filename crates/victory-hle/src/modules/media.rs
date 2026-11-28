//! Media Foundation is the host's (`mfplat.dll` passes through), except for
//! the source resolver: the host's would fetch `http`, `rtsp` and other
//! URLs over the network, past `modules::net`. Titles get a proxy that
//! opens local files only, with paths on our virtual drives rewritten to
//! their host folders, and forwards everything else to the host's resolver.
//!
//! Off Windows, where there is no host Media Foundation, the start, the
//! clock, attribute stores and media types are ours (`foundation`) and
//! `mfreadwrite.dll`'s source reader is refused.
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

#[cfg(windows)]
use super::files;
use super::xgameruntime::{HRESULT, S_OK};
use crate::{HleModule, hle_export};

const E_NOINTERFACE: HRESULT = 0x8000_4002_u32 as i32;
const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;
/// What Media Foundation answers for a URL scheme it has no handler for.
const UNSUPPORTED_SCHEME: HRESULT = 0xC00D_36C3_u32 as i32;

const IID_IUNKNOWN: [u8; 16] = guid(0x0000_0000, 0x0000, 0x0000, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_RESOLVER: [u8; 16] = guid(
    0xFBE5_A32D,
    0xA497,
    0x4B61,
    [0xBB, 0x85, 0x97, 0xB1, 0xA8, 0x48, 0xA6, 0xE3],
);

const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let (a, b, c) = (a.to_le_bytes(), b.to_le_bytes(), c.to_le_bytes());
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

// The URL rule.

/// Where a resolver may read `url` from: `Ok` with the NUL-terminated
/// string to hand to the host, or `Err((scheme, host))` for anything that
/// is not a local file.
fn local(url: &[u16]) -> Result<Vec<u16>, (String, String)> {
    let text = String::from_utf16_lossy(url);
    let drive = |s: &str| {
        let b = s.as_bytes();
        b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
    };
    let host_of = |rest: &str| rest.split(['/', '\\']).next().unwrap_or("").to_string();
    // Two leading separators, of either kind: to the host, a share.
    let share = |s: &str| {
        let b = s.as_bytes();
        b.len() >= 2 && b[..2].iter().all(|c| b"/\\".contains(c))
    };
    let path = if let Some(rest) = text.strip_prefix(r"\\?\") {
        if !drive(rest) {
            return Err(("unc".into(), host_of(rest.trim_start_matches("UNC\\"))));
        }
        text.clone()
    } else if let Some(rest) = text.strip_prefix(r"\??\") {
        // The same prefix as the object manager spells it; the host's file
        // calls take it too.
        if !drive(rest) {
            return Err(("unc".into(), host_of(rest.trim_start_matches("UNC\\"))));
        }
        return Ok(with_nul(url));
    } else if share(&text) {
        return Err(("unc".into(), host_of(&text[2..])));
    } else if drive(&text) {
        text.clone()
    } else if let Some((scheme, rest)) = text.split_once(':').filter(|(s, _)| {
        s.len() > 1
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
    }) {
        let scheme = scheme.to_ascii_lowercase();
        let authority = rest.strip_prefix("//");
        if scheme != "file" {
            return Err((scheme, authority.map(host_of).unwrap_or_default()));
        }
        let (path, this_machine) = match authority {
            Some(rest) => {
                let host = host_of(rest);
                if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
                    return Err((scheme, host));
                }
                (&rest[host.len()..], !host.is_empty())
            }
            None => (rest, false),
        };
        let whole = percent_decode(path);
        let path = percent_decode(path.trim_start_matches(['/', '\\'])).replace('/', "\\");
        if !drive(&path) {
            // With no host named, a path that starts with two separators
            // names one: `file:////server/share` is `\\server\share`.
            if !this_machine && share(&whole) {
                return Err((scheme, host_of(whole.trim_start_matches(['/', '\\']))));
            }
            // A local file without a drive: the host resolves it as is.
            return Ok(with_nul(url));
        }
        path
    } else {
        // A relative path.
        return Ok(with_nul(url));
    };
    let wide: Vec<u16> = path.encode_utf16().collect();
    #[cfg(windows)]
    return Ok(files::translate(&wide).unwrap_or_else(|| with_nul(&wide)));
    // There is no Media Foundation off Windows (`crate::host::function`
    // finds no `mfplat.dll`), so opening a source fails before any path
    // is used, as it does when the host lacks it.
    #[cfg(not(windows))]
    Ok(with_nul(&wide))
}

fn with_nul(s: &[u16]) -> Vec<u16> {
    s.iter().copied().chain([0]).collect()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        // `from_str_radix` accepts a leading sign, so `%+1` would decode as
        // a control byte. A percent escape is exactly two hex digits.
        let hex = b
            .get(i + 1..i + 3)
            .filter(|h| h.iter().all(|c| c.is_ascii_hexdigit()))
            .and_then(|h| std::str::from_utf8(h).ok());
        match (b[i], hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The URL to give the host, or the refusal (logged once per scheme and
/// host).
fn checked(url: *const u16) -> Result<Vec<u16>, HRESULT> {
    if url.is_null() {
        return Err(E_POINTER);
    }
    // SAFETY: a NUL-terminated wide string from the title.
    let len = (0..)
        .take_while(|&i| unsafe { url.add(i).read() } != 0)
        .count();
    // SAFETY: as above, `len` characters before the NUL.
    let wide = unsafe { std::slice::from_raw_parts(url, len) };
    local(wide).map_err(|(scheme, host)| {
        static REFUSED: Mutex<Option<HashSet<(String, String)>>> = Mutex::new(None);
        let mut refused = REFUSED.lock().unwrap_or_else(|e| e.into_inner());
        if refused
            .get_or_insert_with(HashSet::new)
            .insert((scheme.clone(), host.clone()))
        {
            tracing::warn!(
                scheme,
                host,
                "media: refused a URL that is not a local file"
            );
        }
        UNSUPPORTED_SCHEME
    })
}

// The proxy resolver.

/// The host's resolver, called through its method table.
#[repr(C)]
struct Host {
    vtable: *const usize,
}

impl Host {
    /// Method `n` of the host object, typed by the caller.
    unsafe fn method<F: Copy>(this: *mut Host, n: usize) -> F {
        // SAFETY: the caller names the slot's real signature; `this` is the
        // host's live resolver.
        unsafe { std::mem::transmute_copy(&*(*this).vtable.add(n)) }
    }
}

#[repr(C)]
pub struct Resolver {
    vtable: &'static Methods,
    host: *mut Host,
    refs: AtomicU32,
}

type Unknown = *mut c_void;

#[repr(C)]
struct Methods {
    query_interface: extern "win64" fn(*mut Resolver, *const [u8; 16], *mut *mut c_void) -> HRESULT,
    add_ref: extern "win64" fn(*mut Resolver) -> u32,
    release: extern "win64" fn(*mut Resolver) -> u32,
    create_from_url: extern "win64" fn(
        *mut Resolver,
        *const u16,
        u32,
        Unknown,
        *mut u32,
        *mut Unknown,
    ) -> HRESULT,
    create_from_stream: extern "win64" fn(
        *mut Resolver,
        Unknown,
        *const u16,
        u32,
        Unknown,
        *mut u32,
        *mut Unknown,
    ) -> HRESULT,
    begin_from_url: extern "win64" fn(
        *mut Resolver,
        *const u16,
        u32,
        Unknown,
        *mut Unknown,
        Unknown,
        Unknown,
    ) -> HRESULT,
    end_from_url: extern "win64" fn(*mut Resolver, Unknown, *mut u32, *mut Unknown) -> HRESULT,
    begin_from_stream: extern "win64" fn(
        *mut Resolver,
        Unknown,
        *const u16,
        u32,
        Unknown,
        *mut Unknown,
        Unknown,
        Unknown,
    ) -> HRESULT,
    end_from_stream: extern "win64" fn(*mut Resolver, Unknown, *mut u32, *mut Unknown) -> HRESULT,
    cancel: extern "win64" fn(*mut Resolver, Unknown) -> HRESULT,
}

static METHODS: Methods = Methods {
    query_interface,
    add_ref,
    release,
    create_from_url,
    create_from_stream,
    begin_from_url,
    end_from_url,
    begin_from_stream,
    end_from_stream,
    cancel,
};

fn host(this: *mut Resolver) -> *mut Host {
    // SAFETY: title code calls methods on a proxy we made, alive until its
    // last release.
    unsafe { (*this).host }
}

/// Only the resolver's own interfaces: anything else could hand out the
/// host object unguarded.
extern "win64" fn query_interface(
    this: *mut Resolver,
    iid: *const [u8; 16],
    out: *mut *mut c_void,
) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: checked non-null.
    let iid = unsafe { *iid };
    let found = iid == IID_IUNKNOWN || iid == IID_RESOLVER;
    // SAFETY: checked non-null.
    unsafe {
        out.write(if found {
            this.cast()
        } else {
            std::ptr::null_mut()
        })
    };
    if !found {
        return E_NOINTERFACE;
    }
    add_ref(this);
    S_OK
}

extern "win64" fn add_ref(this: *mut Resolver) -> u32 {
    // SAFETY: as in `host`.
    unsafe { (*this).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

extern "win64" fn release(this: *mut Resolver) -> u32 {
    // SAFETY: as in `host`.
    let left = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if left == 0 {
        // SAFETY: made by `MFCreateSourceResolver`; this was the last
        // reference, to the proxy and to the host object it holds.
        let proxy = unsafe { Box::from_raw(this) };
        // SAFETY: slot 2 is `Release`.
        let release: extern "win64" fn(*mut Host) -> u32 = unsafe { Host::method(proxy.host, 2) };
        release(proxy.host);
    }
    left
}

extern "win64" fn create_from_url(
    this: *mut Resolver,
    url: *const u16,
    flags: u32,
    props: Unknown,
    kind: *mut u32,
    object: *mut Unknown,
) -> HRESULT {
    let url = match checked(url) {
        Ok(url) => url,
        Err(error) => {
            if !object.is_null() {
                // SAFETY: the title's out parameter.
                unsafe { object.write(std::ptr::null_mut()) };
            }
            return error;
        }
    };
    let host = host(this);
    // SAFETY: slot 3 is `CreateObjectFromURL`.
    let f: extern "win64" fn(
        *mut Host,
        *const u16,
        u32,
        Unknown,
        *mut u32,
        *mut Unknown,
    ) -> HRESULT = unsafe { Host::method(host, 3) };
    f(host, url.as_ptr(), flags, props, kind, object)
}

extern "win64" fn begin_from_url(
    this: *mut Resolver,
    url: *const u16,
    flags: u32,
    props: Unknown,
    cookie: *mut Unknown,
    callback: Unknown,
    state: Unknown,
) -> HRESULT {
    let url = match checked(url) {
        Ok(url) => url,
        Err(error) => return error,
    };
    let host = host(this);
    // SAFETY: slot 5 is `BeginCreateObjectFromURL`.
    let f: extern "win64" fn(
        *mut Host,
        *const u16,
        u32,
        Unknown,
        *mut Unknown,
        Unknown,
        Unknown,
    ) -> HRESULT = unsafe { Host::method(host, 5) };
    f(host, url.as_ptr(), flags, props, cookie, callback, state)
}

extern "win64" fn create_from_stream(
    this: *mut Resolver,
    stream: Unknown,
    url: *const u16,
    flags: u32,
    props: Unknown,
    kind: *mut u32,
    object: *mut Unknown,
) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 4 is `CreateObjectFromByteStream`; the URL is only a
    // hint for picking a handler.
    let f: extern "win64" fn(
        *mut Host,
        Unknown,
        *const u16,
        u32,
        Unknown,
        *mut u32,
        *mut Unknown,
    ) -> HRESULT = unsafe { Host::method(host, 4) };
    f(host, stream, url, flags, props, kind, object)
}

extern "win64" fn end_from_url(
    this: *mut Resolver,
    result: Unknown,
    kind: *mut u32,
    object: *mut Unknown,
) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 6 is `EndCreateObjectFromURL`.
    let f: extern "win64" fn(*mut Host, Unknown, *mut u32, *mut Unknown) -> HRESULT =
        unsafe { Host::method(host, 6) };
    f(host, result, kind, object)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn begin_from_stream(
    this: *mut Resolver,
    stream: Unknown,
    url: *const u16,
    flags: u32,
    props: Unknown,
    cookie: *mut Unknown,
    callback: Unknown,
    state: Unknown,
) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 7 is `BeginCreateObjectFromByteStream`.
    let f: extern "win64" fn(
        *mut Host,
        Unknown,
        *const u16,
        u32,
        Unknown,
        *mut Unknown,
        Unknown,
        Unknown,
    ) -> HRESULT = unsafe { Host::method(host, 7) };
    f(host, stream, url, flags, props, cookie, callback, state)
}

extern "win64" fn end_from_stream(
    this: *mut Resolver,
    result: Unknown,
    kind: *mut u32,
    object: *mut Unknown,
) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 8 is `EndCreateObjectFromByteStream`.
    let f: extern "win64" fn(*mut Host, Unknown, *mut u32, *mut Unknown) -> HRESULT =
        unsafe { Host::method(host, 8) };
    f(host, result, kind, object)
}

extern "win64" fn cancel(this: *mut Resolver, cookie: Unknown) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 9 is `CancelObjectCreation`.
    let f: extern "win64" fn(*mut Host, Unknown) -> HRESULT = unsafe { Host::method(host, 9) };
    f(host, cookie)
}

/// The host's resolver behind our proxy.
pub extern "win64" fn MFCreateSourceResolver(out: *mut *mut Resolver) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    static CREATE: OnceLock<Option<usize>> = OnceLock::new();
    let Some(create) =
        *CREATE.get_or_init(|| crate::host::function("mfplat.dll", "MFCreateSourceResolver"))
    else {
        return UNSUPPORTED_SCHEME;
    };
    // SAFETY: the host's `MFCreateSourceResolver(IMFSourceResolver**)`.
    let create: extern "win64" fn(*mut *mut Host) -> HRESULT =
        unsafe { std::mem::transmute(create) };
    let mut host = std::ptr::null_mut();
    let hr = create(&mut host);
    if hr < 0 || host.is_null() {
        return hr;
    }
    let proxy = Box::new(Resolver {
        vtable: &METHODS,
        host,
        refs: AtomicU32::new(1),
    });
    // SAFETY: checked non-null.
    unsafe { out.write(Box::into_raw(proxy)) };
    S_OK
}

/// Off Windows there is no host Media Foundation: the start and the clock,
/// attribute stores and media types are ours (real stores, as titles fill
/// them before asking for a pipeline); the source reader, the pipeline
/// itself, is refused. The title's videos are Bink: this is the fallback
/// it does not get.
#[cfg(not(windows))]
mod foundation {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Condvar, Mutex, MutexGuard, Once, PoisonError};
    use std::thread::ThreadId;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{E_NOINTERFACE, E_POINTER, HRESULT, S_OK};
    use crate::modules::com::{CoTaskMemAlloc, PropVariant, PropVariantClear};
    use crate::modules::xasync::{E_INVALIDARG, E_NOT_SUFFICIENT_BUFFER, E_NOTIMPL};
    use crate::modules::xgameruntime::{Guid, Methods};
    use crate::{HleExport, hle_export};

    #[allow(clippy::upper_case_acronyms)]
    type BOOL = i32;
    type Unknown = *mut std::ffi::c_void;
    /// The object a method is called on.
    type This = *mut Attributes;
    /// An item's key (`REFGUID`).
    type Key = *const Guid;

    const S_FALSE: HRESULT = 1;
    const E_OUTOFMEMORY: HRESULT = 0x8007_000E_u32 as i32;
    const MF_E_INVALIDTYPE: HRESULT = 0xC00D_36B4_u32 as i32;
    const MF_E_UNSUPPORTED_SERVICE: HRESULT = 0xC00D_36BA_u32 as i32;
    const MF_E_ATTRIBUTENOTFOUND: HRESULT = 0xC00D_36E6_u32 as i32;

    const VT_R8: u16 = 5;
    const VT_UNKNOWN: u16 = 13;
    const VT_UI4: u16 = 19;
    const VT_UI8: u16 = 21;
    const VT_LPWSTR: u16 = 31;
    const VT_CLSID: u16 = 72;
    const VT_BLOB_VECTOR: u16 = 0x1011;

    const IID_IUNKNOWN: Guid = Guid::new(0, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
    const IID_IMFATTRIBUTES: Guid = Guid::new(
        0x2CD2_D921,
        0xC447,
        0x44A7,
        [0xA1, 0x3C, 0x4A, 0xDA, 0xBF, 0xC2, 0x47, 0xE3],
    );
    const IID_IMFMEDIATYPE: Guid = Guid::new(
        0x44AE_0FA8,
        0xEA31,
        0x4109,
        [0x8D, 0x2E, 0x4C, 0xAE, 0x49, 0x97, 0xC5, 0x55],
    );
    pub(super) const MF_MT_MAJOR_TYPE: Guid = Guid::new(
        0x48EB_A18E,
        0xF8C9,
        0x4687,
        [0xBF, 0x11, 0x0A, 0x74, 0xC9, 0xF9, 0x6A, 0x8F],
    );
    const MF_MT_SUBTYPE: Guid = Guid::new(
        0xF7E3_4C9A,
        0x42E8,
        0x4714,
        [0xB7, 0x4B, 0xCB, 0x29, 0xD7, 0x2C, 0x35, 0xE5],
    );
    const MF_MT_USER_DATA: Guid = Guid::new(
        0xB6BC_765F,
        0x4C3B,
        0x40A4,
        [0xBD, 0x51, 0x25, 0x35, 0xB6, 0x6F, 0xE0, 0x9D],
    );
    const MF_MT_COMPRESSED: Guid = Guid::new(
        0x3AFD_0CEE,
        0x18F2,
        0x4BA5,
        [0xA1, 0x10, 0x8B, 0xEA, 0x50, 0x2E, 0x1F, 0x92],
    );
    const MF_MT_ALL_SAMPLES_INDEPENDENT: Guid = Guid::new(
        0xC917_3739,
        0x5E56,
        0x461C,
        [0xB7, 0x13, 0x46, 0xFB, 0x99, 0x5C, 0xB9, 0x5F],
    );

    /// `MF_MEDIATYPE_EQUAL_*`: major types, subtypes, the other data, the
    /// user data.
    const EQUAL_MAJOR: u32 = 1;
    const EQUAL_FORMAT_TYPES: u32 = 2;
    const EQUAL_FORMAT_DATA: u32 = 4;
    const EQUAL_USER_DATA: u32 = 8;

    // The start and the clock.

    /// `MFStartup` calls not yet matched by `MFShutdown`.
    pub(super) static STARTED: AtomicU32 = AtomicU32::new(0);

    /// Accepted for any version; counted.
    pub extern "win64" fn MFStartup(_version: u32, _flags: u32) -> HRESULT {
        STARTED.fetch_add(1, Ordering::Relaxed);
        S_OK
    }

    /// Ends one `MFStartup` (nothing to end without one).
    pub extern "win64" fn MFShutdown() -> HRESULT {
        let _ = STARTED.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
        S_OK
    }

    /// 100-nanosecond units since 1601 (UTC), as
    /// `GetSystemTimePreciseAsFileTime`.
    pub extern "win64" fn MFGetSystemTime() -> i64 {
        const UNIX_EPOCH_AS_FILE_TIME: i64 = 116_444_736_000_000_000;
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        UNIX_EPOCH_AS_FILE_TIME + (since.as_nanos() / 100) as i64
    }

    // Attribute values.

    /// One value of an attribute store, of the seven types it holds.
    #[derive(Debug, Clone, PartialEq)]
    pub(super) enum Value {
        U32(u32),
        U64(u64),
        Double(f64),
        Guid(Guid),
        /// Without its NUL.
        String(Vec<u16>),
        Blob(Vec<u8>),
        /// An interface the store holds a reference to (none when only
        /// read for a comparison).
        Unknown(usize),
    }

    impl Value {
        /// Its `MF_ATTRIBUTE_TYPE`, the `PROPVARIANT` type.
        fn vt(&self) -> u16 {
            match self {
                Value::U32(_) => VT_UI4,
                Value::U64(_) => VT_UI8,
                Value::Double(_) => VT_R8,
                Value::Guid(_) => VT_CLSID,
                Value::String(_) => VT_LPWSTR,
                Value::Blob(_) => VT_BLOB_VECTOR,
                Value::Unknown(_) => VT_UNKNOWN,
            }
        }
    }

    /// Calls slot `n` of a COM object's method table.
    ///
    /// # Safety
    /// `object` is a live interface whose slot `n` has the type `F`.
    unsafe fn method<F: Copy>(object: usize, n: usize) -> F {
        // SAFETY: the caller's interface: its first word is its table.
        unsafe {
            let table = *(object as *const *const usize);
            std::mem::transmute_copy(&*table.add(n))
        }
    }

    fn add_ref_unknown(object: usize) {
        // SAFETY: a live interface; slot 1 is `AddRef`.
        let f: extern "win64" fn(usize) -> u32 = unsafe { method(object, 1) };
        f(object);
    }

    fn release_unknown(object: usize) {
        // SAFETY: a live interface; slot 2 is `Release`.
        let f: extern "win64" fn(usize) -> u32 = unsafe { method(object, 2) };
        f(object);
    }

    /// Releases the references `values` hold (outside the store's lock:
    /// a last release runs the object's code).
    fn release_all<'a>(values: impl IntoIterator<Item = &'a Value>) {
        for value in values {
            if let Value::Unknown(object) = value {
                release_unknown(*object);
            }
        }
    }

    /// `len` bytes from `from` in new task memory; `None` if out of memory.
    fn task_copy(from: *const u8, len: usize) -> Option<*mut u8> {
        let to = CoTaskMemAlloc(len.max(1)).cast::<u8>();
        if to.is_null() {
            return None;
        }
        // SAFETY: `from` holds `len` bytes; `to` is new and as long.
        unsafe { std::ptr::copy_nonoverlapping(from, to, len) };
        Some(to)
    }

    /// A string in new task memory, with its NUL.
    fn task_string(text: &[u16]) -> Option<*mut u16> {
        let wide: Vec<u16> = text.iter().copied().chain([0]).collect();
        task_copy(wide.as_ptr().cast(), wide.len() * 2).map(<*mut u8>::cast)
    }

    /// A `PROPVARIANT` that owns a copy of `value` (an interface is
    /// `AddRef`ed), for the title to clear.
    fn to_variant(value: &Value) -> Result<PropVariant, HRESULT> {
        let mut pv = PropVariant {
            vt: value.vt(),
            ..PropVariant::default()
        };
        match value {
            Value::U32(v) => pv.data[0] = u64::from(*v),
            Value::U64(v) => pv.data[0] = *v,
            Value::Double(v) => pv.data[0] = v.to_bits(),
            Value::Guid(g) => {
                let copy = task_copy((g as *const Guid).cast(), 16).ok_or(E_OUTOFMEMORY)?;
                pv.data[0] = copy as u64;
            }
            Value::String(text) => pv.data[0] = task_string(text).ok_or(E_OUTOFMEMORY)? as u64,
            Value::Blob(bytes) => {
                let copy = task_copy(bytes.as_ptr(), bytes.len()).ok_or(E_OUTOFMEMORY)?;
                pv.data = [bytes.len() as u64, copy as u64];
            }
            Value::Unknown(object) => {
                add_ref_unknown(*object);
                pv.data[0] = *object as u64;
            }
        }
        Ok(pv)
    }

    /// The units of a NUL-terminated string.
    ///
    /// # Safety
    /// `text` is a NUL-terminated wide string.
    unsafe fn units(text: *const u16) -> Vec<u16> {
        // SAFETY: the caller's string.
        unsafe {
            let len = (0..).take_while(|&i| *text.add(i) != 0).count();
            std::slice::from_raw_parts(text, len).to_vec()
        }
    }

    /// The value a `PROPVARIANT` holds, copied (an interface is not
    /// `AddRef`ed); `None` for a type a store does not hold.
    fn from_variant(pv: &PropVariant) -> Option<Value> {
        let [first, second] = pv.data;
        Some(match pv.vt {
            VT_UI4 => Value::U32(first as u32),
            VT_UI8 => Value::U64(first),
            VT_R8 => Value::Double(f64::from_bits(first)),
            // SAFETY: a CLSID value points at its GUID.
            VT_CLSID if first != 0 => Value::Guid(unsafe { (first as Key).read_unaligned() }),
            // SAFETY: a string value points at a NUL-terminated string.
            VT_LPWSTR if first != 0 => Value::String(unsafe { units(first as *const u16) }),
            VT_BLOB_VECTOR => {
                let len = first as u32 as usize;
                if len > 0 && second == 0 {
                    return None;
                }
                let bytes = if len == 0 {
                    Vec::new()
                } else {
                    // SAFETY: a vector value points at its `len` elements.
                    unsafe { std::slice::from_raw_parts(second as *const u8, len) }.to_vec()
                };
                Value::Blob(bytes)
            }
            VT_UNKNOWN if first != 0 => Value::Unknown(first as usize),
            _ => return None,
        })
    }

    /// Calls `f` with a `PROPVARIANT` that borrows `value` (for a callee
    /// that copies it, as `SetItem` does).
    fn with_borrowed<R>(value: &Value, f: impl FnOnce(*const PropVariant) -> R) -> R {
        let mut pv = PropVariant {
            vt: value.vt(),
            ..PropVariant::default()
        };
        let text: Vec<u16>;
        match value {
            Value::U32(v) => pv.data[0] = u64::from(*v),
            Value::U64(v) => pv.data[0] = *v,
            Value::Double(v) => pv.data[0] = v.to_bits(),
            Value::Guid(g) => pv.data[0] = g as *const Guid as u64,
            Value::String(units) => {
                text = units.iter().copied().chain([0]).collect();
                pv.data[0] = text.as_ptr() as u64;
            }
            Value::Blob(bytes) => pv.data = [bytes.len() as u64, bytes.as_ptr() as u64],
            Value::Unknown(object) => pv.data[0] = *object as u64,
        }
        f(&pv)
    }

    /// The items of any attribute store, through its methods (`GetCount`,
    /// `GetItemByIndex`); interfaces in them are not held.
    fn items_of(attributes: usize) -> Result<Vec<(Guid, Value)>, HRESULT> {
        type GetCount = extern "win64" fn(usize, *mut u32) -> HRESULT;
        type GetItemByIndex = extern "win64" fn(usize, u32, *mut Guid, *mut PropVariant) -> HRESULT;
        // SAFETY: an `IMFAttributes`: slot 30 is `GetCount`, 31
        // `GetItemByIndex`.
        let (count, item): (GetCount, GetItemByIndex) =
            unsafe { (method(attributes, 30), method(attributes, 31)) };
        let mut n = 0;
        let hr = count(attributes, &mut n);
        if hr < 0 {
            return Err(hr);
        }
        let mut items = Vec::with_capacity(n as usize);
        for i in 0..n {
            let mut key = IID_IUNKNOWN;
            let mut pv = PropVariant::default();
            let hr = item(attributes, i, &mut key, &mut pv);
            if hr < 0 {
                return Err(hr);
            }
            let value = from_variant(&pv);
            PropVariantClear(&mut pv);
            items.push((key, value.ok_or(MF_E_INVALIDTYPE)?));
        }
        Ok(items)
    }

    /// Every item of `a` is in `b`, with the same value.
    fn contains(a: &[(Guid, Value)], b: &[(Guid, Value)]) -> bool {
        a.iter().all(|item| b.contains(item))
    }

    // The store.

    struct Store {
        items: Vec<(Guid, Value)>,
        /// The thread that locked the store (`LockStore`), and how often.
        owner: Option<(ThreadId, u32)>,
    }

    /// An `IMFAttributes`, or an `IMFMediaType` (which is one).
    #[repr(C)]
    pub(super) struct Attributes {
        vtable: *const *const (),
        refs: AtomicU32,
        media_type: bool,
        store: Mutex<Store>,
        unlocked: Condvar,
    }

    fn object<'a>(this: This) -> &'a Attributes {
        // SAFETY: title code calls methods on an object we made, alive
        // until its last release.
        unsafe { &*this }
    }

    impl Attributes {
        fn create(media_type: bool, capacity: usize) -> *mut Attributes {
            Box::into_raw(Box::new(Attributes {
                vtable: VTABLE.0.as_ptr(),
                refs: AtomicU32::new(1),
                media_type,
                store: Mutex::new(Store {
                    items: Vec::with_capacity(capacity),
                    owner: None,
                }),
                unlocked: Condvar::new(),
            }))
        }

        /// The store, once no other thread has it locked.
        fn store(&self) -> MutexGuard<'_, Store> {
            let me = std::thread::current().id();
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.unlocked
                .wait_while(store, |s| s.owner.is_some_and(|(t, _)| t != me))
                .unwrap_or_else(PoisonError::into_inner)
        }

        fn get(&self, key: &Guid) -> Option<Value> {
            let store = self.store();
            let found = store.items.iter().find(|(k, _)| k == key);
            found.map(|(_, v)| v.clone())
        }

        /// Stores `value` (whose reference, for an interface, the store now
        /// holds) under `key`.
        fn set(&self, key: Guid, value: Value) {
            let old = {
                let mut store = self.store();
                match store.items.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, v)) => Some(std::mem::replace(v, value)),
                    None => {
                        store.items.push((key, value));
                        None
                    }
                }
            };
            release_all(&old);
        }

        /// The items, their interfaces `AddRef`ed for the caller.
        fn held_items(&self) -> Vec<(Guid, Value)> {
            let items = self.store().items.clone();
            for (_, value) in &items {
                if let Value::Unknown(object) = value {
                    add_ref_unknown(*object);
                }
            }
            items
        }
    }

    fn read_key(key: Key) -> Result<Guid, HRESULT> {
        if key.is_null() {
            return Err(E_POINTER);
        }
        // SAFETY: checked non-null; the title's GUID.
        Ok(unsafe { key.read_unaligned() })
    }

    /// The value under `key`, or why there is none.
    fn lookup(this: This, key: Key) -> Result<Value, HRESULT> {
        let key = read_key(key)?;
        object(this).get(&key).ok_or(MF_E_ATTRIBUTENOTFOUND)
    }

    /// Writes `value` to the title's `out`.
    fn put<T>(out: *mut T, value: T) -> HRESULT {
        if out.is_null() {
            return E_POINTER;
        }
        // SAFETY: checked non-null; the title's place for a `T`.
        unsafe { out.write_unaligned(value) };
        S_OK
    }

    /// `result` of a typed getter: the value, or the error.
    fn typed<T>(out: *mut T, value: Result<Option<T>, HRESULT>) -> HRESULT {
        match value {
            Ok(Some(value)) => put(out, value),
            Ok(None) => MF_E_INVALIDTYPE,
            Err(hr) => hr,
        }
    }

    // IUnknown.

    extern "win64" fn query_interface(this: This, iid: *const Guid, out: *mut Unknown) -> HRESULT {
        if iid.is_null() || out.is_null() {
            return E_POINTER;
        }
        // SAFETY: checked non-null.
        let iid = unsafe { iid.read_unaligned() };
        let found = iid == IID_IUNKNOWN
            || iid == IID_IMFATTRIBUTES
            || (iid == IID_IMFMEDIATYPE && object(this).media_type);
        if !found {
            put(out, std::ptr::null_mut());
            return E_NOINTERFACE;
        }
        add_ref(this);
        put(out, this.cast())
    }

    extern "win64" fn add_ref(this: This) -> u32 {
        object(this).refs.fetch_add(1, Ordering::Relaxed) + 1
    }

    extern "win64" fn release(this: This) -> u32 {
        let left = object(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
        if left == 0 {
            // SAFETY: made by `Attributes::create`; this was the last
            // reference.
            let object = unsafe { Box::from_raw(this) };
            let store = object.store.into_inner();
            let items = store.unwrap_or_else(PoisonError::into_inner).items;
            release_all(items.iter().map(|(_, v)| v));
        }
        left
    }

    // IMFAttributes: reading.

    /// The value as a `PROPVARIANT` the title clears; with no place for
    /// one, whether it exists.
    extern "win64" fn get_item(this: This, key: Key, out: *mut PropVariant) -> HRESULT {
        let key = match read_key(key) {
            Ok(key) => key,
            Err(hr) => return hr,
        };
        let store = object(this).store();
        let Some((_, value)) = store.items.iter().find(|(k, _)| *k == key) else {
            return MF_E_ATTRIBUTENOTFOUND;
        };
        if out.is_null() {
            return S_OK;
        }
        match to_variant(value) {
            Ok(pv) => put(out, pv),
            Err(hr) => hr,
        }
    }

    extern "win64" fn get_item_type(this: This, key: Key, out: *mut u32) -> HRESULT {
        match lookup(this, key) {
            Ok(value) => put(out, u32::from(value.vt())),
            Err(hr) => hr,
        }
    }

    /// TRUE when the item exists with this type and value.
    extern "win64" fn compare_item(
        this: This,
        key: Key,
        value: *const PropVariant,
        out: *mut BOOL,
    ) -> HRESULT {
        if value.is_null() {
            return E_POINTER;
        }
        // SAFETY: checked non-null; the title's value.
        let theirs = from_variant(&unsafe { value.read_unaligned() });
        let ours = match lookup(this, key) {
            Ok(value) => Some(value),
            Err(MF_E_ATTRIBUTENOTFOUND) => None,
            Err(hr) => return hr,
        };
        put(out, BOOL::from(ours.is_some() && ours == theirs))
    }

    /// `MF_ATTRIBUTES_MATCH_*`: our items in theirs (0), theirs in ours
    /// (1), the same items (2), the common items equal (3), the smaller
    /// set in the other (4).
    extern "win64" fn compare(this: This, theirs: Unknown, kind: u32, out: *mut BOOL) -> HRESULT {
        if theirs.is_null() || out.is_null() {
            return E_POINTER;
        }
        if kind > 4 {
            return E_INVALIDARG;
        }
        let ours = object(this).store().items.clone();
        let theirs = match items_of(theirs as usize) {
            Ok(items) => items,
            Err(hr) => return hr,
        };
        let same = match kind {
            0 => contains(&ours, &theirs),
            1 => contains(&theirs, &ours),
            2 => contains(&ours, &theirs) && contains(&theirs, &ours),
            3 => ours
                .iter()
                .all(|(k, v)| theirs.iter().all(|(tk, tv)| tk != k || tv == v)),
            _ if ours.len() <= theirs.len() => contains(&ours, &theirs),
            _ => contains(&theirs, &ours),
        };
        put(out, BOOL::from(same))
    }

    extern "win64" fn get_uint32(this: This, key: Key, out: *mut u32) -> HRESULT {
        let value = lookup(this, key).map(|v| match v {
            Value::U32(n) => Some(n),
            _ => None,
        });
        typed(out, value)
    }

    extern "win64" fn get_uint64(this: This, key: Key, out: *mut u64) -> HRESULT {
        let value = lookup(this, key).map(|v| match v {
            Value::U64(n) => Some(n),
            _ => None,
        });
        typed(out, value)
    }

    extern "win64" fn get_double(this: This, key: Key, out: *mut f64) -> HRESULT {
        let value = lookup(this, key).map(|v| match v {
            Value::Double(n) => Some(n),
            _ => None,
        });
        typed(out, value)
    }

    extern "win64" fn get_guid(this: This, key: Key, out: *mut Guid) -> HRESULT {
        let value = lookup(this, key).map(|v| match v {
            Value::Guid(g) => Some(g),
            _ => None,
        });
        typed(out, value)
    }

    fn string(this: This, key: Key) -> Result<Option<Vec<u16>>, HRESULT> {
        lookup(this, key).map(|v| match v {
            Value::String(text) => Some(text),
            _ => None,
        })
    }

    fn blob(this: This, key: Key) -> Result<Option<Vec<u8>>, HRESULT> {
        lookup(this, key).map(|v| match v {
            Value::Blob(bytes) => Some(bytes),
            _ => None,
        })
    }

    /// Without the NUL.
    extern "win64" fn get_string_length(this: This, key: Key, out: *mut u32) -> HRESULT {
        typed(out, string(this, key).map(|s| s.map(|s| s.len() as u32)))
    }

    /// With its NUL into `cch` units; the length without it.
    extern "win64" fn get_string(
        this: This,
        key: Key,
        buffer: *mut u16,
        cch: u32,
        len: *mut u32,
    ) -> HRESULT {
        let text = match string(this, key) {
            Ok(Some(text)) => text,
            Ok(None) => return MF_E_INVALIDTYPE,
            Err(hr) => return hr,
        };
        if buffer.is_null() {
            return E_POINTER;
        }
        if (cch as usize) <= text.len() {
            return E_NOT_SUFFICIENT_BUFFER;
        }
        // SAFETY: the title's buffer of `cch` units, more than the text.
        unsafe {
            std::ptr::copy_nonoverlapping(text.as_ptr(), buffer, text.len());
            buffer.add(text.len()).write(0);
        }
        if !len.is_null() {
            put(len, text.len() as u32);
        }
        S_OK
    }

    /// In task memory, for the title to free; the length without the NUL.
    extern "win64" fn get_allocated_string(
        this: This,
        key: Key,
        out: *mut *mut u16,
        len: *mut u32,
    ) -> HRESULT {
        if out.is_null() || len.is_null() {
            return E_POINTER;
        }
        let text = match string(this, key) {
            Ok(Some(text)) => text,
            Ok(None) => return MF_E_INVALIDTYPE,
            Err(hr) => return hr,
        };
        let Some(copy) = task_string(&text) else {
            return E_OUTOFMEMORY;
        };
        put(len, text.len() as u32);
        put(out, copy)
    }

    extern "win64" fn get_blob_size(this: This, key: Key, out: *mut u32) -> HRESULT {
        typed(out, blob(this, key).map(|b| b.map(|b| b.len() as u32)))
    }

    extern "win64" fn get_blob(
        this: This,
        key: Key,
        buffer: *mut u8,
        size: u32,
        len: *mut u32,
    ) -> HRESULT {
        let bytes = match blob(this, key) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return MF_E_INVALIDTYPE,
            Err(hr) => return hr,
        };
        if buffer.is_null() {
            return E_POINTER;
        }
        if (size as usize) < bytes.len() {
            return E_NOT_SUFFICIENT_BUFFER;
        }
        // SAFETY: the title's buffer of `size` bytes, at least the blob's.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, bytes.len()) };
        if !len.is_null() {
            put(len, bytes.len() as u32);
        }
        S_OK
    }

    extern "win64" fn get_allocated_blob(
        this: This,
        key: Key,
        out: *mut *mut u8,
        len: *mut u32,
    ) -> HRESULT {
        if out.is_null() || len.is_null() {
            return E_POINTER;
        }
        let bytes = match blob(this, key) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return MF_E_INVALIDTYPE,
            Err(hr) => return hr,
        };
        let Some(copy) = task_copy(bytes.as_ptr(), bytes.len()) else {
            return E_OUTOFMEMORY;
        };
        put(len, bytes.len() as u32);
        put(out, copy)
    }

    /// The stored interface's `QueryInterface`.
    extern "win64" fn get_unknown(
        this: This,
        key: Key,
        iid: *const Guid,
        out: *mut Unknown,
    ) -> HRESULT {
        if out.is_null() {
            return E_POINTER;
        }
        let key = match read_key(key) {
            Ok(key) => key,
            Err(hr) => return hr,
        };
        // Held across the call: another thread may delete the item.
        let held = {
            let store = object(this).store();
            match store.items.iter().find(|(k, _)| *k == key) {
                Some((_, Value::Unknown(object))) => {
                    add_ref_unknown(*object);
                    Ok(*object)
                }
                Some(_) => Err(MF_E_INVALIDTYPE),
                None => Err(MF_E_ATTRIBUTENOTFOUND),
            }
        };
        let object = match held {
            Ok(object) => object,
            Err(hr) => {
                put(out, std::ptr::null_mut());
                return hr;
            }
        };
        type QueryInterface = extern "win64" fn(usize, *const Guid, *mut Unknown) -> HRESULT;
        // SAFETY: a live interface; slot 0 is `QueryInterface`.
        let query: QueryInterface = unsafe { method(object, 0) };
        let hr = query(object, iid, out);
        release_unknown(object);
        hr
    }

    // IMFAttributes: writing.

    /// A copy of the title's value; an interface is `AddRef`ed.
    extern "win64" fn set_item(this: This, key: Key, value: *const PropVariant) -> HRESULT {
        let key = match read_key(key) {
            Ok(key) => key,
            Err(hr) => return hr,
        };
        if value.is_null() {
            return E_POINTER;
        }
        // SAFETY: checked non-null; the title's value.
        let Some(value) = from_variant(&unsafe { value.read_unaligned() }) else {
            return MF_E_INVALIDTYPE;
        };
        if let Value::Unknown(object) = value {
            add_ref_unknown(object);
        }
        object(this).set(key, value);
        S_OK
    }

    /// S_OK whether or not it was there.
    extern "win64" fn delete_item(this: This, key: Key) -> HRESULT {
        let key = match read_key(key) {
            Ok(key) => key,
            Err(hr) => return hr,
        };
        let removed = {
            let mut store = object(this).store();
            let at = store.items.iter().position(|(k, _)| *k == key);
            at.map(|i| store.items.remove(i).1)
        };
        release_all(&removed);
        S_OK
    }

    extern "win64" fn delete_all_items(this: This) -> HRESULT {
        let removed = std::mem::take(&mut object(this).store().items);
        release_all(removed.iter().map(|(_, v)| v));
        S_OK
    }

    fn set_value(this: This, key: Key, value: Value) -> HRESULT {
        match read_key(key) {
            Ok(key) => {
                object(this).set(key, value);
                S_OK
            }
            Err(hr) => hr,
        }
    }

    extern "win64" fn set_uint32(this: This, key: Key, value: u32) -> HRESULT {
        set_value(this, key, Value::U32(value))
    }

    extern "win64" fn set_uint64(this: This, key: Key, value: u64) -> HRESULT {
        set_value(this, key, Value::U64(value))
    }

    extern "win64" fn set_double(this: This, key: Key, value: f64) -> HRESULT {
        set_value(this, key, Value::Double(value))
    }

    extern "win64" fn set_guid(this: This, key: Key, value: *const Guid) -> HRESULT {
        match read_key(value) {
            Ok(value) => set_value(this, key, Value::Guid(value)),
            Err(hr) => hr,
        }
    }

    extern "win64" fn set_string(this: This, key: Key, text: *const u16) -> HRESULT {
        if text.is_null() {
            return E_POINTER;
        }
        // SAFETY: checked non-null; the title's NUL-terminated string.
        set_value(this, key, Value::String(unsafe { units(text) }))
    }

    extern "win64" fn set_blob(this: This, key: Key, bytes: *const u8, size: u32) -> HRESULT {
        if bytes.is_null() && size > 0 {
            return E_POINTER;
        }
        let bytes = if size == 0 {
            Vec::new()
        } else {
            // SAFETY: the title's `size` bytes.
            unsafe { std::slice::from_raw_parts(bytes, size as usize) }.to_vec()
        };
        set_value(this, key, Value::Blob(bytes))
    }

    /// The store holds a reference to it.
    extern "win64" fn set_unknown(this: This, key: Key, value: Unknown) -> HRESULT {
        if value.is_null() {
            return E_POINTER;
        }
        let key = match read_key(key) {
            Ok(key) => key,
            Err(hr) => return hr,
        };
        add_ref_unknown(value as usize);
        object(this).set(key, Value::Unknown(value as usize));
        S_OK
    }

    /// Other threads wait for the store until the matching `UnlockStore`;
    /// the locking thread may lock again.
    extern "win64" fn lock_store(this: This) -> HRESULT {
        let me = std::thread::current().id();
        let mut store = object(this).store();
        store.owner = Some((me, store.owner.map_or(0, |(_, n)| n) + 1));
        S_OK
    }

    /// From another thread than the locking one, nothing.
    extern "win64" fn unlock_store(this: This) -> HRESULT {
        let me = std::thread::current().id();
        let object = object(this);
        let mut store = object.store();
        store.owner = match store.owner {
            Some((t, n)) if t == me && n > 1 => Some((t, n - 1)),
            Some((t, _)) if t == me => None,
            owner => owner,
        };
        if store.owner.is_none() {
            object.unlocked.notify_all();
        }
        S_OK
    }

    extern "win64" fn get_count(this: This, out: *mut u32) -> HRESULT {
        let count = object(this).store().items.len() as u32;
        put(out, count)
    }

    /// The `index`th item, in the order set; the value as [`get_item`]
    /// gives it.
    extern "win64" fn get_item_by_index(
        this: This,
        index: u32,
        key: *mut Guid,
        out: *mut PropVariant,
    ) -> HRESULT {
        if key.is_null() {
            return E_POINTER;
        }
        let store = object(this).store();
        let Some((k, value)) = store.items.get(index as usize) else {
            return E_INVALIDARG;
        };
        if !out.is_null() {
            match to_variant(value) {
                Ok(pv) => put(out, pv),
                Err(hr) => return hr,
            };
        }
        put(key, *k)
    }

    /// Replaces the items of `dest` (any `IMFAttributes`) with ours.
    extern "win64" fn copy_all_items(this: This, dest: Unknown) -> HRESULT {
        if dest.is_null() {
            return E_POINTER;
        }
        let dest = dest as usize;
        // Held, as `dest` may be this store.
        let items = object(this).held_items();
        type DeleteAll = extern "win64" fn(usize) -> HRESULT;
        type SetItem = extern "win64" fn(usize, *const Guid, *const PropVariant) -> HRESULT;
        // SAFETY: an `IMFAttributes`: slot 20 is `DeleteAllItems`, 18
        // `SetItem`.
        let (delete_all, set): (DeleteAll, SetItem) =
            unsafe { (method(dest, 20), method(dest, 18)) };
        let mut hr = delete_all(dest);
        for (key, value) in &items {
            if hr < 0 {
                break;
            }
            hr = with_borrowed(value, |pv| set(dest, key, pv));
        }
        release_all(items.iter().map(|(_, v)| v));
        hr.min(S_OK)
    }

    // IMFMediaType.

    extern "win64" fn get_major_type(this: This, out: *mut Guid) -> HRESULT {
        get_guid(this, &MF_MT_MAJOR_TYPE, out)
    }

    /// `MF_MT_COMPRESSED` if set; otherwise compressed unless all samples
    /// are independent (`MF_MT_ALL_SAMPLES_INDEPENDENT`).
    extern "win64" fn is_compressed_format(this: This, out: *mut BOOL) -> HRESULT {
        let flag = |key| match object(this).get(&key) {
            Some(Value::U32(n)) => Some(n != 0),
            _ => None,
        };
        let compressed = flag(MF_MT_COMPRESSED)
            .unwrap_or_else(|| !flag(MF_MT_ALL_SAMPLES_INDEPENDENT).unwrap_or(false));
        put(out, BOOL::from(compressed))
    }

    /// Which parts match (`MF_MEDIATYPE_EQUAL_*`): the major types; if
    /// those, the subtypes, the items other than the user data, and the
    /// user data. S_OK when all four do, else S_FALSE.
    extern "win64" fn is_equal(this: This, other: Unknown, out: *mut u32) -> HRESULT {
        if other.is_null() || out.is_null() {
            return E_POINTER;
        }
        let ours = object(this).store().items.clone();
        let theirs = match items_of(other as usize) {
            Ok(items) => items,
            Err(hr) => return hr,
        };
        let item = |items: &[(Guid, Value)], key| {
            let found = items.iter().find(|(k, _)| *k == key);
            found.map(|(_, v)| v.clone())
        };
        let same = |key| item(&ours, key) == item(&theirs, key);
        let mut flags = 0;
        if item(&ours, MF_MT_MAJOR_TYPE).is_some() && same(MF_MT_MAJOR_TYPE) {
            flags |= EQUAL_MAJOR;
            if same(MF_MT_SUBTYPE) {
                flags |= EQUAL_FORMAT_TYPES;
            }
            let data = |items: &[(Guid, Value)]| -> Vec<(Guid, Value)> {
                let rest = items.iter().filter(|(k, _)| *k != MF_MT_USER_DATA);
                rest.cloned().collect()
            };
            let (a, b) = (data(&ours), data(&theirs));
            if contains(&a, &b) && contains(&b, &a) {
                flags |= EQUAL_FORMAT_DATA;
            }
            if same(MF_MT_USER_DATA) {
                flags |= EQUAL_USER_DATA;
            }
        }
        put(out, flags);
        if flags == EQUAL_MAJOR | EQUAL_FORMAT_TYPES | EQUAL_FORMAT_DATA | EQUAL_USER_DATA {
            S_OK
        } else {
            S_FALSE
        }
    }

    /// No format structures (`AM_MEDIA_TYPE` and the like) are built.
    extern "win64" fn get_representation(_this: This, _kind: Key, _out: *mut Unknown) -> HRESULT {
        E_NOTIMPL
    }

    /// See [`get_representation`]: none was given.
    extern "win64" fn free_representation(_this: This, _kind: Key, _block: Unknown) -> HRESULT {
        E_NOTIMPL
    }

    /// `IUnknown`, `IMFAttributes` (slots 3 to 32), `IMFMediaType` (33 to
    /// 37, reached only through a media type).
    static VTABLE: Methods<38> = Methods([
        query_interface as *const (),
        add_ref as *const (),
        release as *const (),
        get_item as *const (),
        get_item_type as *const (),
        compare_item as *const (),
        compare as *const (),
        get_uint32 as *const (),
        get_uint64 as *const (),
        get_double as *const (),
        get_guid as *const (),
        get_string_length as *const (),
        get_string as *const (),
        get_allocated_string as *const (),
        get_blob_size as *const (),
        get_blob as *const (),
        get_allocated_blob as *const (),
        get_unknown as *const (),
        set_item as *const (),
        delete_item as *const (),
        delete_all_items as *const (),
        set_uint32 as *const (),
        set_uint64 as *const (),
        set_double as *const (),
        set_guid as *const (),
        set_string as *const (),
        set_blob as *const (),
        set_unknown as *const (),
        lock_store as *const (),
        unlock_store as *const (),
        get_count as *const (),
        get_item_by_index as *const (),
        copy_all_items as *const (),
        get_major_type as *const (),
        is_compressed_format as *const (),
        is_equal as *const (),
        get_representation as *const (),
        free_representation as *const (),
    ]);

    // The functions.

    /// An empty attribute store; `initial` is a capacity hint.
    pub extern "win64" fn MFCreateAttributes(out: *mut *mut Attributes, initial: u32) -> HRESULT {
        if out.is_null() {
            return E_POINTER;
        }
        put(out, Attributes::create(false, initial as usize))
    }

    /// An empty media type.
    pub extern "win64" fn MFCreateMediaType(out: *mut *mut Attributes) -> HRESULT {
        if out.is_null() {
            return E_POINTER;
        }
        put(out, Attributes::create(true, 0))
    }

    /// No media pipeline off Windows: refused.
    pub extern "win64" fn MFCreateSourceReaderFromMediaSource(
        _source: Unknown,
        _attributes: Unknown,
        out: *mut Unknown,
    ) -> HRESULT {
        static SAID: Once = Once::new();
        SAID.call_once(|| {
            tracing::warn!("media: no source reader off Windows (no media pipeline)");
        });
        if !out.is_null() {
            put(out, std::ptr::null_mut());
        }
        MF_E_UNSUPPORTED_SERVICE
    }

    pub(super) fn exports() -> Vec<HleExport> {
        vec![
            hle_export!(MFStartup),
            hle_export!(MFShutdown),
            hle_export!(MFGetSystemTime),
            hle_export!(MFCreateAttributes),
            hle_export!(MFCreateMediaType),
            hle_export!(MFCreateSourceReaderFromMediaSource),
        ]
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const KEY_A: Guid = Guid::new(1, 2, 3, [4, 5, 6, 7, 8, 9, 10, 11]);
        const KEY_B: Guid = Guid::new(2, 2, 3, [4, 5, 6, 7, 8, 9, 10, 11]);
        const VIDEO: Guid = Guid::new(
            0x7369_6476,
            0x0000,
            0x0010,
            [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
        );

        fn create() -> *mut Attributes {
            let mut out = std::ptr::null_mut();
            assert_eq!(MFCreateAttributes(&mut out, 4), S_OK);
            out
        }

        fn refs(this: This) -> u32 {
            object(this).refs.load(Ordering::Relaxed)
        }

        #[test]
        fn attributes_store_each_type() {
            let a = create();
            let key = |n: u32| Guid::new(n, 0, 0, [0; 8]);
            assert_eq!(set_uint32(a, &key(1), 7), S_OK);
            assert_eq!(set_uint64(a, &key(2), 1 << 40), S_OK);
            assert_eq!(set_double(a, &key(3), 2.5), S_OK);
            assert_eq!(set_guid(a, &key(4), &KEY_A), S_OK);
            let text: Vec<u16> = "clip\0".encode_utf16().collect();
            assert_eq!(set_string(a, &key(5), text.as_ptr()), S_OK);
            assert_eq!(set_blob(a, &key(6), [1u8, 2, 3].as_ptr(), 3), S_OK);
            let inner = create();
            assert_eq!(set_unknown(a, &key(7), inner.cast()), S_OK);
            assert_eq!(refs(inner), 2);

            let (mut n32, mut n64, mut d, mut g) = (0u32, 0u64, 0f64, KEY_B);
            assert_eq!(get_uint32(a, &key(1), &mut n32), S_OK);
            assert_eq!(get_uint64(a, &key(2), &mut n64), S_OK);
            assert_eq!(get_double(a, &key(3), &mut d), S_OK);
            assert_eq!(get_guid(a, &key(4), &mut g), S_OK);
            assert_eq!((n32, n64, d, g), (7, 1 << 40, 2.5, KEY_A));
            assert_eq!(get_uint64(a, &key(1), &mut n64), MF_E_INVALIDTYPE);
            assert_eq!(get_uint32(a, &key(9), &mut n32), MF_E_ATTRIBUTENOTFOUND);

            let mut len = 0;
            assert_eq!(get_string_length(a, &key(5), &mut len), S_OK);
            assert_eq!(len, 4);
            let mut buffer = [0u16; 5];
            let at = buffer.as_mut_ptr();
            let short = get_string(a, &key(5), at, 4, &mut len);
            assert_eq!(short, E_NOT_SUFFICIENT_BUFFER);
            assert_eq!(get_string(a, &key(5), at, 5, &mut len), S_OK);
            assert_eq!(&buffer[..], &text[..]);
            let mut allocated = std::ptr::null_mut();
            let got = get_allocated_string(a, &key(5), &mut allocated, &mut len);
            assert_eq!(got, S_OK);
            // SAFETY: a NUL-terminated string in task memory.
            assert_eq!(unsafe { units(allocated) }, &text[..4]);
            crate::modules::com::CoTaskMemFree(allocated.cast());

            assert_eq!(get_blob_size(a, &key(6), &mut len), S_OK);
            assert_eq!(len, 3);
            let mut bytes = [0u8; 3];
            let at = bytes.as_mut_ptr();
            let short = get_blob(a, &key(6), at, 2, &mut len);
            assert_eq!(short, E_NOT_SUFFICIENT_BUFFER);
            assert_eq!(get_blob(a, &key(6), at, 3, &mut len), S_OK);
            assert_eq!(bytes, [1, 2, 3]);

            let mut found = std::ptr::null_mut();
            let got = get_unknown(a, &key(7), &IID_IMFATTRIBUTES, &mut found);
            assert_eq!(got, S_OK);
            assert_eq!(found, inner.cast());
            assert_eq!(refs(inner), 3);
            release(inner);

            let mut kind = 0;
            assert_eq!(get_item_type(a, &key(6), &mut kind), S_OK);
            assert_eq!(kind, u32::from(VT_BLOB_VECTOR));
            let mut pv = PropVariant::default();
            assert_eq!(get_item(a, &key(5), &mut pv), S_OK);
            assert_eq!(pv.vt, VT_LPWSTR);
            assert_eq!(PropVariantClear(&mut pv), S_OK);
            let absent = get_item(a, &key(9), std::ptr::null_mut());
            assert_eq!(absent, MF_E_ATTRIBUTENOTFOUND);
            let mut same = 0;
            let probe = PropVariant {
                vt: VT_UI4,
                data: [7, 0],
                ..PropVariant::default()
            };
            assert_eq!(compare_item(a, &key(1), &probe, &mut same), S_OK);
            assert_eq!(same, 1);

            // Through the method table, as a title calls them.
            let mut count = 0;
            // SAFETY: slot 30 is `GetCount`.
            let get_count: extern "win64" fn(usize, *mut u32) -> HRESULT =
                unsafe { method(a as usize, 30) };
            assert_eq!(get_count(a as usize, &mut count), S_OK);
            assert_eq!(count, 7);

            assert_eq!(delete_item(a, &key(7)), S_OK);
            assert_eq!(refs(inner), 1);
            assert_eq!(delete_item(a, &key(7)), S_OK);
            assert_eq!(get_count(a as usize, &mut count), S_OK);
            assert_eq!(count, 6);
            assert_eq!(release(a), 0);
            assert_eq!(release(inner), 0);
        }

        #[test]
        fn items_are_indexed_copied_and_compared() {
            let a = create();
            let text: Vec<u16> = "x\0".encode_utf16().collect();
            assert_eq!(set_uint32(a, &KEY_A, 1), S_OK);
            assert_eq!(set_string(a, &KEY_B, text.as_ptr()), S_OK);
            let mut key = IID_IUNKNOWN;
            let mut pv = PropVariant::default();
            assert_eq!(get_item_by_index(a, 1, &mut key, &mut pv), S_OK);
            assert_eq!((key, pv.vt), (KEY_B, VT_LPWSTR));
            assert_eq!(PropVariantClear(&mut pv), S_OK);
            assert_eq!(get_item_by_index(a, 2, &mut key, &mut pv), E_INVALIDARG);

            let b = create();
            assert_eq!(set_double(b, &VIDEO, 1.0), S_OK);
            assert_eq!(copy_all_items(a, b.cast()), S_OK);
            let mut count = 0;
            assert_eq!(get_count(b, &mut count), S_OK);
            assert_eq!(count, 2, "the destination's own items are replaced");
            let mut same = 0;
            assert_eq!(compare(a, b.cast(), 2, &mut same), S_OK);
            assert_eq!(same, 1);
            assert_eq!(set_uint32(b, &VIDEO, 5), S_OK);
            assert_eq!(compare(a, b.cast(), 0, &mut same), S_OK);
            assert_eq!(same, 1, "ours are all in theirs");
            assert_eq!(compare(a, b.cast(), 2, &mut same), S_OK);
            assert_eq!(same, 0);
            assert_eq!(compare(a, b.cast(), 4, &mut same), S_OK);
            assert_eq!(same, 1);
            // A copy onto itself keeps the items.
            assert_eq!(copy_all_items(a, a.cast()), S_OK);
            assert_eq!(get_count(a, &mut count), S_OK);
            assert_eq!(count, 2);
            assert_eq!(delete_all_items(a), S_OK);
            assert_eq!(get_count(a, &mut count), S_OK);
            assert_eq!(count, 0);
            assert_eq!(lock_store(a), S_OK);
            // The locking thread still may.
            assert_eq!(set_uint32(a, &KEY_A, 1), S_OK);
            assert_eq!(unlock_store(a), S_OK);
            release(a);
            release(b);
        }

        #[test]
        fn media_types_know_their_major_type() {
            let mut t = std::ptr::null_mut();
            assert_eq!(MFCreateMediaType(&mut t), S_OK);
            let mut major = IID_IUNKNOWN;
            assert_eq!(get_major_type(t, &mut major), MF_E_ATTRIBUTENOTFOUND);
            assert_eq!(set_guid(t, &MF_MT_MAJOR_TYPE, &VIDEO), S_OK);
            // SAFETY: slot 33 is `GetMajorType`.
            let get: extern "win64" fn(usize, *mut Guid) -> HRESULT =
                unsafe { method(t as usize, 33) };
            assert_eq!(get(t as usize, &mut major), S_OK);
            assert_eq!(major, VIDEO);
            let mut compressed = 0;
            assert_eq!(is_compressed_format(t, &mut compressed), S_OK);
            assert_eq!(compressed, 1);

            let mut u = std::ptr::null_mut();
            assert_eq!(MFCreateMediaType(&mut u), S_OK);
            assert_eq!(copy_all_items(t, u.cast()), S_OK);
            let mut flags = 0;
            assert_eq!(is_equal(t, u.cast(), &mut flags), S_OK);
            assert_eq!(flags, 0xF);
            assert_eq!(set_guid(u, &MF_MT_SUBTYPE, &KEY_A), S_OK);
            assert_eq!(is_equal(t, u.cast(), &mut flags), S_FALSE);
            assert_eq!(flags, EQUAL_MAJOR | EQUAL_USER_DATA);
            let mut nothing = std::ptr::null_mut();
            assert_eq!(get_representation(t, &KEY_A, &mut nothing), E_NOTIMPL);

            // Only a media type answers for `IMFMediaType`.
            let mut out = std::ptr::null_mut();
            assert_eq!(query_interface(t, &IID_IMFMEDIATYPE, &mut out), S_OK);
            release(t);
            let a = create();
            let refused = query_interface(a, &IID_IMFMEDIATYPE, &mut out);
            assert_eq!(refused, E_NOINTERFACE);
            assert!(out.is_null());
            release(a);
            release(t);
            release(u);
        }

        #[test]
        fn the_clock_is_the_system_time_and_readers_are_refused() {
            assert_eq!(MFStartup(0x0002_0070, 0), S_OK);
            assert!(STARTED.load(Ordering::Relaxed) >= 1);
            let mut ft = super::super::super::win32::time::FILETIME::default();
            super::super::super::win32::time::GetSystemTimePreciseAsFileTime(&mut ft);
            let now = (i64::from(ft.high) << 32) | i64::from(ft.low);
            assert!((MFGetSystemTime() - now).abs() < 10_000_000);
            let mut reader = std::ptr::dangling_mut();
            let null = std::ptr::null_mut();
            let refused = MFCreateSourceReaderFromMediaSource(null, null, &mut reader);
            assert_eq!(refused, MF_E_UNSUPPORTED_SERVICE);
            assert!(reader.is_null());
            assert_eq!(MFShutdown(), S_OK);
        }
    }
}

/// The DLLs served: off Windows also `mfreadwrite.dll`, whose source reader
/// is refused there (on Windows it is the host's).
#[cfg(windows)]
const DLLS: &[&str] = &["mfplat.dll"];
#[cfg(not(windows))]
const DLLS: &[&str] = &["mfplat.dll", "mfreadwrite.dll"];

pub(crate) fn module() -> HleModule {
    let exports = vec![hle_export!(MFCreateSourceResolver)];
    #[cfg(not(windows))]
    let exports = [exports, foundation::exports()].concat();
    HleModule {
        name: "media",
        dlls: DLLS,
        exports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn text(v: &[u16]) -> String {
        String::from_utf16_lossy(v.strip_suffix(&[0]).unwrap_or(v))
    }

    #[test]
    fn percent_decode_requires_two_hex_digits() {
        assert_eq!(percent_decode("%20"), " ");
        assert_eq!(percent_decode("%+1"), "%+1");
        assert_eq!(percent_decode("%2"), "%2");
        assert_eq!(percent_decode("%%20"), "% ");
        assert_eq!(percent_decode("a%2Gb"), "a%2Gb");
    }

    // Mounts a drive with the Windows `files`.
    #[cfg(windows)]
    #[test]
    fn only_local_files_reach_the_host() {
        // Network schemes and shares are refused, naming scheme and host.
        let refused = |url: &str| local(&wide(url)).unwrap_err();
        assert_eq!(
            refused("https://cdn.example.com/a.mp4"),
            ("https".into(), "cdn.example.com".into())
        );
        assert_eq!(refused("RTSP://10.0.0.1:554/x").0, "rtsp");
        assert_eq!(refused("mms://h/x").0, "mms");
        assert_eq!(
            refused(r"\\server\share\a.mp4"),
            ("unc".into(), "server".into())
        );
        assert_eq!(
            refused("file://server/share/a.mp4"),
            ("file".into(), "server".into())
        );

        // A path on a virtual drive goes to its host folder, also as a
        // `file:` URL; other local files pass as they are.
        // Checked by opening the files: `files` may spell the host root
        // differently (absolute, `\\?\` for long paths) from the temp dir.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("movies")).unwrap();
        std::fs::write(dir.path().join("movies").join("intro.mp4"), b"1").unwrap();
        std::fs::write(dir.path().join("movies").join("intro a.mp4"), b"2").unwrap();
        let letter = files::mount(dir.path()).expect("a free drive letter");
        let host = text(&local(&wide(&format!(r"{letter}:\movies\intro.mp4"))).unwrap());
        assert_eq!(
            std::fs::read(&host).ok().as_deref(),
            Some(&b"1"[..]),
            "{host}"
        );
        let from_url =
            text(&local(&wide(&format!("file:///{letter}:/movies/intro%20a.mp4"))).unwrap());
        assert_eq!(
            std::fs::read(&from_url).ok().as_deref(),
            Some(&b"2"[..]),
            "{from_url}"
        );
        assert_eq!(
            text(&local(&wide("file:///C:/Windows/a.wav")).unwrap()),
            r"C:\Windows\a.wav"
        );
        assert_eq!(text(&local(&wide("clip.mp4")).unwrap()), "clip.mp4");
    }

    /// Other spellings of `\\server\share\a.mp4`, as paths and as `file:`
    /// URLs without a host.
    const SHARE_PATHS: [&str; 3] = [
        r"/\server\share\a.mp4",
        r"\/server/share/a.mp4",
        r"\??\UNC\server\share\a.mp4",
    ];
    const SHARE_URLS: [&str; 5] = [
        "file:////server/share/a.mp4",
        "file://///server/share/a.mp4",
        r"file:\\server\share\a.mp4",
        "file:/%5Cserver/share/a.mp4",
        "file:///%5C%5Cserver/share/a.mp4",
    ];

    #[test]
    fn shares_are_refused_however_they_are_spelled() {
        let asked = |url: &str| local(&wide(url)).map(|v| text(&v));
        for path in SHARE_PATHS {
            assert_eq!(asked(path), Err(("unc".into(), "server".into())), "{path}");
        }
        for url in SHARE_URLS {
            assert_eq!(asked(url), Err(("file".into(), "server".into())), "{url}");
        }
        // Local files that look alike still pass: one leading separator, a
        // drive after the slashes, a drive after the object prefix, and the
        // path of a URL that names this machine.
        for local_file in [
            r"\movies\a.mp4",
            "file:///movies/a.mp4",
            r"\??\C:\Windows\a.wav",
            "file://localhost//server/share/a.mp4",
        ] {
            assert_eq!(asked(local_file), Ok(local_file.into()), "{local_file}");
        }
        assert_eq!(
            asked("file:////C:/Windows/a.wav"),
            Ok(r"C:\Windows\a.wav".into())
        );
    }

    /// What the host makes of those spellings: the share, for each.
    #[cfg(windows)]
    #[test]
    fn the_host_reads_those_spellings_as_shares() {
        for path in &SHARE_PATHS[..2] {
            assert_eq!(
                std::path::absolute(path).unwrap().to_str(),
                Some(r"\\server\share\a.mp4"),
                "{path}"
            );
        }
        // The object prefix reaches the host's file calls as it is.
        let windows = std::env::var("SystemRoot").unwrap();
        assert!(std::fs::metadata(format!(r"\??\{windows}")).is_ok());

        let from_url = files::host!("shlwapi.dll", "PathCreateFromUrlW":
            extern "win64" fn(*const u16, *mut u16, *mut u32, u32) -> HRESULT);
        let host_path = |url: &str| {
            let url: Vec<u16> = url.encode_utf16().chain([0]).collect();
            let (mut path, mut n) = ([0u16; 260], 260);
            assert_eq!(from_url(url.as_ptr(), path.as_mut_ptr(), &mut n, 0), S_OK);
            String::from_utf16_lossy(&path[..n as usize])
        };
        for url in SHARE_URLS {
            let path = host_path(url);
            assert!(
                path.starts_with(r"\\") && path.ends_with(r"server\share\a.mp4"),
                "{url}: {path}"
            );
        }
        // And of the ones that pass: local paths.
        assert_eq!(
            host_path("file://localhost//server/share/a.mp4"),
            r"\server\share\a.mp4"
        );
        assert_eq!(host_path("file:////C:/Windows/a.wav"), r"C:\Windows\a.wav");
        assert_eq!(host_path("file:///movies/a.mp4"), r"\movies\a.mp4");
    }

    #[test]
    fn interface_ids_are_the_resolvers() {
        assert_eq!(&IID_IUNKNOWN[8..], &[0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
        assert_eq!(&IID_RESOLVER[..4], &[0x2D, 0xA3, 0xE5, 0xFB]);
    }
}
