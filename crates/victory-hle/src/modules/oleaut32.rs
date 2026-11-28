//! `oleaut32.dll` off Windows: `BSTR`s and plain `VARIANT`s. A `BSTR` points
//! at its UTF-16 text, preceded by its length in bytes (4 bytes) and
//! followed by a NUL; the block is task memory (`CoTaskMemAlloc`, the C
//! runtime's heap). No `SAFEARRAY`, no `VT_BYREF`, no `IDispatch`.
#![allow(non_snake_case)]
// Title code calls these through its import table, passing pointers the real
// API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
// Windows' own type names, so that signatures read as its documentation.
#![allow(clippy::upper_case_acronyms)]

use std::ffi::c_void;
use std::sync::Once;

use super::com::{CoTaskMemAlloc, CoTaskMemFree, PropVariant};
use crate::{HleExport, HleModule, hle_export};

type HRESULT = i32;
type BSTR = *mut u16;
type INT = i32;
/// A `VARIANT`: 24 bytes, its type at 0 and its value at 8, as a
/// `PROPVARIANT`.
pub type VARIANT = PropVariant;

const S_OK: HRESULT = 0;
const E_NOTIMPL: HRESULT = 0x8000_4001_u32 as i32;
const E_INVALIDARG: HRESULT = 0x8007_0057_u32 as i32;
const E_OUTOFMEMORY: HRESULT = 0x8007_000E_u32 as i32;

const VT_EMPTY: u16 = 0;
const VT_BSTR: u16 = 8;
const VT_DISPATCH: u16 = 9;
const VT_UNKNOWN: u16 = 13;
const VT_ARRAY: u16 = 0x2000;
const VT_BYREF: u16 = 0x4000;

/// The text starts this far into its block: the heap's blocks are 16-byte
/// aligned, so the text is 8-byte aligned (as on 64-bit Windows) with the
/// length in the 4 bytes before it.
const TEXT_OFFSET: usize = 8;

/// A new `BSTR` of `bytes` bytes copied from `from` (zeroed for null), and
/// a NUL; null when out of memory.
fn alloc_bytes(from: *const u8, bytes: u32) -> BSTR {
    let Some(size) = (bytes as usize).checked_add(TEXT_OFFSET + 2) else {
        return std::ptr::null_mut();
    };
    let block = CoTaskMemAlloc(size).cast::<u8>();
    if block.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: a new block of `size` bytes; `from`, when non-null, holds
    // `bytes` bytes (the title's).
    unsafe {
        let text = block.add(TEXT_OFFSET);
        text.sub(4).cast::<u32>().write(bytes);
        if from.is_null() {
            text.write_bytes(0, bytes as usize);
        } else {
            std::ptr::copy(from, text, bytes as usize);
        }
        text.add(bytes as usize)
            .cast::<[u8; 2]>()
            .write_unaligned([0; 2]);
        text.cast()
    }
}

/// The units before a NUL.
fn wide_len(text: *const u16) -> u32 {
    // SAFETY: the title passes a NUL-terminated string.
    unsafe { (0..).take_while(|&i| *text.add(i) != 0).count() as u32 }
}

/// A copy of a NUL-terminated string; null for null.
pub extern "win64" fn SysAllocString(text: *const u16) -> BSTR {
    if text.is_null() {
        return std::ptr::null_mut();
    }
    SysAllocStringLen(text, wide_len(text))
}

/// `len` units of `text` (zeroed for null).
pub extern "win64" fn SysAllocStringLen(text: *const u16, len: u32) -> BSTR {
    match len.checked_mul(2) {
        Some(bytes) => alloc_bytes(text.cast(), bytes),
        None => std::ptr::null_mut(),
    }
}

/// `bytes` raw bytes of `text` (zeroed for null).
pub extern "win64" fn SysAllocStringByteLen(text: *const i8, bytes: u32) -> BSTR {
    alloc_bytes(text.cast(), bytes)
}

/// Frees the old string of `*bstr` (after the copy: `text` may be in it) and
/// stores the new one; FALSE when out of memory.
fn reallocate(bstr: *mut BSTR, new: BSTR) -> INT {
    if bstr.is_null() || new.is_null() {
        return 0;
    }
    // SAFETY: checked non-null; the title's string variable.
    unsafe {
        SysFreeString(bstr.read());
        bstr.write(new);
    }
    1
}

pub extern "win64" fn SysReAllocString(bstr: *mut BSTR, text: *const u16) -> INT {
    if bstr.is_null() {
        return 0;
    }
    reallocate(bstr, SysAllocString(text))
}

pub extern "win64" fn SysReAllocStringLen(bstr: *mut BSTR, text: *const u16, len: u32) -> INT {
    if bstr.is_null() {
        return 0;
    }
    reallocate(bstr, SysAllocStringLen(text, len))
}

/// Nothing for null.
pub extern "win64" fn SysFreeString(bstr: BSTR) {
    if !bstr.is_null() {
        // SAFETY: a `BSTR` of ours: its block starts `TEXT_OFFSET` before.
        CoTaskMemFree(unsafe { bstr.cast::<u8>().sub(TEXT_OFFSET) }.cast::<c_void>());
    }
}

/// The length in bytes (0 for null).
pub extern "win64" fn SysStringByteLen(bstr: BSTR) -> u32 {
    if bstr.is_null() {
        return 0;
    }
    // SAFETY: a `BSTR`'s byte length is the 4 bytes before its text.
    unsafe { bstr.cast::<u8>().sub(4).cast::<u32>().read_unaligned() }
}

/// The length in units (0 for null).
pub extern "win64" fn SysStringLen(bstr: BSTR) -> u32 {
    SysStringByteLen(bstr) / 2
}

/// A copy of a `BSTR`, its byte length kept; `None` when out of memory.
pub(crate) fn duplicate(bstr: BSTR) -> Option<BSTR> {
    if bstr.is_null() {
        return Some(bstr);
    }
    let copy = SysAllocStringByteLen(bstr.cast(), SysStringByteLen(bstr));
    (!copy.is_null()).then_some(copy)
}

// VARIANTs.

/// Calls an interface's `AddRef` (slot 1) or `Release` (slot 2).
fn interface_call(object: u64, slot: usize) {
    if object == 0 {
        return;
    }
    type Method = extern "win64" fn(*mut c_void) -> u32;
    // SAFETY: a COM interface pointer of the title's: its first word is its
    // method table, whose slots 1 and 2 are `AddRef` and `Release`.
    unsafe {
        let table = *(object as *const *const usize);
        let method: Method = std::mem::transmute(*table.add(slot));
        method(object as *mut c_void);
    }
}

fn unsupported(vt: u16) -> bool {
    if vt & (VT_ARRAY | VT_BYREF) == 0 {
        return false;
    }
    static SAID: Once = Once::new();
    SAID.call_once(|| {
        tracing::warn!(
            vt = format_args!("{vt:#x}"),
            "a VARIANT array or reference: not supported, its value is left"
        );
    });
    true
}

/// `VT_EMPTY`.
pub extern "win64" fn VariantInit(v: *mut VARIANT) {
    if !v.is_null() {
        // SAFETY: checked non-null; the title's VARIANT.
        unsafe { (*v).vt = VT_EMPTY };
    }
}

/// Frees a `BSTR`, releases an interface, then `VT_EMPTY`.
pub extern "win64" fn VariantClear(v: *mut VARIANT) -> HRESULT {
    if v.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; the title's VARIANT.
    let (vt, value) = unsafe { ((*v).vt, (*v).data[0]) };
    if !unsupported(vt) {
        match vt {
            VT_BSTR => SysFreeString(value as BSTR),
            VT_UNKNOWN | VT_DISPATCH => interface_call(value, 2),
            _ => {}
        }
    }
    // SAFETY: as above.
    unsafe { (*v).vt = VT_EMPTY };
    S_OK
}

/// [`VariantClear`] of `dst`, then `src` copied: a `BSTR` duplicated, an
/// interface `AddRef`ed.
pub extern "win64" fn VariantCopy(dst: *mut VARIANT, src: *const VARIANT) -> HRESULT {
    if dst.is_null() || src.is_null() {
        return E_INVALIDARG;
    }
    if std::ptr::eq(dst, src) {
        return S_OK;
    }
    // SAFETY: checked non-null; the title's VARIANT.
    let mut value = unsafe { src.read_unaligned() };
    if unsupported(value.vt) {
        return E_NOTIMPL;
    }
    let hr = VariantClear(dst);
    if hr != S_OK {
        return hr;
    }
    match value.vt {
        VT_BSTR => match duplicate(value.data[0] as BSTR) {
            Some(copy) => value.data[0] = copy as u64,
            None => return E_OUTOFMEMORY,
        },
        VT_UNKNOWN | VT_DISPATCH => interface_call(value.data[0], 1),
        _ => {}
    }
    // SAFETY: checked non-null; the title's VARIANT.
    unsafe { dst.write_unaligned(value) };
    S_OK
}

/// An export by ordinal.
fn ordinal(name: &'static str, address: usize) -> HleExport {
    HleExport { name, address }
}

fn exports() -> Vec<HleExport> {
    vec![
        hle_export!(SysAllocString),
        hle_export!(SysReAllocString),
        hle_export!(SysAllocStringLen),
        hle_export!(SysReAllocStringLen),
        hle_export!(SysFreeString),
        hle_export!(SysStringLen),
        hle_export!(VariantInit),
        hle_export!(VariantClear),
        hle_export!(VariantCopy),
        hle_export!(SysStringByteLen),
        hle_export!(SysAllocStringByteLen),
        ordinal("#2", SysAllocString as *const () as usize),
        ordinal("#3", SysReAllocString as *const () as usize),
        ordinal("#4", SysAllocStringLen as *const () as usize),
        ordinal("#5", SysReAllocStringLen as *const () as usize),
        ordinal("#6", SysFreeString as *const () as usize),
        ordinal("#7", SysStringLen as *const () as usize),
        ordinal("#8", VariantInit as *const () as usize),
        ordinal("#9", VariantClear as *const () as usize),
        ordinal("#10", VariantCopy as *const () as usize),
        ordinal("#149", SysStringByteLen as *const () as usize),
        ordinal("#150", SysAllocStringByteLen as *const () as usize),
    ]
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "oleaut32",
        dlls: &["oleaut32.dll"],
        exports: exports(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::modules::xgameruntime::Methods;

    fn w(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    fn text(bstr: BSTR) -> String {
        // SAFETY: a BSTR of `SysStringLen` units.
        let units = unsafe { std::slice::from_raw_parts(bstr, SysStringLen(bstr) as usize) };
        String::from_utf16(units).unwrap()
    }

    #[test]
    fn strings_are_allocated_measured_and_freed() {
        let hello = w("hello");
        let s = SysAllocString(hello.as_ptr());
        assert_eq!((SysStringLen(s), SysStringByteLen(s)), (5, 10));
        assert_eq!(s as usize % 8, 0, "8-byte aligned text");
        // SAFETY: the NUL after the text.
        assert_eq!(unsafe { *s.add(5) }, 0);
        assert_eq!(text(s), "hello");
        assert!(SysAllocString(std::ptr::null()).is_null());
        assert_eq!(SysStringLen(std::ptr::null_mut()), 0);
        SysFreeString(std::ptr::null_mut());

        let zeroed = SysAllocStringLen(std::ptr::null(), 3);
        assert_eq!(text(zeroed), "\0\0\0");
        SysFreeString(zeroed);

        let mut v = s;
        assert_eq!(SysReAllocStringLen(&mut v, hello.as_ptr(), 4), 1);
        assert_eq!(text(v), "hell");
        assert_eq!(v as usize % 8, 0);
        let world = w("world!");
        assert_eq!(SysReAllocString(&mut v, world.as_ptr()), 1);
        assert_eq!(text(v), "world!");
        SysFreeString(v);

        let odd = SysAllocStringByteLen(c"abc".as_ptr(), 3);
        assert_eq!((SysStringByteLen(odd), SysStringLen(odd)), (3, 1));
        // SAFETY: 3 bytes and the NUL.
        let bytes = unsafe { std::slice::from_raw_parts(odd.cast::<u8>(), 5) };
        assert_eq!(bytes, b"abc\0\0");
        SysFreeString(odd);
    }

    #[repr(C)]
    struct Counted {
        vtable: *const *const (),
        add_refs: AtomicU32,
        releases: AtomicU32,
    }

    extern "win64" fn add_ref(this: *mut Counted) -> u32 {
        // SAFETY: the test's object.
        unsafe { (*this).add_refs.fetch_add(1, Ordering::Relaxed) + 2 }
    }

    extern "win64" fn release(this: *mut Counted) -> u32 {
        // SAFETY: the test's object.
        unsafe { (*this).releases.fetch_add(1, Ordering::Relaxed) };
        1
    }

    static COUNTED: Methods<3> =
        Methods([std::ptr::null(), add_ref as *const (), release as *const ()]);

    #[test]
    fn variants_clear_and_copy() {
        let mut v = VARIANT {
            vt: 3,
            ..Default::default()
        };
        VariantInit(&mut v);
        assert_eq!(v.vt, VT_EMPTY);

        let hi = w("hi");
        v.vt = VT_BSTR;
        v.data[0] = SysAllocString(hi.as_ptr()) as u64;
        let mut copy = VARIANT::default();
        assert_eq!(VariantCopy(&mut copy, &v), S_OK);
        assert_eq!(copy.vt, VT_BSTR);
        assert_ne!(copy.data[0], v.data[0]);
        assert_eq!(text(copy.data[0] as BSTR), "hi");
        assert_eq!(VariantClear(&mut v), S_OK);
        assert_eq!(v.vt, VT_EMPTY);
        assert_eq!(VariantClear(&mut copy), S_OK);

        let object = Counted {
            vtable: COUNTED.0.as_ptr(),
            add_refs: AtomicU32::new(0),
            releases: AtomicU32::new(0),
        };
        let mut u = VARIANT {
            vt: VT_UNKNOWN,
            data: [(&raw const object) as u64, 0],
            ..Default::default()
        };
        let mut other = VARIANT::default();
        assert_eq!(VariantCopy(&mut other, &u), S_OK);
        assert_eq!(object.add_refs.load(Ordering::Relaxed), 1);
        assert_eq!(VariantClear(&mut u), S_OK);
        assert_eq!(VariantClear(&mut other), S_OK);
        assert_eq!(object.releases.load(Ordering::Relaxed), 2);
        assert_eq!(u.vt, VT_EMPTY);

        let array = VARIANT {
            vt: VT_ARRAY | VT_BSTR,
            ..Default::default()
        };
        assert_eq!(VariantCopy(&mut other, &array), E_NOTIMPL);
    }

    #[test]
    fn ordinals_name_their_functions() {
        let m = module();
        let by = |name: &str| m.exports.iter().find(|e| e.name == name).unwrap().address;
        let pairs = [
            ("#2", "SysAllocString"),
            ("#3", "SysReAllocString"),
            ("#4", "SysAllocStringLen"),
            ("#5", "SysReAllocStringLen"),
            ("#6", "SysFreeString"),
            ("#7", "SysStringLen"),
            ("#8", "VariantInit"),
            ("#9", "VariantClear"),
            ("#10", "VariantCopy"),
            ("#149", "SysStringByteLen"),
            ("#150", "SysAllocStringByteLen"),
        ];
        for (n, name) in pairs {
            assert_eq!(by(n), by(name), "{n}");
        }
        let found = crate::registry::lookup("OLEAUT32.dll", "#6");
        assert_eq!(found, Some(by("SysFreeString")));
        assert_eq!(m.exports.len(), 22);
    }
}
