//! MSVCP140's iostream and locale classes: the members of `ios_base`,
//! `basic_ios`, `basic_streambuf`, `basic_istream`, `basic_ostream`,
//! `basic_iostream`, `locale`, `_Locimp`, `_Locinfo`, `_Yarn`, the
//! `codecvt<char, char, mbstate_t>` and `ctype<wchar_t>` facets and
//! `_Fiopen` that the title imports (93 names, served under `msvcp`'s DLLs).
//!
//! The title's own code (MSVC 2019/2022, the public STL headers) inlines
//! the rest of these classes and reads and writes their members directly,
//! so the objects here are laid out as `<xiosbase>`, `<ios>`,
//! `<streambuf>`, `<istream>`, `<ostream>`, `<xlocale>` and `<xlocinfo>`
//! lay them out for x64, and every virtual call goes through the object's
//! own vftable at the headers' slots (the object is usually the title's
//! `basic_filebuf` or `basic_stringbuf`). The layouts:
//!
//! - `ios_base` (72 bytes): vftable, `_Stdstr` (8), `_Mystate` (0x10),
//!   `_Except`, `_Fmtfl`, `_Prec` (0x20), `_Wide`, `_Arr`, `_Calls`,
//!   `_Ploc` (0x40). `basic_ios<E>` (96): then `_Mystrbuf` (0x48),
//!   `_Tiestr` (0x50), `_Fillch` (0x58).
//! - `basic_streambuf<E>` (104): vftable, `_Gfirst`, `_Pfirst`,
//!   `_IGfirst`, `_IPfirst`, `_Gnext`, `_Pnext`, `_IGnext`, `_IPnext`,
//!   `_Gcount`, `_Pcount`, `_IGcount`, `_IPcount`, `_Plocale` (0x60). No
//!   lock member: `_Lock`/`_Unlock` are virtual and do nothing in the base
//!   (`basic_filebuf` overrides them).
//! - `basic_istream`/`basic_ostream` reach their virtual base `basic_ios`
//!   through the vbptr at offset 0 (the vbtable's second entry), never at a
//!   fixed offset. `<istream>` and `<ostream>` are compiled under
//!   `#pragma vtordisp(push, 2)`, so a 4-byte vtordisp sits just before
//!   the virtual base: the complete objects we build put `basic_ios` at 16
//!   (`basic_ostream`, 112 bytes), 24 (`basic_istream`: vbptr, `_Chcount`;
//!   120 bytes) and 32 (`basic_iostream`: the istream part at 0, the
//!   ostream part at 16; 128 bytes).
//! - `locale` (8): `_Ptr`. `locale::facet` (16): vftable (deleting
//!   destructor, `_Incref`, `_Decref`), `_Refs` (`_Atomic_counter_t`, 4
//!   bytes). `_Locimp` (56): the facet, `_Facetvec`, `_Facetcount`,
//!   `_Catmask`, `_Xparent`, `_Name` (a `_Yarn<char>`, 16). `_Locinfo`
//!   (104): `_Lock`, then six yarns.
//! - `codecvt<char, char, mbstate_t>` (64): the facet, `_Cvt`.
//!   `ctype<wchar_t>` (96): the facet, `_Ctype`, `_Cvt`.
//!
//! Exceptions: `clear` (and every export that may call it) records the
//! `ios_base::failure` to throw on this thread; the export's shim throws it
//! from the caller's context once the body has returned (MSVC throws from
//! inside `setstate`: the rest of the body has run here when the throw
//! happens).
//!
//! Limits: the "C" locale alone (one global `_Locimp`, no facets in it:
//! the title's `use_facet` falls back to `_Getcat`, whose facets are leaked
//! singletons that are never freed); `_Facet_Register` is not ours;
//! `_Locinfo` keeps a locale name other than "C" as given (we have no
//! other locale); `num_put`'s grouping (none in "C") and `num_get`'s are
//! not done; a C++ exception thrown by the title's virtual functions
//! cannot pass our frames.
#![allow(non_snake_case)]
// Title code calls these through its import table, passing pointers the real
// API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::arch::naked_asm;
use std::cell::Cell;
use std::ffi::{CStr, c_char, c_void};
use std::mem::{offset_of, size_of};
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};

use victory_loader::seh::{Context, RtlCaptureContext};

use super::msvcp::{self, Ctypevec, Cvtvec};
use super::ucrt::format::{self, Spec, VaList, VecSink};
use super::ucrt::{cxx, heap, stdio};
use crate::HleExport;

// ---------------------------------------------------------------------------
// Constants of `<xiosbase>` and `<xlocinfo.h>`.

/// `iostate`.
const GOODBIT: i32 = 0;
const EOFBIT: i32 = 1;
const FAILBIT: i32 = 2;
const BADBIT: i32 = 4;
/// `_Statmask`: the bits `clear` keeps (`_Hardfail` 0x10 among them).
const STATMASK: i32 = 0x17;

/// `fmtflags`.
const SKIPWS: i32 = 1;
const UNITBUF: i32 = 2;
const UPPERCASE: i32 = 4;
const SHOWBASE: i32 = 8;
const SHOWPOINT: i32 = 0x10;
const SHOWPOS: i32 = 0x20;
const LEFT: i32 = 0x40;
const INTERNAL: i32 = 0x100;
const DEC: i32 = 0x200;
const OCT: i32 = 0x400;
const HEX: i32 = 0x800;
const SCIENTIFIC: i32 = 0x1000;
const FIXED: i32 = 0x2000;
const ADJUSTFIELD: i32 = 0x1C0;
const BASEFIELD: i32 = 0xE00;
const FLOATFIELD: i32 = 0x3000;

/// `openmode`.
const IN: i32 = 1;
const OUT: i32 = 2;
const ATE: i32 = 4;
const APP: i32 = 8;
const TRUNC: i32 = 0x10;
const BINARY: i32 = 0x20;
const NOCREATE: i32 = 0x40;
const NOREPLACE: i32 = 0x80;

/// `seekdir`.
const CUR: i32 = 1;

/// `ios_base::event`.
const ERASE_EVENT: i32 = 0;
const IMBUE_EVENT: i32 = 1;

/// `_X_CTYPE`, what `_Getcat` of the two facets returns.
const X_CTYPE: usize = 2;
/// `_M_ALL` (`locale::all`): the six categories.
const M_ALL: i32 = 0x3F;
/// `_LOCK_LOCALE`.
const LOCK_LOCALE: i32 = 0;

/// `codecvt_base::noconv`.
const NOCONV: i32 = 3;

/// `_Nstdstr`: the standard streams `_Addstd` counts.
const NSTDSTR: usize = 8;

// ---------------------------------------------------------------------------
// The element types.

/// A stream's element type: `char` (`u8`, `int_type` `int`, eof -1) or
/// `wchar_t` (`u16`, `int_type` `unsigned short`, eof 0xFFFF).
pub trait Elem: Copy + PartialEq + 'static {
    type Int: Copy + PartialEq + 'static;
    const EOF: Self::Int;
    const ZERO: Self;
    fn to_int(self) -> Self::Int;
    fn to_elem(i: Self::Int) -> Self;
    fn from_byte(b: u8) -> Self;
    /// `basic_ios<E>`'s vftable (its first slot).
    fn ios_vftable() -> *const c_void;
    /// `basic_streambuf<E>`'s vftable (its first slot).
    fn streambuf_vftable() -> *const c_void;
}

impl Elem for u8 {
    type Int = i32;
    const EOF: i32 = -1;
    const ZERO: u8 = 0;
    fn to_int(self) -> i32 {
        i32::from(self)
    }
    fn to_elem(i: i32) -> u8 {
        i as u8
    }
    fn from_byte(b: u8) -> u8 {
        b
    }
    fn ios_vftable() -> *const c_void {
        (&raw const BASIC_IOS_C_VFTABLE.slots).cast()
    }
    fn streambuf_vftable() -> *const c_void {
        (&raw const STREAMBUF_C_VFTABLE.slots).cast()
    }
}

impl Elem for u16 {
    type Int = u16;
    const EOF: u16 = 0xFFFF;
    const ZERO: u16 = 0;
    fn to_int(self) -> u16 {
        self
    }
    fn to_elem(i: u16) -> u16 {
        i
    }
    fn from_byte(b: u8) -> u16 {
        u16::from(b)
    }
    fn ios_vftable() -> *const c_void {
        (&raw const BASIC_IOS_W_VFTABLE.slots).cast()
    }
    fn streambuf_vftable() -> *const c_void {
        (&raw const STREAMBUF_W_VFTABLE.slots).cast()
    }
}

// ---------------------------------------------------------------------------
// 1. Layouts.

/// `_Mbstatet`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Mbstatet {
    pub wchar: u32,
    pub byte: u16,
    pub state: u16,
}

/// `fpos<mbstate_t>`: returned through the hidden pointer, passed by
/// pointer when by value.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Fpos {
    pub myoff: i64,
    pub fpos: i64,
    pub mystate: Mbstatet,
}

impl Fpos {
    /// `fpos(streamoff)`.
    fn at(off: i64) -> Fpos {
        Fpos {
            myoff: off,
            ..Fpos::default()
        }
    }

    /// `operator streamoff`.
    fn offset(&self) -> i64 {
        self.myoff.wrapping_add(self.fpos)
    }
}

/// `ios_base::_Iosarray`.
#[repr(C)]
pub struct Iosarray {
    pub next: *mut Iosarray,
    pub index: i32,
    pub lo: i32,
    pub vp: *mut c_void,
}

/// `ios_base::event_callback`.
pub type EventCallback = unsafe extern "win64" fn(i32, *mut IosBase, i32);

/// `ios_base::_Fnarray`.
#[repr(C)]
pub struct Fnarray {
    pub next: *mut Fnarray,
    pub index: i32,
    pub pfn: Option<EventCallback>,
}

/// `ios_base`.
#[repr(C)]
pub struct IosBase {
    pub vftable: *const c_void,
    pub stdstr: usize,
    pub mystate: i32,
    pub except: i32,
    pub fmtfl: i32,
    pub prec: i64,
    pub wide: i64,
    pub arr: *mut Iosarray,
    pub calls: *mut Fnarray,
    pub ploc: *mut Locale,
}

/// `basic_ios<E>`.
#[repr(C)]
pub struct BasicIos<E> {
    pub base: IosBase,
    pub strbuf: *mut c_void,
    pub tie: *mut c_void,
    pub fill: E,
}

/// `basic_streambuf<E>`.
#[repr(C)]
pub struct Streambuf<E> {
    pub vftable: *const c_void,
    pub gfirst: *mut E,
    pub pfirst: *mut E,
    pub igfirst: *mut *mut E,
    pub ipfirst: *mut *mut E,
    pub gnext: *mut E,
    pub pnext: *mut E,
    pub ignext: *mut *mut E,
    pub ipnext: *mut *mut E,
    pub gcount: i32,
    pub pcount: i32,
    pub igcount: *mut i32,
    pub ipcount: *mut i32,
    pub plocale: *mut Locale,
}

/// `locale`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Locale {
    pub ptr: *mut Locimp,
}

/// `locale::facet`.
#[repr(C)]
pub struct Facet {
    pub vftable: *const FacetVtable,
    pub refs: u32,
    pub pad: u32,
}

/// `_Yarn<E>`.
#[repr(C)]
pub struct Yarn<E> {
    pub myptr: *mut E,
    pub nul: E,
}

/// `locale::_Locimp`.
#[repr(C)]
pub struct Locimp {
    pub facet: Facet,
    pub facetvec: *mut *mut Facet,
    pub facetcount: usize,
    pub catmask: i32,
    pub xparent: u8,
    pub name: Yarn<u8>,
}

/// `_Locinfo`.
#[repr(C)]
pub struct Locinfo {
    /// `_Lockit::_Locktype`.
    pub lock: i32,
    pub days: Yarn<u8>,
    pub months: Yarn<u8>,
    pub w_days: Yarn<u16>,
    pub w_months: Yarn<u16>,
    pub oldlocname: Yarn<u8>,
    pub newlocname: Yarn<u8>,
}

/// `codecvt<char, char, mbstate_t>`.
#[repr(C)]
pub struct Codecvt {
    pub facet: Facet,
    pub cvt: Cvtvec,
}

/// `ctype<wchar_t>`.
#[repr(C)]
pub struct CtypeW {
    pub facet: Facet,
    pub ctype: Ctypevec,
    pub cvt: Cvtvec,
}

const _: () = {
    assert!(size_of::<IosBase>() == 72);
    assert!(offset_of!(IosBase, stdstr) == 8);
    assert!(offset_of!(IosBase, mystate) == 0x10);
    assert!(offset_of!(IosBase, except) == 0x14);
    assert!(offset_of!(IosBase, fmtfl) == 0x18);
    assert!(offset_of!(IosBase, prec) == 0x20);
    assert!(offset_of!(IosBase, wide) == 0x28);
    assert!(offset_of!(IosBase, arr) == 0x30);
    assert!(offset_of!(IosBase, calls) == 0x38);
    assert!(offset_of!(IosBase, ploc) == 0x40);
    assert!(size_of::<Iosarray>() == 24);
    assert!(size_of::<Fnarray>() == 24);
    assert!(size_of::<BasicIos<u8>>() == 96);
    assert!(size_of::<BasicIos<u16>>() == 96);
    assert!(offset_of!(BasicIos<u8>, strbuf) == 0x48);
    assert!(offset_of!(BasicIos<u8>, tie) == 0x50);
    assert!(offset_of!(BasicIos<u8>, fill) == 0x58);
    assert!(size_of::<Streambuf<u8>>() == 104);
    assert!(size_of::<Streambuf<u16>>() == 104);
    assert!(offset_of!(Streambuf<u8>, gfirst) == 0x08);
    assert!(offset_of!(Streambuf<u8>, pfirst) == 0x10);
    assert!(offset_of!(Streambuf<u8>, igfirst) == 0x18);
    assert!(offset_of!(Streambuf<u8>, ipfirst) == 0x20);
    assert!(offset_of!(Streambuf<u8>, gnext) == 0x28);
    assert!(offset_of!(Streambuf<u8>, pnext) == 0x30);
    assert!(offset_of!(Streambuf<u8>, ignext) == 0x38);
    assert!(offset_of!(Streambuf<u8>, ipnext) == 0x40);
    assert!(offset_of!(Streambuf<u8>, gcount) == 0x48);
    assert!(offset_of!(Streambuf<u8>, pcount) == 0x4C);
    assert!(offset_of!(Streambuf<u8>, igcount) == 0x50);
    assert!(offset_of!(Streambuf<u8>, ipcount) == 0x58);
    assert!(offset_of!(Streambuf<u8>, plocale) == 0x60);
    assert!(size_of::<Locale>() == 8);
    assert!(size_of::<Facet>() == 16);
    assert!(offset_of!(Facet, refs) == 8);
    assert!(size_of::<Yarn<u8>>() == 16);
    assert!(size_of::<Yarn<u16>>() == 16);
    assert!(size_of::<Locimp>() == 56);
    assert!(offset_of!(Locimp, facetvec) == 0x10);
    assert!(offset_of!(Locimp, facetcount) == 0x18);
    assert!(offset_of!(Locimp, catmask) == 0x20);
    assert!(offset_of!(Locimp, xparent) == 0x24);
    assert!(offset_of!(Locimp, name) == 0x28);
    assert!(size_of::<Locinfo>() == 104);
    assert!(offset_of!(Locinfo, days) == 0x08);
    assert!(offset_of!(Locinfo, months) == 0x18);
    assert!(offset_of!(Locinfo, w_days) == 0x28);
    assert!(offset_of!(Locinfo, w_months) == 0x38);
    assert!(offset_of!(Locinfo, oldlocname) == 0x48);
    assert!(offset_of!(Locinfo, newlocname) == 0x58);
    assert!(size_of::<Codecvt>() == 64);
    assert!(offset_of!(Codecvt, cvt) == 0x10);
    assert!(size_of::<CtypeW>() == 96);
    assert!(offset_of!(CtypeW, ctype) == 0x10);
    assert!(offset_of!(CtypeW, cvt) == 0x30);
    assert!(size_of::<Fpos>() == 24);
    assert!(offset_of!(Fpos, mystate) == 0x10);
};

/// Where `basic_ios` sits in the complete objects we build (see the
/// module's notes: a vtordisp before it).
const OSTREAM_IOS: usize = 16;
const ISTREAM_IOS: usize = 24;
const IOSTREAM_IOS: usize = 32;
/// The ostream part of a `basic_iostream`.
const IOSTREAM_OSTREAM: usize = 16;
/// `basic_istream::_Chcount`.
const CHCOUNT: usize = 8;

/// The vbtables of the complete objects we build: the vbptr's own offset
/// (negated), the virtual base's displacement from the vbptr.
static OSTREAM_VBTABLE: [i32; 2] = [0, OSTREAM_IOS as i32];
static ISTREAM_VBTABLE: [i32; 2] = [0, ISTREAM_IOS as i32];
static IOSTREAM_ISTREAM_VBTABLE: [i32; 2] = [0, IOSTREAM_IOS as i32];
static IOSTREAM_OSTREAM_VBTABLE: [i32; 2] = [0, (IOSTREAM_IOS - IOSTREAM_OSTREAM) as i32];

/// The `basic_ios<E>` of a `basic_istream`/`basic_ostream`/`basic_iostream`
/// at `this`, through its vbptr.
///
/// # Safety
/// `this` is such a stream, its vbptr set.
unsafe fn ios_of<E>(this: *mut c_void) -> *mut BasicIos<E> {
    // SAFETY: the caller's: the vbptr at 0 names a vbtable of two entries.
    unsafe {
        let vbtable = this.cast::<*const i32>().read();
        this.byte_offset(vbtable.add(1).read() as isize).cast()
    }
}

// ---------------------------------------------------------------------------
// 2. Vtables.

/// The scalar deleting destructor of a vtable: (`this`, flags).
type DeletingDtor = unsafe extern "win64" fn(*mut c_void, u32) -> *mut c_void;

/// A vftable as MSVC lays it out: the slot of the complete object locator
/// (0: none), then the slots; objects point at the first slot.
#[repr(C)]
struct Vftable<T> {
    locator: usize,
    slots: T,
}

/// `ios_base`'s and `basic_ios`'s: the destructor alone.
#[repr(C)]
struct IosVtable {
    dtor: DeletingDtor,
}

static IOS_BASE_VFTABLE: Vftable<IosVtable> = Vftable {
    locator: 0,
    slots: IosVtable {
        dtor: ios_base_deleting_dtor,
    },
};
static BASIC_IOS_C_VFTABLE: Vftable<IosVtable> = Vftable {
    locator: 0,
    slots: IosVtable {
        dtor: ios_base_deleting_dtor,
    },
};
static BASIC_IOS_W_VFTABLE: Vftable<IosVtable> = Vftable {
    locator: 0,
    slots: IosVtable {
        dtor: ios_base_deleting_dtor,
    },
};
/// The `basic_ios` part's vftable in the complete streams we build: the
/// deleting destructor of the whole object.
static OSTREAM_VFTABLE: Vftable<IosVtable> = Vftable {
    locator: 0,
    slots: IosVtable {
        dtor: complete_deleting_dtor::<OSTREAM_IOS>,
    },
};
static ISTREAM_VFTABLE: Vftable<IosVtable> = Vftable {
    locator: 0,
    slots: IosVtable {
        dtor: complete_deleting_dtor::<ISTREAM_IOS>,
    },
};
static IOSTREAM_VFTABLE: Vftable<IosVtable> = Vftable {
    locator: 0,
    slots: IosVtable {
        dtor: complete_deleting_dtor::<IOSTREAM_IOS>,
    },
};

/// `basic_streambuf<E>`'s vftable, `<streambuf>`'s declaration order.
#[repr(C)]
pub struct StreambufVtable<E: Elem> {
    pub dtor: DeletingDtor,
    pub lock: unsafe extern "win64" fn(*mut c_void),
    pub unlock: unsafe extern "win64" fn(*mut c_void),
    pub overflow: unsafe extern "win64" fn(*mut c_void, E::Int) -> E::Int,
    pub pbackfail: unsafe extern "win64" fn(*mut c_void, E::Int) -> E::Int,
    pub showmanyc: unsafe extern "win64" fn(*mut c_void) -> i64,
    pub underflow: unsafe extern "win64" fn(*mut c_void) -> E::Int,
    pub uflow: unsafe extern "win64" fn(*mut c_void) -> E::Int,
    pub xsgetn: unsafe extern "win64" fn(*mut c_void, *mut E, i64) -> i64,
    pub xsputn: unsafe extern "win64" fn(*mut c_void, *const E, i64) -> i64,
    /// (`this`, the hidden return pointer, offset, way, which).
    pub seekoff: unsafe extern "win64" fn(*mut c_void, *mut Fpos, i64, i32, i32) -> *mut Fpos,
    /// (`this`, the hidden return pointer, the position (by pointer), which).
    pub seekpos: unsafe extern "win64" fn(*mut c_void, *mut Fpos, *const Fpos, i32) -> *mut Fpos,
    pub setbuf: unsafe extern "win64" fn(*mut c_void, *mut E, i64) -> *mut c_void,
    pub sync: unsafe extern "win64" fn(*mut c_void) -> i32,
    pub imbue: unsafe extern "win64" fn(*mut c_void, *const Locale),
}

impl<E: Elem> Clone for StreambufVtable<E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<E: Elem> Copy for StreambufVtable<E> {}

const fn streambuf_vtable<E: Elem>() -> StreambufVtable<E> {
    StreambufVtable {
        dtor: streambuf_deleting_dtor::<E>,
        lock: streambuf_lock::<E>,
        unlock: streambuf_unlock::<E>,
        overflow: streambuf_overflow::<E>,
        pbackfail: streambuf_pbackfail::<E>,
        showmanyc: streambuf_showmanyc::<E>,
        underflow: streambuf_underflow::<E>,
        uflow: streambuf_uflow::<E>,
        xsgetn: streambuf_xsgetn::<E>,
        xsputn: streambuf_xsputn::<E>,
        seekoff: streambuf_seekoff,
        seekpos: streambuf_seekpos,
        setbuf: streambuf_setbuf::<E>,
        sync: streambuf_sync::<E>,
        imbue: streambuf_imbue::<E>,
    }
}

static STREAMBUF_C_VFTABLE: Vftable<StreambufVtable<u8>> = Vftable {
    locator: 0,
    slots: streambuf_vtable::<u8>(),
};
static STREAMBUF_W_VFTABLE: Vftable<StreambufVtable<u16>> = Vftable {
    locator: 0,
    slots: streambuf_vtable::<u16>(),
};

/// `_Facet_base`'s vftable (every facet's first three slots).
#[repr(C)]
pub struct FacetVtable {
    pub dtor: DeletingDtor,
    pub incref: unsafe extern "win64" fn(*mut Facet),
    pub decref: unsafe extern "win64" fn(*mut Facet) -> *mut Facet,
}

static LOCIMP_VFTABLE: Vftable<FacetVtable> = Vftable {
    locator: 0,
    slots: FacetVtable {
        dtor: locimp_deleting_dtor,
        incref: facet_incref,
        decref: locimp_decref,
    },
};

/// `codecvt<char, char, mbstate_t>`'s: the facet's three, then
/// `codecvt_base`'s and `codecvt`'s in `<xlocale>`'s order.
#[repr(C)]
struct CodecvtVtable {
    facet: FacetVtable,
    do_always_noconv: unsafe extern "win64" fn(*const Codecvt) -> u8,
    do_max_length: unsafe extern "win64" fn(*const Codecvt) -> i32,
    do_encoding: unsafe extern "win64" fn(*const Codecvt) -> i32,
    do_in: CvtFn,
    do_out: CvtFn,
    do_unshift: unsafe extern "win64" fn(
        *const Codecvt,
        *mut Mbstatet,
        *mut u8,
        *mut u8,
        *mut *mut u8,
    ) -> i32,
    do_length:
        unsafe extern "win64" fn(*const Codecvt, *mut Mbstatet, *const u8, *const u8, usize) -> i32,
}

/// `do_in` and (for `char` to `char`, the same types) `do_out`.
type CvtFn = unsafe extern "win64" fn(
    *const Codecvt,
    *mut Mbstatet,
    *const u8,
    *const u8,
    *mut *const u8,
    *mut u8,
    *mut u8,
    *mut *mut u8,
) -> i32;

static CODECVT_VFTABLE: Vftable<CodecvtVtable> = Vftable {
    locator: 0,
    slots: CodecvtVtable {
        facet: FacetVtable {
            dtor: singleton_dtor,
            incref: facet_incref,
            decref: singleton_decref,
        },
        do_always_noconv: codecvt_do_always_noconv,
        do_max_length: codecvt_do_one,
        do_encoding: codecvt_do_one,
        do_in: codecvt_do_convert,
        do_out: codecvt_do_convert,
        do_unshift: codecvt_do_unshift,
        do_length: codecvt_do_length,
    },
};

/// `ctype<wchar_t>`'s: the facet's three, then `<xlocale>`'s declarations,
/// each overload pair laid out as MSVC lays overloads out (together, in
/// reverse declaration order: the second declared first).
#[repr(C)]
struct CtypeWVtable {
    facet: FacetVtable,
    do_is_range:
        unsafe extern "win64" fn(*const CtypeW, *const u16, *const u16, *mut i16) -> *const u16,
    do_is: unsafe extern "win64" fn(*const CtypeW, i16, u16) -> u8,
    do_scan_is: unsafe extern "win64" fn(*const CtypeW, i16, *const u16, *const u16) -> *const u16,
    do_scan_not: unsafe extern "win64" fn(*const CtypeW, i16, *const u16, *const u16) -> *const u16,
    do_tolower_range: unsafe extern "win64" fn(*const CtypeW, *mut u16, *const u16) -> *const u16,
    do_tolower: unsafe extern "win64" fn(*const CtypeW, u16) -> u16,
    do_toupper_range: unsafe extern "win64" fn(*const CtypeW, *mut u16, *const u16) -> *const u16,
    do_toupper: unsafe extern "win64" fn(*const CtypeW, u16) -> u16,
    do_widen_range:
        unsafe extern "win64" fn(*const CtypeW, *const u8, *const u8, *mut u16) -> *const u8,
    do_widen: unsafe extern "win64" fn(*const CtypeW, u8) -> u16,
    do_narrow_range:
        unsafe extern "win64" fn(*const CtypeW, *const u16, *const u16, u8, *mut u8) -> *const u16,
    do_narrow: unsafe extern "win64" fn(*const CtypeW, u16, u8) -> u8,
}

static CTYPE_W_VFTABLE: Vftable<CtypeWVtable> = Vftable {
    locator: 0,
    slots: CtypeWVtable {
        facet: FacetVtable {
            dtor: singleton_dtor,
            incref: facet_incref,
            decref: singleton_decref,
        },
        do_is_range: ctype_do_is_range,
        do_is: ctype_do_is,
        do_scan_is: ctype_do_scan_is,
        do_scan_not: ctype_do_scan_not,
        do_tolower_range: ctype_do_tolower_range,
        do_tolower: ctype_do_tolower,
        do_toupper_range: ctype_do_toupper_range,
        do_toupper: ctype_do_toupper,
        do_widen_range: ctype_do_widen_range,
        do_widen: ctype_do_widen,
        do_narrow_range: ctype_do_narrow_range,
        do_narrow: ctype_do_narrow,
    },
};

// ---------------------------------------------------------------------------
// The throw of `ios_base::failure`.

/// What an export's shim throws once its body has returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    /// `failure(message)`.
    Failure(&'static str),
    /// `throw;` (`clear`'s `_Reraise`).
    Reraise,
}

thread_local! {
    static PENDING: Cell<Option<Pending>> = const { Cell::new(None) };
}

/// Records a throw (the first one counts: MSVC would have thrown it).
fn set_pending(p: Pending) {
    PENDING.with(|c| {
        if c.get().is_none() {
            c.set(Some(p));
        }
    });
}

fn is_pending() -> bool {
    PENDING.with(|c| c.get().is_some())
}

fn take_pending() -> Option<Pending> {
    PENDING.with(Cell::take)
}

/// The shims' question: is a throw recorded on this thread?
extern "win64" fn pending_check() -> u32 {
    u32::from(is_pending())
}

/// The shims' throw, from the caller's context `ctx`. The object lives in
/// this frame, which the throw never returns to.
unsafe extern "sysv64" fn raise_pending(_: usize, _: usize, ctx: *mut Context) -> ! {
    match take_pending() {
        Some(Pending::Failure(message)) => {
            let (mut object, info) = msvcp::make_failure(message);
            // SAFETY: the shim's context; our object and its throw info.
            unsafe { cxx::throw_absolute(object.as_ptr(), info, &mut *ctx) }
        }
        // SAFETY: the shim's context: `throw;`.
        Some(Pending::Reraise) => unsafe { cxx::cxx_throw(ptr::null_mut(), ptr::null(), ctx) },
        None => cxx::__std_terminate(),
    }
}

/// Defines an export that may throw `ios_base::failure`: a naked function
/// that calls `body` with the caller's arguments (at most four: no stack
/// arguments), keeps its result, and when a throw was recorded captures the
/// caller's context as it is when the export returns (as `msvcp`'s throwing
/// shims and `_CxxThrowException` do) and throws from there.
macro_rules! io_shim {
    ($(#[$meta:meta])* $name:ident => $body:path) => {
        $(#[$meta])*
        ///
        /// # Safety
        /// Called from title code, with the arguments of the body.
        #[unsafe(naked)]
        pub unsafe extern "win64" fn $name() {
            naked_asm!(
                "push rbp",
                "mov rbp, rsp",
                "sub rsp, {frame}",
                "call {body}",
                "mov [rbp - 8], rax",
                "call {pending}",
                "test eax, eax",
                "jnz 2f",
                "mov rax, [rbp - 8]",
                "mov rsp, rbp",
                "pop rbp",
                "ret",
                "2:",
                "lea rcx, [rsp + 32]",
                "call {capture}",
                // The caller's rip, rsp and rbp, in place of this frame's.
                "mov rax, [rbp + 8]",
                "mov [rsp + 32 + 0xF8], rax",
                "lea rax, [rbp + 16]",
                "mov [rsp + 32 + 0x98], rax",
                "mov rax, [rbp]",
                "mov [rsp + 32 + 0xA0], rax",
                "lea rdx, [rsp + 32]",
                "call {raise}",
                "ud2",
                frame = const cxx::SHIM_FRAME,
                body = sym $body,
                pending = sym pending_check,
                capture = sym RtlCaptureContext,
                raise = sym raise_pending,
            )
        }
    };
}

// ---------------------------------------------------------------------------
// Locale objects and refcounts.

/// The facet's vftable.
///
/// # Safety
/// `f` is a facet.
unsafe fn facet_vt<'a>(f: *const Facet) -> &'a FacetVtable {
    // SAFETY: the caller's.
    unsafe { &*(*f).vftable }
}

/// `_Incref` through the facet's vftable.
///
/// # Safety
/// `f` is null or a facet.
unsafe fn incref(f: *mut Facet) {
    if !f.is_null() {
        // SAFETY: the caller's.
        unsafe { (facet_vt(f).incref)(f) };
    }
}

/// `delete f->_Decref()`.
///
/// # Safety
/// `f` is null or a facet one reference of which the caller lets go.
unsafe fn release(f: *mut Facet) {
    if f.is_null() {
        return;
    }
    // SAFETY: the caller's.
    unsafe {
        let dead = (facet_vt(f).decref)(f);
        if !dead.is_null() {
            (facet_vt(dead).dtor)(dead.cast(), 1);
        }
    }
}

/// `_Incref`.
unsafe extern "win64" fn facet_incref(f: *mut Facet) {
    // SAFETY: a facet, its count a 4-byte atomic.
    unsafe { AtomicU32::from_ptr(&raw mut (*f).refs) }.fetch_add(1, Ordering::AcqRel);
}

/// `_Locimp`'s `_Decref`: itself when the count reaches 0, so that the
/// caller deletes it; the global one's count never goes below 1.
unsafe extern "win64" fn locimp_decref(f: *mut Facet) -> *mut Facet {
    // SAFETY: a `_Locimp`, its count a 4-byte atomic.
    let refs = unsafe { AtomicU32::from_ptr(&raw mut (*f).refs) };
    let global = GLOBAL.load(Ordering::Acquire).cast::<Facet>() == f;
    let mut now = refs.load(Ordering::Acquire);
    loop {
        if now == 0 || (global && now == 1) {
            return ptr::null_mut();
        }
        match refs.compare_exchange(now, now - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) if now == 1 => return f,
            Ok(_) => return ptr::null_mut(),
            Err(seen) => now = seen,
        }
    }
}

/// Our facets are singletons that live for the process.
unsafe extern "win64" fn singleton_decref(f: *mut Facet) -> *mut Facet {
    // SAFETY: one of our facets, its count a 4-byte atomic.
    let refs = unsafe { AtomicU32::from_ptr(&raw mut (*f).refs) };
    let _ = refs.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
        n.checked_sub(1).filter(|&m| m >= 1)
    });
    ptr::null_mut()
}

/// Nothing to destroy: never freed.
unsafe extern "win64" fn singleton_dtor(this: *mut c_void, _flags: u32) -> *mut c_void {
    this
}

/// `_Locimp`'s deleting destructor (`~_Locimp`): each facet let go of, the
/// vector and the name freed; `this` freed when `flags & 1`.
unsafe extern "win64" fn locimp_deleting_dtor(this: *mut c_void, flags: u32) -> *mut c_void {
    let imp = this.cast::<Locimp>();
    msvcp::lockit_ctor_kind(LOCK_LOCALE);
    // SAFETY: one of our `_Locimp`s, which no one uses any more.
    unsafe {
        let vec = (*imp).facetvec;
        if !vec.is_null() {
            for i in (0..(*imp).facetcount).rev() {
                release(vec.add(i).read());
            }
            heap::free(vec.cast());
        }
        (*imp).facetvec = ptr::null_mut();
        (*imp).facetcount = 0;
        yarn_tidy(&raw mut (*imp).name);
    }
    msvcp::lockit_dtor_kind(LOCK_LOCALE);
    if flags & 1 != 0 {
        heap::free(this);
    }
    this
}

/// The global `_Locimp` (the classic one): made on first use.
static GLOBAL: AtomicPtr<Locimp> = AtomicPtr::new(ptr::null_mut());
/// `locale::classic()`'s static `locale`.
static CLASSIC: AtomicPtr<Locimp> = AtomicPtr::new(ptr::null_mut());

/// The global `_Locimp`, made (as the classic "C" one) on first use under
/// `_Lockit(_LOCK_LOCALE)`, as `locale0.cpp`'s `locale::_Init`.
fn global_locimp() -> *mut Locimp {
    let p = GLOBAL.load(Ordering::Acquire);
    if !p.is_null() {
        return p;
    }
    msvcp::lockit_ctor_kind(LOCK_LOCALE);
    let mut p = GLOBAL.load(Ordering::Acquire);
    if p.is_null() {
        p = locimp_new(0);
        // SAFETY: just made.
        unsafe {
            (*p).catmask = M_ALL;
            yarn_assign(&raw mut (*p).name, c"C".as_ptr().cast());
            // The classic `locale`'s reference.
            incref(p.cast());
        }
        CLASSIC.store(p, Ordering::Release);
        GLOBAL.store(p, Ordering::Release);
    }
    msvcp::lockit_dtor_kind(LOCK_LOCALE);
    p
}

/// A copy of `src` into `out` (`locale(const locale&)`).
///
/// # Safety
/// `src` is a locale; `out` is room for one.
unsafe fn locale_copy(out: *mut Locale, src: *const Locale) {
    // SAFETY: the caller's.
    unsafe {
        let p = (*src).ptr;
        incref(p.cast());
        out.write(Locale { ptr: p });
    }
}

/// `~locale`.
///
/// # Safety
/// `loc` is a locale, not used after.
unsafe fn locale_destroy(loc: *mut Locale) {
    // SAFETY: the caller's.
    unsafe {
        release((*loc).ptr.cast());
        (*loc).ptr = ptr::null_mut();
    }
}

/// `locale::operator=`.
///
/// # Safety
/// Both are locales.
unsafe fn locale_assign(dst: *mut Locale, src: *const Locale) {
    // SAFETY: the caller's.
    unsafe {
        let (old, new) = ((*dst).ptr, (*src).ptr);
        if old != new {
            incref(new.cast());
            (*dst).ptr = new;
            release(old.cast());
        }
    }
}

/// `new locale` (the global one, `locale()`), in a block of ours.
fn new_global_locale() -> *mut Locale {
    let block = heap::malloc(size_of::<Locale>()).cast::<Locale>();
    if !block.is_null() {
        // SAFETY: a fresh block for a locale.
        unsafe {
            block.write(Locale {
                ptr: locale_init(1),
            });
        }
    }
    block
}

/// `delete loc`.
///
/// # Safety
/// `loc` is null or a locale in a block of the CRT's heap.
unsafe fn delete_locale(loc: *mut Locale) {
    if !loc.is_null() {
        // SAFETY: the caller's.
        unsafe { locale_destroy(loc) };
        heap::free(loc.cast());
    }
}

/// `_Yarn::_Tidy`.
///
/// # Safety
/// `y` is a yarn.
unsafe fn yarn_tidy<E>(y: *mut Yarn<E>) {
    // SAFETY: the caller's.
    unsafe {
        if !(*y).myptr.is_null() {
            heap::free((*y).myptr.cast());
        }
        (*y).myptr = ptr::null_mut();
    }
}

/// `_Yarn::operator=(const E*)`: the old text freed, `s` copied into a
/// block of ours (null: none).
///
/// # Safety
/// `y` is a yarn; `s` null or terminated.
unsafe fn yarn_assign<E: Elem>(y: *mut Yarn<E>, s: *const E) {
    // SAFETY: the caller's.
    unsafe {
        if (*y).myptr.cast_const() == s {
            return;
        }
        yarn_tidy(y);
        if s.is_null() {
            return;
        }
        let mut n = 0;
        while s.add(n).read() != E::ZERO {
            n += 1;
        }
        let bytes = (n + 1) * size_of::<E>();
        let block = heap::malloc(bytes).cast::<E>();
        if !block.is_null() {
            ptr::copy_nonoverlapping(s, block, n + 1);
        }
        (*y).myptr = block;
    }
}

/// `_Yarn::_C_str`.
///
/// # Safety
/// `y` is a yarn.
unsafe fn yarn_c_str<E>(y: *const Yarn<E>) -> *const E {
    // SAFETY: the caller's.
    unsafe {
        if (*y).myptr.is_null() {
            &raw const (*y).nul
        } else {
            (*y).myptr
        }
    }
}

// ---------------------------------------------------------------------------
// 3. The exports: `ios_base`.

/// `_Addstd`'s tables: the standard stream of each slot and its count.
static STD_STREAMS: Mutex<[(usize, i32); NSTDSTR + 1]> = Mutex::new([(0, 0); NSTDSTR + 1]);

/// `ios_base::_Addstd`: the stream's slot among the standard ones counted.
///
/// # Safety
/// `ios` is an `ios_base`.
unsafe fn add_std(ios: *mut IosBase) {
    let mut table = STD_STREAMS.lock().unwrap_or_else(PoisonError::into_inner);
    let mut slot = 1;
    while slot < NSTDSTR && table[slot].0 != 0 && table[slot].0 != ios as usize {
        slot += 1;
    }
    table[slot].0 = ios as usize;
    table[slot].1 += 1;
    // SAFETY: the caller's.
    unsafe { (*ios).stdstr = slot };
}

/// `ios_base::ios_base()`: every field zero, its vftable.
pub extern "win64" fn ios_base_ctor(this: *mut IosBase) -> *mut IosBase {
    // SAFETY: the title's room for an `ios_base`.
    unsafe {
        this.write(IosBase {
            vftable: (&raw const IOS_BASE_VFTABLE.slots).cast(),
            stdstr: 0,
            mystate: 0,
            except: 0,
            fmtfl: 0,
            prec: 0,
            wide: 0,
            arr: ptr::null_mut(),
            calls: ptr::null_mut(),
            ploc: ptr::null_mut(),
        });
    }
    this
}

/// `ios_base::~ios_base()`.
pub extern "win64" fn ios_base_dtor(this: *mut IosBase) {
    ios_base_dtor_static(this);
}

/// `ios_base::_Ios_base_dtor`: a standard stream still open elsewhere is
/// left alone; else the callbacks run with `erase_event`, the lists are
/// freed and the locale destroyed.
pub extern "win64" fn ios_base_dtor_static(this: *mut IosBase) {
    if this.is_null() {
        return;
    }
    // SAFETY: the title's `ios_base`.
    unsafe {
        let slot = (*this).stdstr;
        if slot > 0 {
            let mut table = STD_STREAMS.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = &mut table[slot.min(NSTDSTR)];
            entry.1 -= 1;
            if entry.1 > 0 {
                return;
            }
        }
        call_fns(this, ERASE_EVENT);
        let mut arr = (*this).arr;
        while !arr.is_null() {
            let next = (*arr).next;
            heap::free(arr.cast());
            arr = next;
        }
        (*this).arr = ptr::null_mut();
        let mut calls = (*this).calls;
        while !calls.is_null() {
            let next = (*calls).next;
            heap::free(calls.cast());
            calls = next;
        }
        (*this).calls = ptr::null_mut();
        delete_locale((*this).ploc);
        (*this).ploc = ptr::null_mut();
    }
}

/// `ios_base::_Callfns`.
///
/// # Safety
/// `ios` is an `ios_base`.
unsafe fn call_fns(ios: *mut IosBase, event: i32) {
    // SAFETY: the caller's; the title's callbacks.
    unsafe {
        let mut at = (*ios).calls;
        while !at.is_null() {
            if let Some(f) = (*at).pfn {
                f(event, ios, (*at).index);
            }
            at = (*at).next;
        }
    }
}

/// Our `ios_base` vftable's deleting destructor (and `basic_ios`'s).
unsafe extern "win64" fn ios_base_deleting_dtor(this: *mut c_void, flags: u32) -> *mut c_void {
    ios_base_dtor_static(this.cast());
    if flags & 1 != 0 {
        heap::free(this);
    }
    this
}

/// The deleting destructor of a complete stream of ours whose `basic_ios`
/// part (`this`) is at `D`: the whole object freed when `flags & 1`.
unsafe extern "win64" fn complete_deleting_dtor<const D: usize>(
    this: *mut c_void,
    flags: u32,
) -> *mut c_void {
    ios_base_dtor_static(this.cast());
    // SAFETY: our complete object, `D` before its `basic_ios`.
    let whole = unsafe { this.byte_sub(D) };
    if flags & 1 != 0 {
        heap::free(whole);
    }
    whole
}

/// `ios_base::good`.
pub extern "win64" fn ios_base_good(this: *const IosBase) -> u8 {
    // SAFETY: the title's `ios_base`.
    u8::from(unsafe { (*this).mystate } == GOODBIT)
}

/// `ios_base::getloc`: a copy of the stream's locale, through the hidden
/// return pointer.
pub extern "win64" fn ios_base_getloc(this: *const IosBase, out: *mut Locale) -> *mut Locale {
    // SAFETY: the title's `ios_base` and room for a locale.
    unsafe {
        let ploc = (*this).ploc;
        if ploc.is_null() {
            out.write(Locale {
                ptr: locale_init(1),
            });
        } else {
            locale_copy(out, ploc);
        }
    }
    out
}

/// `ios_base::clear(state, reraise)`: the state set; a throw recorded when
/// it meets the exception mask.
///
/// # Safety
/// `ios` is an `ios_base`.
unsafe fn ios_clear(ios: *mut IosBase, state: i32, reraise: u8) {
    // SAFETY: the caller's.
    let hit = unsafe {
        (*ios).mystate = state & STATMASK;
        (*ios).mystate & (*ios).except
    };
    if hit == 0 {
        return;
    }
    if reraise != 0 {
        set_pending(Pending::Reraise);
    } else if hit & BADBIT != 0 {
        set_pending(Pending::Failure("ios_base::badbit set"));
    } else if hit & FAILBIT != 0 {
        set_pending(Pending::Failure("ios_base::failbit set"));
    } else {
        set_pending(Pending::Failure("ios_base::eofbit set"));
    }
}

/// `setstate` whose throw is swallowed (`_Osfx`'s, which catches all).
///
/// # Safety
/// `ios` is an `ios_base`.
unsafe fn ios_add_quietly(ios: *mut IosBase, state: i32) {
    // SAFETY: the caller's.
    unsafe { (*ios).mystate = ((*ios).mystate | state) & STATMASK };
}

/// Whether `fail()`.
///
/// # Safety
/// `ios` is an `ios_base`.
unsafe fn fail(ios: *const IosBase) -> bool {
    // SAFETY: the caller's.
    unsafe { (*ios).mystate & (BADBIT | FAILBIT) != 0 }
}

/// Whether `good()`.
///
/// # Safety
/// `ios` is an `ios_base`.
unsafe fn good(ios: *const IosBase) -> bool {
    // SAFETY: the caller's.
    unsafe { (*ios).mystate == GOODBIT }
}

// ---------------------------------------------------------------------------
// `basic_ios<E>`.

/// `basic_ios()` (protected): the `ios_base` constructed, no stream buffer,
/// no tie, fill 0, its vftable.
pub extern "win64" fn basic_ios_ctor<E: Elem>(this: *mut BasicIos<E>) -> *mut BasicIos<E> {
    ios_base_ctor(this.cast());
    // SAFETY: the title's room for a `basic_ios`.
    unsafe {
        (*this).base.vftable = E::ios_vftable();
        (&raw mut (*this).strbuf).write(ptr::null_mut());
        (&raw mut (*this).tie).write(ptr::null_mut());
        (&raw mut (*this).fill).write(E::ZERO);
    }
    this
}

/// `~basic_ios()`: the `ios_base` destroyed.
pub extern "win64" fn basic_ios_dtor<E: Elem>(this: *mut BasicIos<E>) {
    ios_base_dtor_static(this.cast());
}

/// `basic_ios::init(strbuf, isstd)`: `ios_base::_Init`, then the stream
/// buffer, no tie, fill `widen(' ')`; bad without a stream buffer; a
/// standard stream counted.
pub extern "win64" fn basic_ios_init<E: Elem>(
    this: *mut BasicIos<E>,
    strbuf: *mut c_void,
    isstd: u8,
) {
    // SAFETY: the title's `basic_ios`.
    unsafe {
        let ios = this.cast::<IosBase>();
        (*ios).ploc = ptr::null_mut();
        (*ios).stdstr = 0;
        (*ios).except = GOODBIT;
        (*ios).fmtfl = SKIPWS | DEC;
        (*ios).prec = 6;
        (*ios).wide = 0;
        (*ios).arr = ptr::null_mut();
        (*ios).calls = ptr::null_mut();
        (*ios).mystate = GOODBIT;
        (*ios).ploc = new_global_locale();
        (*this).strbuf = strbuf;
        (*this).tie = ptr::null_mut();
        (*this).fill = E::from_byte(b' ');
        if strbuf.is_null() {
            ios_add_quietly(ios, BADBIT);
        }
        if isstd != 0 {
            add_std(ios);
        }
    }
}

/// `basic_ios::clear(state, reraise)`: bad as well without a stream
/// buffer.
pub extern "win64" fn basic_ios_clear<E: Elem>(this: *mut BasicIos<E>, state: i32, reraise: u8) {
    // SAFETY: the title's `basic_ios`.
    unsafe {
        let extra = if (*this).strbuf.is_null() {
            BADBIT
        } else {
            GOODBIT
        };
        ios_clear(this.cast(), state | extra, reraise);
    }
}

/// `basic_ios::setstate(state, reraise)`.
pub extern "win64" fn basic_ios_setstate<E: Elem>(this: *mut BasicIos<E>, state: i32, reraise: u8) {
    // SAFETY: the title's `basic_ios`.
    let now = unsafe { (*this).base.mystate };
    basic_ios_clear(this, now | state, reraise);
}

/// `basic_ios::imbue(loc)`: the old locale into `out`; the stream's and its
/// buffer's (`pubimbue`) set to `loc`.
pub extern "win64" fn basic_ios_imbue<E: Elem>(
    this: *mut BasicIos<E>,
    out: *mut Locale,
    loc: *const Locale,
) -> *mut Locale {
    // SAFETY: the title's `basic_ios`, room for a locale and a locale.
    unsafe {
        let ios = this.cast::<IosBase>();
        ios_base_getloc(ios, out);
        if (*ios).ploc.is_null() {
            (*ios).ploc = new_global_locale();
        }
        locale_assign((*ios).ploc, loc);
        call_fns(ios, IMBUE_EVENT);
        let sb = (*this).strbuf;
        if !sb.is_null() {
            pubimbue::<E>(sb, loc);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// `basic_streambuf<E>`: the operations the headers inline, on any stream
// buffer (the title's derived ones included).

/// The stream buffer's vftable.
///
/// # Safety
/// `sb` is a `basic_streambuf<E>`.
unsafe fn sb_vt<'a, E: Elem>(sb: *mut c_void) -> &'a StreambufVtable<E> {
    // SAFETY: the caller's.
    unsafe { &*sb.cast::<*const StreambufVtable<E>>().read() }
}

/// The fields.
fn sbf<E>(sb: *mut c_void) -> *mut Streambuf<E> {
    sb.cast()
}

/// `_Gnavail`.
///
/// # Safety
/// `sb` is a `basic_streambuf<E>`, `_Init`ed.
unsafe fn gnavail<E: Elem>(sb: *mut c_void) -> i32 {
    let s = sbf::<E>(sb);
    // SAFETY: the caller's.
    unsafe {
        if (*s).ignext.read().is_null() {
            0
        } else {
            (*s).igcount.read()
        }
    }
}

/// `_Pnavail`.
///
/// # Safety
/// As [`gnavail`].
unsafe fn pnavail<E: Elem>(sb: *mut c_void) -> i32 {
    let s = sbf::<E>(sb);
    // SAFETY: the caller's.
    unsafe {
        if (*s).ipnext.read().is_null() {
            0
        } else {
            (*s).ipcount.read()
        }
    }
}

/// `gbump(n)`.
///
/// # Safety
/// As [`gnavail`]; `n` within the get area.
unsafe fn gbump<E: Elem>(sb: *mut c_void, n: i32) {
    let s = sbf::<E>(sb);
    // SAFETY: the caller's.
    unsafe {
        *(*s).igcount -= n;
        *(*s).ignext = (*(*s).ignext).wrapping_offset(n as isize);
    }
}

/// `pbump(n)`.
///
/// # Safety
/// As [`gbump`], for the put area.
unsafe fn pbump<E: Elem>(sb: *mut c_void, n: i32) {
    let s = sbf::<E>(sb);
    // SAFETY: the caller's.
    unsafe {
        *(*s).ipcount -= n;
        *(*s).ipnext = (*(*s).ipnext).wrapping_offset(n as isize);
    }
}

/// `sgetc`.
///
/// # Safety
/// As [`gnavail`].
unsafe fn sgetc<E: Elem>(sb: *mut c_void) -> E::Int {
    // SAFETY: the caller's.
    unsafe {
        if gnavail::<E>(sb) > 0 {
            (*sbf::<E>(sb)).ignext.read().read().to_int()
        } else {
            (sb_vt::<E>(sb).underflow)(sb)
        }
    }
}

/// `sbumpc`.
///
/// # Safety
/// As [`gnavail`].
unsafe fn sbumpc<E: Elem>(sb: *mut c_void) -> E::Int {
    // SAFETY: the caller's.
    unsafe {
        if gnavail::<E>(sb) > 0 {
            streambuf_gninc::<E>(sb).read().to_int()
        } else {
            (sb_vt::<E>(sb).uflow)(sb)
        }
    }
}

/// `snextc`.
///
/// # Safety
/// As [`gnavail`].
unsafe fn snextc<E: Elem>(sb: *mut c_void) -> E::Int {
    // SAFETY: the caller's.
    unsafe {
        if gnavail::<E>(sb) > 1 {
            gbump::<E>(sb, 1);
            return (*sbf::<E>(sb)).ignext.read().read().to_int();
        }
        if sbumpc::<E>(sb) == E::EOF {
            E::EOF
        } else {
            sgetc::<E>(sb)
        }
    }
}

/// `sputc`.
///
/// # Safety
/// As [`gnavail`].
unsafe fn sputc<E: Elem>(sb: *mut c_void, c: E) -> E::Int {
    // SAFETY: the caller's.
    unsafe {
        if pnavail::<E>(sb) > 0 {
            streambuf_pninc::<E>(sb).write(c);
            c.to_int()
        } else {
            (sb_vt::<E>(sb).overflow)(sb, c.to_int())
        }
    }
}

/// `pubsync`.
///
/// # Safety
/// `sb` is a `basic_streambuf<E>`.
unsafe fn pubsync<E: Elem>(sb: *mut c_void) -> i32 {
    // SAFETY: the caller's.
    unsafe { (sb_vt::<E>(sb).sync)(sb) }
}

/// `pubseekoff(off, way, which)`.
///
/// # Safety
/// As [`pubsync`].
unsafe fn pubseekoff<E: Elem>(sb: *mut c_void, off: i64, way: i32, which: i32) -> Fpos {
    let mut out = Fpos::default();
    // SAFETY: the caller's.
    unsafe { (sb_vt::<E>(sb).seekoff)(sb, &mut out, off, way, which) };
    out
}

/// `pubseekpos(pos, which)`.
///
/// # Safety
/// As [`pubsync`].
unsafe fn pubseekpos<E: Elem>(sb: *mut c_void, pos: *const Fpos, which: i32) -> Fpos {
    let mut out = Fpos::default();
    // SAFETY: the caller's.
    unsafe { (sb_vt::<E>(sb).seekpos)(sb, &mut out, pos, which) };
    out
}

/// `pubimbue(loc)`: the virtual `imbue`, then the buffer's locale set.
///
/// # Safety
/// As [`pubsync`]; `loc` a locale.
unsafe fn pubimbue<E: Elem>(sb: *mut c_void, loc: *const Locale) {
    // SAFETY: the caller's.
    unsafe {
        (sb_vt::<E>(sb).imbue)(sb, loc);
        let s = sbf::<E>(sb);
        if (*s).plocale.is_null() {
            (*s).plocale = new_global_locale();
        }
        locale_assign((*s).plocale, loc);
    }
}

/// `basic_streambuf()` (protected): its vftable, `_Init`, a copy of the
/// global locale.
pub extern "win64" fn streambuf_ctor<E: Elem>(this: *mut c_void) -> *mut c_void {
    let s = sbf::<E>(this);
    // SAFETY: the title's room for a stream buffer.
    unsafe { (&raw mut (*s).vftable).write(E::streambuf_vftable()) };
    streambuf_init::<E>(this);
    // SAFETY: as above.
    unsafe { (&raw mut (*s).plocale).write(new_global_locale()) };
    this
}

/// `~basic_streambuf()`: its locale destroyed and freed.
pub extern "win64" fn streambuf_dtor<E: Elem>(this: *mut c_void) {
    let s = sbf::<E>(this);
    // SAFETY: the title's stream buffer.
    unsafe {
        delete_locale((*s).plocale);
        (*s).plocale = ptr::null_mut();
    }
}

/// Our vftable's deleting destructor.
unsafe extern "win64" fn streambuf_deleting_dtor<E: Elem>(
    this: *mut c_void,
    flags: u32,
) -> *mut c_void {
    streambuf_dtor::<E>(this);
    if flags & 1 != 0 {
        heap::free(this);
    }
    this
}

/// `_Init()`: no buffers, the pointer-to-pointer members at the object's
/// own fields.
pub extern "win64" fn streambuf_init<E: Elem>(this: *mut c_void) {
    let s = sbf::<E>(this);
    // SAFETY: the title's stream buffer.
    unsafe {
        (&raw mut (*s).igfirst).write(&raw mut (*s).gfirst);
        (&raw mut (*s).ipfirst).write(&raw mut (*s).pfirst);
        (&raw mut (*s).ignext).write(&raw mut (*s).gnext);
        (&raw mut (*s).ipnext).write(&raw mut (*s).pnext);
        (&raw mut (*s).igcount).write(&raw mut (*s).gcount);
        (&raw mut (*s).ipcount).write(&raw mut (*s).pcount);
        (&raw mut (*s).gfirst).write(ptr::null_mut());
        (&raw mut (*s).pfirst).write(ptr::null_mut());
        (&raw mut (*s).gnext).write(ptr::null_mut());
        (&raw mut (*s).pnext).write(ptr::null_mut());
        (&raw mut (*s).gcount).write(0);
        (&raw mut (*s).pcount).write(0);
    }
}

/// `_Lock`: nothing in the base (`basic_filebuf` locks its `FILE`).
pub extern "win64" fn streambuf_lock<E: Elem>(_this: *mut c_void) {}

/// `_Unlock`: nothing in the base.
pub extern "win64" fn streambuf_unlock<E: Elem>(_this: *mut c_void) {}

/// `_Gninc`: the get position, then one further.
pub extern "win64" fn streambuf_gninc<E: Elem>(this: *mut c_void) -> *mut E {
    let s = sbf::<E>(this);
    // SAFETY: the title's stream buffer, with a get area.
    unsafe {
        *(*s).igcount -= 1;
        let p = (*s).ignext.read();
        (*s).ignext.write(p.wrapping_add(1));
        p
    }
}

/// `_Pninc`: the put position, then one further.
pub extern "win64" fn streambuf_pninc<E: Elem>(this: *mut c_void) -> *mut E {
    let s = sbf::<E>(this);
    // SAFETY: the title's stream buffer, with a put area.
    unsafe {
        *(*s).ipcount -= 1;
        let p = (*s).ipnext.read();
        (*s).ipnext.write(p.wrapping_add(1));
        p
    }
}

/// `sbumpc`.
pub extern "win64" fn streambuf_sbumpc<E: Elem>(this: *mut c_void) -> E::Int {
    // SAFETY: the title's stream buffer.
    unsafe { sbumpc::<E>(this) }
}

/// `sputc`.
pub extern "win64" fn streambuf_sputc<E: Elem>(this: *mut c_void, c: E) -> E::Int {
    // SAFETY: the title's stream buffer.
    unsafe { sputc::<E>(this, c) }
}

/// The base `overflow`: eof.
unsafe extern "win64" fn streambuf_overflow<E: Elem>(_this: *mut c_void, _c: E::Int) -> E::Int {
    E::EOF
}

/// The base `pbackfail`: eof.
unsafe extern "win64" fn streambuf_pbackfail<E: Elem>(_this: *mut c_void, _c: E::Int) -> E::Int {
    E::EOF
}

/// The base `underflow`: eof.
unsafe extern "win64" fn streambuf_underflow<E: Elem>(_this: *mut c_void) -> E::Int {
    E::EOF
}

/// The base `showmanyc`: 0.
pub extern "win64" fn streambuf_showmanyc<E: Elem>(_this: *mut c_void) -> i64 {
    0
}

/// The base `uflow`: `underflow()`, then the element taken.
pub extern "win64" fn streambuf_uflow<E: Elem>(this: *mut c_void) -> E::Int {
    // SAFETY: the title's stream buffer.
    unsafe {
        if (sb_vt::<E>(this).underflow)(this) == E::EOF {
            E::EOF
        } else {
            streambuf_gninc::<E>(this).read().to_int()
        }
    }
}

/// The base `xsgetn`: from the get area, `uflow` for each element it lacks,
/// until `count` or eof; the count copied.
pub extern "win64" fn streambuf_xsgetn<E: Elem>(this: *mut c_void, s: *mut E, count: i64) -> i64 {
    let mut left = count;
    let mut at = s;
    // SAFETY: the title's stream buffer and room for `count` elements.
    unsafe {
        while left > 0 {
            let avail = i64::from(gnavail::<E>(this));
            if avail > 0 {
                let n = avail.min(left);
                ptr::copy_nonoverlapping((*sbf::<E>(this)).ignext.read(), at, n as usize);
                at = at.add(n as usize);
                left -= n;
                gbump::<E>(this, n as i32);
            } else {
                let meta = (sb_vt::<E>(this).uflow)(this);
                if meta == E::EOF {
                    break;
                }
                at.write(E::to_elem(meta));
                at = at.add(1);
                left -= 1;
            }
        }
    }
    count - left
}

/// The base `xsputn`: into the put area, `overflow` for each element it
/// has no room for, until `count` or eof; the count written.
pub extern "win64" fn streambuf_xsputn<E: Elem>(this: *mut c_void, s: *const E, count: i64) -> i64 {
    let mut left = count;
    let mut at = s;
    // SAFETY: the title's stream buffer and `count` elements.
    unsafe {
        while left > 0 {
            let avail = i64::from(pnavail::<E>(this));
            if avail > 0 {
                let n = avail.min(left);
                ptr::copy_nonoverlapping(at, (*sbf::<E>(this)).ipnext.read(), n as usize);
                at = at.add(n as usize);
                left -= n;
                pbump::<E>(this, n as i32);
            } else {
                if (sb_vt::<E>(this).overflow)(this, at.read().to_int()) == E::EOF {
                    break;
                }
                at = at.add(1);
                left -= 1;
            }
        }
    }
    count - left
}

/// The base `seekoff`: -1.
unsafe extern "win64" fn streambuf_seekoff(
    _this: *mut c_void,
    out: *mut Fpos,
    _off: i64,
    _way: i32,
    _which: i32,
) -> *mut Fpos {
    // SAFETY: the caller's room for the result.
    unsafe { out.write(Fpos::at(-1)) };
    out
}

/// The base `seekpos`: -1.
unsafe extern "win64" fn streambuf_seekpos(
    _this: *mut c_void,
    out: *mut Fpos,
    _pos: *const Fpos,
    _which: i32,
) -> *mut Fpos {
    // SAFETY: the caller's room for the result.
    unsafe { out.write(Fpos::at(-1)) };
    out
}

/// The base `setbuf`: `this`.
pub extern "win64" fn streambuf_setbuf<E: Elem>(
    this: *mut c_void,
    _s: *mut E,
    _n: i64,
) -> *mut c_void {
    this
}

/// The base `sync`: 0.
pub extern "win64" fn streambuf_sync<E: Elem>(_this: *mut c_void) -> i32 {
    0
}

/// The base `imbue`: nothing (`pubimbue`, inline in the title, sets the
/// locale).
pub extern "win64" fn streambuf_imbue<E: Elem>(_this: *mut c_void, _loc: *const Locale) {}

/// `getloc`: a copy of the buffer's locale.
pub extern "win64" fn streambuf_getloc<E: Elem>(
    this: *mut c_void,
    out: *mut Locale,
) -> *mut Locale {
    // SAFETY: the title's stream buffer and room for a locale.
    unsafe {
        let ploc = (*sbf::<E>(this)).plocale;
        if ploc.is_null() {
            out.write(Locale {
                ptr: locale_init(1),
            });
        } else {
            locale_copy(out, ploc);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// `basic_ostream<E>`.

/// Makes the complete object's `basic_ios` part at `this + disp` (our
/// vbtables already written): constructed, the vtordisp before it 0, the
/// complete object's vftable.
///
/// # Safety
/// `this` is room for the complete object.
unsafe fn make_virtual_base<E: Elem>(this: *mut c_void, disp: usize, vftable: *const c_void) {
    // SAFETY: the caller's.
    unsafe {
        let ios = this.byte_add(disp).cast::<BasicIos<E>>();
        this.byte_add(disp - 4).cast::<i32>().write(0);
        basic_ios_ctor::<E>(ios);
        (*ios).base.vftable = vftable;
    }
}

/// `basic_ostream(strbuf, isstd)`: with `most_derived`, our vbtable and the
/// `basic_ios` part made; then `init`.
pub extern "win64" fn ostream_ctor<E: Elem>(
    this: *mut c_void,
    most_derived: i32,
    strbuf: *mut c_void,
    isstd: u8,
) -> *mut c_void {
    // SAFETY: the title's room for the stream (the complete object when
    // `most_derived`).
    unsafe {
        if most_derived != 0 {
            this.cast::<*const i32>().write(OSTREAM_VBTABLE.as_ptr());
            make_virtual_base::<E>(this, OSTREAM_IOS, (&raw const OSTREAM_VFTABLE.slots).cast());
        }
        basic_ios_init::<E>(ios_of::<E>(this), strbuf, isstd);
    }
    this
}

/// `~basic_ostream()`: nothing of its own (the virtual base is the complete
/// object's destructor's).
pub extern "win64" fn ostream_dtor<E: Elem>(_this: *mut c_void) {}

/// The ostream sentry's start: the buffer locked, the tie flushed; whether
/// the stream is good.
///
/// # Safety
/// `os` is a `basic_ostream<E>`.
unsafe fn osentry<E: Elem>(os: *mut c_void) -> (bool, *mut c_void) {
    // SAFETY: the caller's.
    unsafe {
        let ios = ios_of::<E>(os);
        let sb = (*ios).strbuf;
        if !sb.is_null() {
            (sb_vt::<E>(sb).lock)(sb);
        }
        let tie = (*ios).tie;
        if good(ios.cast()) && !tie.is_null() && tie != os {
            ostream_flush::<E>(tie);
        }
        (good(ios.cast()), sb)
    }
}

/// The ostream sentry's end: `_Osfx` unless an exception is on its way,
/// the buffer unlocked.
///
/// # Safety
/// As [`osentry`], `sb` what it gave.
unsafe fn osentry_end<E: Elem>(os: *mut c_void, sb: *mut c_void) {
    if !is_pending() && cxx::__uncaught_exceptions() == 0 {
        ostream_osfx::<E>(os);
    }
    if !sb.is_null() {
        // SAFETY: the caller's.
        unsafe { (sb_vt::<E>(sb).unlock)(sb) };
    }
}

/// `_Osfx`: a unit-buffered good stream synced (a failure is `badbit`; the
/// STL swallows what that throws).
pub extern "win64" fn ostream_osfx<E: Elem>(this: *mut c_void) {
    // SAFETY: the title's stream.
    unsafe {
        let ios = ios_of::<E>(this);
        if good(ios.cast()) && (*ios).base.fmtfl & UNITBUF != 0 && pubsync::<E>((*ios).strbuf) == -1
        {
            ios_add_quietly(ios.cast(), BADBIT);
        }
    }
}

/// `flush`: with a buffer, under a sentry, `pubsync`; -1 is `badbit`.
pub extern "win64" fn ostream_flush<E: Elem>(this: *mut c_void) -> *mut c_void {
    // SAFETY: the title's stream.
    unsafe {
        let ios = ios_of::<E>(this);
        let sb = (*ios).strbuf;
        if !sb.is_null() {
            let (ok, locked) = osentry::<E>(this);
            if ok && pubsync::<E>(sb) == -1 {
                basic_ios_setstate::<E>(ios, BADBIT, 0);
            }
            osentry_end::<E>(this, locked);
        }
    }
    this
}

/// `write(s, n)`: under a sentry, `sputn`; short is `badbit`.
pub extern "win64" fn ostream_write(this: *mut c_void, s: *const u8, n: i64) -> *mut c_void {
    // SAFETY: the title's stream and its `n` bytes.
    unsafe {
        let ios = ios_of::<u8>(this);
        let mut state = GOODBIT;
        let (ok, sb) = osentry::<u8>(this);
        if !ok || (n > 0 && (sb_vt::<u8>(sb).xsputn)(sb, s, n) != n) {
            state |= BADBIT;
        }
        basic_ios_setstate::<u8>(ios, state, 0);
        osentry_end::<u8>(this, sb);
    }
    this
}

/// `tellp`: `pubseekoff(0, cur, out)` unless failed (-1).
pub extern "win64" fn ostream_tellp(this: *mut c_void, out: *mut Fpos) -> *mut Fpos {
    // SAFETY: the title's stream and room for the result.
    unsafe {
        let ios = ios_of::<u8>(this);
        let (_, sb) = osentry::<u8>(this);
        let pos = if fail(ios.cast()) {
            Fpos::at(-1)
        } else {
            pubseekoff::<u8>(sb, 0, CUR, OUT)
        };
        osentry_end::<u8>(this, sb);
        out.write(pos);
    }
    out
}

/// `printf` of `fmt` with the 8-byte argument slots `slots`, through the
/// CRT's engine (`num_put` calls `sprintf_s`).
fn sprintf(fmt: &str, slots: &[u64]) -> Vec<u8> {
    let mut sink = VecSink::default();
    let mut args = VaList::new(slots.as_ptr());
    let _ = format::format(0, &Spec::Narrow(fmt.as_bytes()), &mut args, &mut sink);
    sink.0.iter().map(|&u| u as u8).collect()
}

/// The integer kinds `num_put` formats.
#[derive(Debug, Clone, Copy)]
enum Int {
    Long(i32),
    ULong(u32),
    ULongLong(u64),
}

/// `num_put`'s text of an integer: `_Ifmt`'s format (`%`, `+` for
/// `showpos`, `#` for `showbase`, the length, `o`, `x`/`X` or the
/// conversion by `basefield`), then `sprintf`.
fn int_text(flags: i32, value: Int) -> Vec<u8> {
    let mut fmt = String::from("%");
    if flags & SHOWPOS != 0 {
        fmt.push('+');
    }
    if flags & SHOWBASE != 0 {
        fmt.push('#');
    }
    let (length, conversion, slot) = match value {
        Int::Long(v) => ("l", 'd', i64::from(v) as u64),
        Int::ULong(v) => ("l", 'u', u64::from(v)),
        Int::ULongLong(v) => ("I64", 'u', v),
    };
    fmt.push_str(length);
    let base = flags & BASEFIELD;
    fmt.push(if base == OCT {
        'o'
    } else if base != HEX {
        conversion
    } else if flags & UPPERCASE != 0 {
        'X'
    } else {
        'x'
    });
    sprintf(&fmt, &[slot])
}

/// `num_put`'s text of a double: `_Ffmt`'s format (`%`, `+`, `#` for
/// `showpoint`, `.*`, then `f` for `fixed`, `a` for `fixed | scientific`
/// (precision -1), `e` for `scientific`, else `g`, upper case but `f` with
/// `uppercase`), then `sprintf`.
fn float_text(flags: i32, precision: i64, value: f64) -> Vec<u8> {
    let mut fmt = String::from("%");
    if flags & SHOWPOS != 0 {
        fmt.push('+');
    }
    if flags & SHOWPOINT != 0 {
        fmt.push('#');
    }
    fmt.push_str(".*");
    let field = flags & FLOATFIELD;
    let upper = flags & UPPERCASE != 0;
    let hex = field == FIXED | SCIENTIFIC;
    fmt.push(match (field, upper) {
        (FIXED, _) => 'f',
        _ if hex && upper => 'A',
        _ if hex => 'a',
        (SCIENTIFIC, true) => 'E',
        (SCIENTIFIC, false) => 'e',
        (_, true) => 'G',
        (_, false) => 'g',
    });
    let precision = if hex {
        -1
    } else {
        precision.clamp(i64::from(i32::MIN), i64::from(i32::MAX))
    };
    sprintf(&fmt, &[precision as u64, value.to_bits()])
}

/// The prefix `_Iput` keeps before an internal fill: a sign, or `0x`.
fn int_prefix(text: &[u8]) -> usize {
    match text {
        [b'+' | b'-', ..] => 1,
        [b'0', b'x' | b'X', ..] => 2,
        _ => 0,
    }
}

/// The prefix `_Fput` keeps: a sign, and a hexfloat's `0x`.
fn float_prefix(text: &[u8]) -> usize {
    let sign = usize::from(matches!(text.first(), Some(b'+' | b'-')));
    match &text[sign..] {
        [b'0', b'x' | b'X', ..] => sign + 2,
        _ => sign,
    }
}

/// `ostreambuf_iterator`: each element `sputc`; eof marks it failed (and
/// it goes on).
struct Out {
    sb: *mut c_void,
    failed: bool,
}

impl Out {
    /// # Safety
    /// `self.sb` is a `basic_streambuf<char>`.
    unsafe fn put(&mut self, text: &[u8]) {
        for &b in text {
            // SAFETY: the caller's.
            if unsafe { sputc::<u8>(self.sb, b) } == -1 {
                self.failed = true;
            }
        }
    }

    /// # Safety
    /// As [`Out::put`].
    unsafe fn rep(&mut self, fill: u8, count: usize) {
        for _ in 0..count {
            // SAFETY: the caller's.
            unsafe { self.put(&[fill]) };
        }
    }
}

/// `_Iput`'s and `_Fput`'s padding: to `width()` with `fill()`, leading
/// (the default), after the prefix (`internal`) or trailing (`left`); then
/// `width(0)`. Whether every element went out.
///
/// # Safety
/// `ios` is the stream's `basic_ios<char>`, `sb` its buffer.
unsafe fn put_padded(ios: *mut BasicIos<u8>, sb: *mut c_void, text: &[u8], prefix: usize) -> bool {
    // SAFETY: the caller's.
    unsafe {
        let width = (*ios).base.wide;
        let count = text.len();
        let mut fill_count = if width <= 0 || width as usize <= count {
            0
        } else {
            width as usize - count
        };
        let adjust = (*ios).base.fmtfl & ADJUSTFIELD;
        let fill = (*ios).fill;
        let mut out = Out { sb, failed: false };
        let mut start = 0;
        if adjust != LEFT && adjust != INTERNAL {
            out.rep(fill, fill_count);
            fill_count = 0;
        } else if adjust == INTERNAL {
            out.put(&text[..prefix]);
            out.rep(fill, fill_count);
            fill_count = 0;
            start = prefix;
        }
        out.put(&text[start..]);
        (*ios).base.wide = 0;
        out.rep(fill, fill_count);
        !out.failed
    }
}

/// A formatted inserter: under a sentry, `text(flags, precision)` padded
/// out; a failure is `badbit`; `this`.
///
/// # Safety
/// `this` is a `basic_ostream<char>`.
unsafe fn insert(
    this: *mut c_void,
    text: impl FnOnce(i32, i64) -> Vec<u8>,
    prefix: fn(&[u8]) -> usize,
) -> *mut c_void {
    // SAFETY: the caller's.
    unsafe {
        let ios = ios_of::<u8>(this);
        let mut state = GOODBIT;
        let (ok, sb) = osentry::<u8>(this);
        if ok {
            let text = text((*ios).base.fmtfl, (*ios).base.prec);
            if !put_padded(ios, sb, &text, prefix(&text)) {
                state |= BADBIT;
            }
        }
        basic_ios_setstate::<u8>(ios, state, 0);
        osentry_end::<u8>(this, sb);
    }
    this
}

/// `operator<<(int)`: as a `long` (its bits, unsigned, for `oct` and `hex`).
pub extern "win64" fn ostream_insert_int(this: *mut c_void, v: i32) -> *mut c_void {
    // SAFETY: the title's stream.
    unsafe { insert(this, |f, _| int_text(f, Int::Long(v)), int_prefix) }
}

/// `operator<<(unsigned int)`.
pub extern "win64" fn ostream_insert_uint(this: *mut c_void, v: u32) -> *mut c_void {
    // SAFETY: the title's stream.
    unsafe { insert(this, |f, _| int_text(f, Int::ULong(v)), int_prefix) }
}

/// `operator<<(long)` (32 bits).
pub extern "win64" fn ostream_insert_long(this: *mut c_void, v: i32) -> *mut c_void {
    // SAFETY: the title's stream.
    unsafe { insert(this, |f, _| int_text(f, Int::Long(v)), int_prefix) }
}

/// `operator<<(unsigned __int64)`.
pub extern "win64" fn ostream_insert_u64(this: *mut c_void, v: u64) -> *mut c_void {
    // SAFETY: the title's stream.
    unsafe { insert(this, |f, _| int_text(f, Int::ULongLong(v)), int_prefix) }
}

/// `operator<<(float)`: as a double.
pub extern "win64" fn ostream_insert_float(this: *mut c_void, v: f32) -> *mut c_void {
    // SAFETY: the title's stream.
    unsafe { insert(this, |f, p| float_text(f, p, f64::from(v)), float_prefix) }
}

/// `operator<<(const void*)`: `%p` (16 upper-case hex digits).
pub extern "win64" fn ostream_insert_ptr(this: *mut c_void, v: *const c_void) -> *mut c_void {
    // SAFETY: the title's stream.
    unsafe { insert(this, |_, _| sprintf("%p", &[v as u64]), int_prefix) }
}

// ---------------------------------------------------------------------------
// `basic_istream<char>`.

/// `basic_istream(strbuf, isstd)`: with `most_derived`, our vbtable and the
/// `basic_ios` part made; `_Chcount` 0; `init`.
pub extern "win64" fn istream_ctor(
    this: *mut c_void,
    most_derived: i32,
    strbuf: *mut c_void,
    isstd: u8,
) -> *mut c_void {
    // SAFETY: the title's room for the stream.
    unsafe {
        if most_derived != 0 {
            this.cast::<*const i32>().write(ISTREAM_VBTABLE.as_ptr());
            make_virtual_base::<u8>(this, ISTREAM_IOS, (&raw const ISTREAM_VFTABLE.slots).cast());
        }
        this.byte_add(CHCOUNT).cast::<i64>().write(0);
        basic_ios_init::<u8>(ios_of::<u8>(this), strbuf, isstd);
    }
    this
}

/// `~basic_istream()`: nothing of its own.
pub extern "win64" fn istream_dtor(_this: *mut c_void) {}

/// Whether `c` is white space to the "C" locale's `ctype<char>`.
fn is_space(c: i32) -> bool {
    matches!(c, 0x09..=0x0D | 0x20)
}

/// `_Ipfx(noskip)`: a good stream's tie flushed and (unless `noskip`, with
/// `skipws`) white space skipped, eof then `eofbit`; not good: `failbit`.
///
/// # Safety
/// `this` is a `basic_istream<char>`.
unsafe fn ipfx(this: *mut c_void, noskip: bool) -> bool {
    // SAFETY: the caller's.
    unsafe {
        let ios = ios_of::<u8>(this);
        if good(ios.cast()) {
            let tie = (*ios).tie;
            if !tie.is_null() {
                ostream_flush::<u8>(tie);
            }
            if !noskip && (*ios).base.fmtfl & SKIPWS != 0 {
                let sb = (*ios).strbuf;
                let mut meta = sgetc::<u8>(sb);
                loop {
                    if meta == -1 {
                        basic_ios_setstate::<u8>(ios, EOFBIT, 0);
                        break;
                    }
                    if !is_space(meta) {
                        break;
                    }
                    meta = snextc::<u8>(sb);
                }
            }
            if good(ios.cast()) {
                return true;
            }
        }
        basic_ios_setstate::<u8>(ios, FAILBIT, 0);
        false
    }
}

/// `_Ipfx(noskip)`.
pub extern "win64" fn istream_ipfx(this: *mut c_void, noskip: u8) -> u8 {
    // SAFETY: the title's stream.
    u8::from(unsafe { ipfx(this, noskip != 0) })
}

/// The istream sentry's start: the buffer locked, `_Ipfx`.
///
/// # Safety
/// As [`ipfx`].
unsafe fn isentry(this: *mut c_void, noskip: bool) -> (bool, *mut c_void) {
    // SAFETY: the caller's.
    unsafe {
        let sb = (*ios_of::<u8>(this)).strbuf;
        if !sb.is_null() {
            (sb_vt::<u8>(sb).lock)(sb);
        }
        (ipfx(this, noskip), sb)
    }
}

/// The istream sentry's end: the buffer unlocked.
///
/// # Safety
/// `sb` is what [`isentry`] gave.
unsafe fn isentry_end(sb: *mut c_void) {
    if !sb.is_null() {
        // SAFETY: the caller's.
        unsafe { (sb_vt::<u8>(sb).unlock)(sb) };
    }
}

/// The value of `c` as a digit of `base`.
fn digit(c: i32, base: u32) -> Option<u32> {
    char::from_u32(u32::try_from(c).ok()?)?.to_digit(base)
}

/// `num_get`'s `long`: `_Getifld`'s field (a sign; by `basefield`, or with
/// none `0x` for hex and `0` for octal; the digits) read through the buffer,
/// then `_Stolx`: no digits is `failbit` (0), out of range is `failbit`
/// (the limit); eof after it `eofbit`.
///
/// # Safety
/// `ios` is the stream's `basic_ios<char>`, `sb` its buffer.
unsafe fn get_long(ios: *const BasicIos<u8>, sb: *mut c_void) -> (i32, i32) {
    // SAFETY: the caller's.
    unsafe {
        let mut c = sgetc::<u8>(sb);
        let mut negative = false;
        if c == i32::from(b'+') || c == i32::from(b'-') {
            negative = c == i32::from(b'-');
            sbumpc::<u8>(sb);
            c = sgetc::<u8>(sb);
        }
        let field = (*ios).base.fmtfl & BASEFIELD;
        let mut base = match field {
            OCT => 8,
            HEX => 16,
            0 => 0,
            _ => 10,
        };
        let mut seen = false;
        if c == i32::from(b'0') {
            seen = true;
            sbumpc::<u8>(sb);
            c = sgetc::<u8>(sb);
            if (c == i32::from(b'x') || c == i32::from(b'X')) && (base == 0 || base == 16) {
                base = 16;
                seen = false;
                sbumpc::<u8>(sb);
                c = sgetc::<u8>(sb);
            } else if base == 0 {
                base = 8;
            }
        }
        if base == 0 {
            base = 10;
        }
        let mut value: u64 = 0;
        while let Some(d) = digit(c, base) {
            seen = true;
            value = value
                .saturating_mul(u64::from(base))
                .saturating_add(u64::from(d));
            sbumpc::<u8>(sb);
            c = sgetc::<u8>(sb);
        }
        let mut state = GOODBIT;
        if c == -1 {
            state |= EOFBIT;
        }
        if !seen {
            return (0, state | FAILBIT);
        }
        let signed = if negative {
            -i128::from(value)
        } else {
            i128::from(value)
        };
        if signed > i128::from(i32::MAX) {
            (i32::MAX, state | FAILBIT)
        } else if signed < i128::from(i32::MIN) {
            (i32::MIN, state | FAILBIT)
        } else {
            (signed as i32, state)
        }
    }
}

/// `operator>>(int&)`: under a sentry, `num_get`'s `long`, clamped to
/// `int`.
pub extern "win64" fn istream_extract_int(this: *mut c_void, value: *mut i32) -> *mut c_void {
    // SAFETY: the title's stream and its `int`.
    unsafe {
        let ios = ios_of::<u8>(this);
        let mut state = GOODBIT;
        let (ok, sb) = isentry(this, false);
        if ok {
            let (v, st) = get_long(ios, sb);
            state |= st;
            value.write_unaligned(v);
        }
        basic_ios_setstate::<u8>(ios, state, 0);
        isentry_end(sb);
    }
    this
}

/// `read(s, n)`: under a sentry (no skip), `sgetn`; `gcount()` its count;
/// short is `eofbit | failbit`.
pub extern "win64" fn istream_read(this: *mut c_void, s: *mut u8, n: i64) -> *mut c_void {
    // SAFETY: the title's stream and room for `n` bytes.
    unsafe {
        let ios = ios_of::<u8>(this);
        let chcount = this.byte_add(CHCOUNT).cast::<i64>();
        chcount.write(0);
        let mut state = GOODBIT;
        let (ok, sb) = isentry(this, true);
        if ok && n > 0 {
            let got = (sb_vt::<u8>(sb).xsgetn)(sb, s, n);
            chcount.write(chcount.read() + got);
            if got != n {
                state |= EOFBIT | FAILBIT;
            }
        }
        basic_ios_setstate::<u8>(ios, state, 0);
        isentry_end(sb);
    }
    this
}

/// `seekg`'s work: `eofbit` cleared; under a sentry (no skip), unless
/// failed, `seek`; -1 is `failbit`.
///
/// # Safety
/// `this` is a `basic_istream<char>`.
unsafe fn seekg_with(this: *mut c_void, seek: impl FnOnce(*mut c_void) -> Fpos) -> *mut c_void {
    // SAFETY: the caller's.
    unsafe {
        let ios = ios_of::<u8>(this);
        basic_ios_clear::<u8>(ios, (*ios).base.mystate & !EOFBIT, 0);
        let mut state = GOODBIT;
        let (_, sb) = isentry(this, true);
        if !fail(ios.cast()) && seek(sb).offset() == -1 {
            state |= FAILBIT;
        }
        basic_ios_setstate::<u8>(ios, state, 0);
        isentry_end(sb);
    }
    this
}

/// `seekg(pos)` (the `fpos` by pointer): `pubseekpos(pos, in)`.
pub extern "win64" fn istream_seekg_pos(this: *mut c_void, pos: *const Fpos) -> *mut c_void {
    // SAFETY: the title's stream and position.
    unsafe { seekg_with(this, |sb| pubseekpos::<u8>(sb, pos, IN)) }
}

/// `seekg(off, way)`: `pubseekoff(off, way, in)`.
pub extern "win64" fn istream_seekg_off(this: *mut c_void, off: i64, way: i32) -> *mut c_void {
    // SAFETY: the title's stream.
    unsafe { seekg_with(this, |sb| pubseekoff::<u8>(sb, off, way, IN)) }
}

/// `tellg`: under a sentry (no skip), unless failed, `pubseekoff(0, cur,
/// in)`; else -1.
pub extern "win64" fn istream_tellg(this: *mut c_void, out: *mut Fpos) -> *mut Fpos {
    // SAFETY: the title's stream and room for the result.
    unsafe {
        let ios = ios_of::<u8>(this);
        let (_, sb) = isentry(this, true);
        let pos = if fail(ios.cast()) {
            Fpos::at(-1)
        } else {
            pubseekoff::<u8>(sb, 0, CUR, IN)
        };
        isentry_end(sb);
        out.write(pos);
    }
    out
}

// ---------------------------------------------------------------------------
// `basic_iostream<E>`.

/// `basic_iostream(strbuf)`: with `most_derived`, our vbtables for both
/// parts and the `basic_ios` part made; the istream part's work
/// (`_Chcount` 0, `init(strbuf, false)`), the ostream part `_Noinit`.
pub extern "win64" fn iostream_ctor<E: Elem>(
    this: *mut c_void,
    most_derived: i32,
    strbuf: *mut c_void,
) -> *mut c_void {
    // SAFETY: the title's room for the stream.
    unsafe {
        if most_derived != 0 {
            this.cast::<*const i32>()
                .write(IOSTREAM_ISTREAM_VBTABLE.as_ptr());
            this.byte_add(IOSTREAM_OSTREAM)
                .cast::<*const i32>()
                .write(IOSTREAM_OSTREAM_VBTABLE.as_ptr());
            make_virtual_base::<E>(
                this,
                IOSTREAM_IOS,
                (&raw const IOSTREAM_VFTABLE.slots).cast(),
            );
        }
        this.byte_add(CHCOUNT).cast::<i64>().write(0);
        basic_ios_init::<E>(ios_of::<E>(this), strbuf, 0);
    }
    this
}

/// `~basic_iostream()`: nothing of its own.
pub extern "win64" fn iostream_dtor<E: Elem>(_this: *mut c_void) {}

// ---------------------------------------------------------------------------
// `locale`, `_Locimp`, `_Locinfo`, `_Yarn`.

/// `locale::classic()`: the static `locale` of the classic `_Locimp`.
pub extern "win64" fn locale_classic() -> *const Locale {
    global_locimp();
    (&raw const CLASSIC).cast()
}

/// `locale::_Init(do_incref)`: the global `_Locimp`, made on first use.
pub extern "win64" fn locale_init(do_incref: u8) -> *mut Locimp {
    let p = global_locimp();
    if do_incref != 0 {
        // SAFETY: the global `_Locimp`.
        unsafe { incref(p.cast()) };
    }
    p
}

/// `locale::_Getgloballocale()`: the global `_Locimp` (no reference
/// taken).
pub extern "win64" fn locale_getgloballocale() -> *mut Locimp {
    global_locimp()
}

/// `_Locimp::_New_Locimp(transparent)`: a fresh `_Locimp` (`facet(1)`), no
/// facets, no categories, named "*".
pub extern "win64" fn locimp_new(transparent: u8) -> *mut Locimp {
    let p = heap::malloc(size_of::<Locimp>()).cast::<Locimp>();
    if p.is_null() {
        return p;
    }
    // SAFETY: a fresh block for a `_Locimp`.
    unsafe {
        p.write(Locimp {
            facet: Facet {
                vftable: &raw const LOCIMP_VFTABLE.slots,
                refs: 1,
                pad: 0,
            },
            facetvec: ptr::null_mut(),
            facetcount: 0,
            catmask: 0,
            xparent: transparent,
            name: Yarn {
                myptr: ptr::null_mut(),
                nul: 0,
            },
        });
        yarn_assign(&raw mut (*p).name, c"*".as_ptr().cast());
    }
    p
}

/// `_Locimp::_Makeloc(info, category, ptr, loc)`: the categories added to
/// `ptr`'s mask, its name `info`'s new one (the facets are made on demand
/// through `_Getcat`); `ptr`.
pub extern "win64" fn locimp_makeloc(
    info: *const Locinfo,
    category: i32,
    ptr: *mut Locimp,
    _loc: *const Locale,
) -> *mut Locimp {
    if ptr.is_null() {
        return ptr;
    }
    // SAFETY: the title's `_Locinfo` and `_Locimp`.
    unsafe {
        (*ptr).catmask |= category;
        if !info.is_null() {
            yarn_assign(
                &raw mut (*ptr).name,
                yarn_c_str(&raw const (*info).newlocname),
            );
        }
    }
    ptr
}

/// `locale::id::_Id_cnt`.
static ID_CNT: AtomicI32 = AtomicI32::new(0);
/// `codecvt<char, char, mbstate_t>::id`.
static CODECVT_ID: AtomicUsize = AtomicUsize::new(0);
/// `ctype<wchar_t>::id`.
static CTYPE_W_ID: AtomicUsize = AtomicUsize::new(0);

/// `locale::id::operator size_t`: numbered from `_Id_cnt` on first use,
/// under `_Lockit(_LOCK_LOCALE)`.
pub extern "win64" fn locale_id(this: *mut usize) -> usize {
    // SAFETY: the title's `locale::id`, 8-aligned.
    let id = unsafe { AtomicUsize::from_ptr(this) };
    let v = id.load(Ordering::Acquire);
    if v != 0 {
        return v;
    }
    msvcp::lockit_ctor_kind(LOCK_LOCALE);
    let mut v = id.load(Ordering::Acquire);
    if v == 0 {
        v = (ID_CNT.fetch_add(1, Ordering::AcqRel) + 1) as usize;
        id.store(v, Ordering::Release);
    }
    msvcp::lockit_dtor_kind(LOCK_LOCALE);
    v
}

/// `_Locinfo(category, name)`: the locale lock taken; the "C" day and month
/// names; the old name "C", the new one `name` ("C" for "C" or "", else as
/// given: there is no other locale).
pub extern "win64" fn locinfo_ctor(
    this: *mut Locinfo,
    _category: i32,
    name: *const c_char,
) -> *mut Locinfo {
    let empty = || Yarn {
        myptr: ptr::null_mut(),
        nul: 0,
    };
    msvcp::lockit_ctor_kind(LOCK_LOCALE);
    // SAFETY: the title's room for a `_Locinfo`; its name.
    unsafe {
        this.write(Locinfo {
            lock: LOCK_LOCALE,
            days: empty(),
            months: empty(),
            w_days: Yarn {
                myptr: ptr::null_mut(),
                nul: 0,
            },
            w_months: Yarn {
                myptr: ptr::null_mut(),
                nul: 0,
            },
            oldlocname: empty(),
            newlocname: empty(),
        });
        let days = msvcp::_Getdays();
        yarn_assign(&raw mut (*this).days, days.cast_const().cast());
        heap::free(days.cast());
        let months = msvcp::_Getmonths();
        yarn_assign(&raw mut (*this).months, months.cast_const().cast());
        heap::free(months.cast());
        let w_days = msvcp::_W_Getdays();
        yarn_assign(&raw mut (*this).w_days, w_days.cast_const());
        heap::free(w_days.cast());
        let w_months = msvcp::_W_Getmonths();
        yarn_assign(&raw mut (*this).w_months, w_months.cast_const());
        heap::free(w_months.cast());
        yarn_assign(&raw mut (*this).oldlocname, c"C".as_ptr().cast());
        let given = if name.is_null() {
            c""
        } else {
            CStr::from_ptr(name)
        };
        let new = if given.is_empty() || given == c"C" {
            c"C"
        } else {
            given
        };
        yarn_assign(&raw mut (*this).newlocname, new.as_ptr().cast());
    }
    this
}

/// `~_Locinfo()`: the yarns freed, the lock released.
pub extern "win64" fn locinfo_dtor(this: *mut Locinfo) {
    // SAFETY: the title's `_Locinfo`.
    let kind = unsafe {
        yarn_tidy(&raw mut (*this).days);
        yarn_tidy(&raw mut (*this).months);
        yarn_tidy(&raw mut (*this).w_days);
        yarn_tidy(&raw mut (*this).w_months);
        yarn_tidy(&raw mut (*this).oldlocname);
        yarn_tidy(&raw mut (*this).newlocname);
        (*this).lock
    };
    msvcp::lockit_dtor_kind(kind);
}

/// `_Yarn<char>::operator=(const char*)`.
pub extern "win64" fn yarn_assign_export(this: *mut Yarn<u8>, s: *const c_char) -> *mut Yarn<u8> {
    // SAFETY: the title's yarn and text.
    unsafe { yarn_assign(this, s.cast()) };
    this
}

// ---------------------------------------------------------------------------
// The facets.

/// A singleton facet, made once and never freed.
struct Singleton(usize);

static CODECVT: LazyLock<Singleton> = LazyLock::new(|| {
    let mut cvt = std::mem::MaybeUninit::<Cvtvec>::uninit();
    msvcp::_Getcvt(cvt.as_mut_ptr());
    let facet = Box::leak(Box::new(Codecvt {
        facet: Facet {
            vftable: (&raw const CODECVT_VFTABLE.slots).cast(),
            refs: 1,
            pad: 0,
        },
        // SAFETY: written.
        cvt: unsafe { cvt.assume_init() },
    }));
    Singleton(ptr::from_mut(facet) as usize)
});

static CTYPE_W: LazyLock<Singleton> = LazyLock::new(|| {
    let mut ctype = std::mem::MaybeUninit::<Ctypevec>::uninit();
    msvcp::_Getctype(ctype.as_mut_ptr());
    let mut cvt = std::mem::MaybeUninit::<Cvtvec>::uninit();
    msvcp::_Getcvt(cvt.as_mut_ptr());
    let facet = Box::leak(Box::new(CtypeW {
        facet: Facet {
            vftable: (&raw const CTYPE_W_VFTABLE.slots).cast(),
            refs: 1,
            pad: 0,
        },
        // SAFETY: written.
        ctype: unsafe { ctype.assume_init() },
        // SAFETY: written.
        cvt: unsafe { cvt.assume_init() },
    }));
    Singleton(ptr::from_mut(facet) as usize)
});

/// `_Getcat(ppf, loc)` of a facet of ours: `*ppf` set to it when empty;
/// `_X_CTYPE`.
fn getcat(ppf: *mut *const Facet, facet: &Singleton) -> usize {
    if !ppf.is_null() {
        // SAFETY: the title's facet pointer.
        unsafe {
            if ppf.read().is_null() {
                ppf.write(facet.0 as *const Facet);
            }
        }
    }
    X_CTYPE
}

/// `codecvt<char, char, mbstate_t>::_Getcat`.
pub extern "win64" fn codecvt_getcat(ppf: *mut *const Facet, _loc: *const Locale) -> usize {
    getcat(ppf, &CODECVT)
}

/// `ctype<wchar_t>::_Getcat`.
pub extern "win64" fn ctype_w_getcat(ppf: *mut *const Facet, _loc: *const Locale) -> usize {
    getcat(ppf, &CTYPE_W)
}

/// The codecvt's vftable.
///
/// # Safety
/// `this` is a `codecvt<char, char, mbstate_t>`.
unsafe fn cvt_vt<'a>(this: *const Codecvt) -> &'a CodecvtVtable {
    // SAFETY: the caller's.
    unsafe { &*(*this).facet.vftable.cast::<CodecvtVtable>() }
}

/// `codecvt_base::always_noconv`: the virtual `do_always_noconv`.
pub extern "win64" fn codecvt_always_noconv(this: *const Codecvt) -> u8 {
    // SAFETY: the title's facet.
    unsafe { (cvt_vt(this).do_always_noconv)(this) }
}

/// `codecvt::in`: the virtual `do_in`.
#[allow(clippy::too_many_arguments)]
pub extern "win64" fn codecvt_in(
    this: *const Codecvt,
    state: *mut Mbstatet,
    first1: *const u8,
    last1: *const u8,
    mid1: *mut *const u8,
    first2: *mut u8,
    last2: *mut u8,
    mid2: *mut *mut u8,
) -> i32 {
    // SAFETY: the title's facet and ranges.
    unsafe { (cvt_vt(this).do_in)(this, state, first1, last1, mid1, first2, last2, mid2) }
}

/// `codecvt::out`: the virtual `do_out`.
#[allow(clippy::too_many_arguments)]
pub extern "win64" fn codecvt_out(
    this: *const Codecvt,
    state: *mut Mbstatet,
    first1: *const u8,
    last1: *const u8,
    mid1: *mut *const u8,
    first2: *mut u8,
    last2: *mut u8,
    mid2: *mut *mut u8,
) -> i32 {
    // SAFETY: the title's facet and ranges.
    unsafe { (cvt_vt(this).do_out)(this, state, first1, last1, mid1, first2, last2, mid2) }
}

/// `codecvt::unshift`: the virtual `do_unshift`.
pub extern "win64" fn codecvt_unshift(
    this: *const Codecvt,
    state: *mut Mbstatet,
    first2: *mut u8,
    last2: *mut u8,
    mid2: *mut *mut u8,
) -> i32 {
    // SAFETY: the title's facet and range.
    unsafe { (cvt_vt(this).do_unshift)(this, state, first2, last2, mid2) }
}

unsafe extern "win64" fn codecvt_do_always_noconv(_this: *const Codecvt) -> u8 {
    1
}

/// `do_max_length` and `do_encoding`: 1.
unsafe extern "win64" fn codecvt_do_one(_this: *const Codecvt) -> i32 {
    1
}

/// `do_in` and `do_out` for `char` to `char`: `noconv`, nothing consumed.
#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn codecvt_do_convert(
    _this: *const Codecvt,
    _state: *mut Mbstatet,
    first1: *const u8,
    _last1: *const u8,
    mid1: *mut *const u8,
    first2: *mut u8,
    _last2: *mut u8,
    mid2: *mut *mut u8,
) -> i32 {
    // SAFETY: the caller's places for the positions.
    unsafe {
        mid1.write(first1);
        mid2.write(first2);
    }
    NOCONV
}

/// `do_unshift`: `noconv`.
unsafe extern "win64" fn codecvt_do_unshift(
    _this: *const Codecvt,
    _state: *mut Mbstatet,
    first2: *mut u8,
    _last2: *mut u8,
    mid2: *mut *mut u8,
) -> i32 {
    // SAFETY: the caller's place for the position.
    unsafe { mid2.write(first2) };
    NOCONV
}

/// `do_length`: the shorter of the range and `count`.
unsafe extern "win64" fn codecvt_do_length(
    _this: *const Codecvt,
    _state: *mut Mbstatet,
    first1: *const u8,
    last1: *const u8,
    count: usize,
) -> i32 {
    let len = (last1 as usize).saturating_sub(first1 as usize);
    i32::try_from(len.min(count)).unwrap_or(i32::MAX)
}

/// The "C" locale's class bits of a wide character: ASCII's.
fn wide_class(c: u16) -> i16 {
    if c < 0x80 {
        let mut ct = std::mem::MaybeUninit::<Ctypevec>::uninit();
        msvcp::_Getctype(ct.as_mut_ptr());
        // SAFETY: written; the table has 256 entries.
        unsafe { ct.assume_init().table.add(usize::from(c)).read() }
    } else {
        0
    }
}

/// The units of `[first, last)`.
///
/// # Safety
/// The range is the title's.
unsafe fn units<'a>(first: *const u16, last: *const u16) -> &'a [u16] {
    if first.is_null() || last <= first {
        return &[];
    }
    // SAFETY: the caller's.
    unsafe { std::slice::from_raw_parts(first, last.offset_from(first) as usize) }
}

unsafe extern "win64" fn ctype_do_is(_this: *const CtypeW, mask: i16, c: u16) -> u8 {
    u8::from(wide_class(c) & mask != 0)
}

unsafe extern "win64" fn ctype_do_is_range(
    _this: *const CtypeW,
    first: *const u16,
    last: *const u16,
    dest: *mut i16,
) -> *const u16 {
    // SAFETY: the title's range and room for its classes.
    unsafe {
        for (i, &c) in units(first, last).iter().enumerate() {
            dest.add(i).write(wide_class(c));
        }
    }
    last
}

unsafe extern "win64" fn ctype_do_scan_is(
    _this: *const CtypeW,
    mask: i16,
    first: *const u16,
    last: *const u16,
) -> *const u16 {
    // SAFETY: the title's range.
    let found = unsafe { units(first, last) }
        .iter()
        .position(|&c| wide_class(c) & mask != 0);
    // SAFETY: within the range.
    found.map_or(last, |i| unsafe { first.add(i) })
}

unsafe extern "win64" fn ctype_do_scan_not(
    _this: *const CtypeW,
    mask: i16,
    first: *const u16,
    last: *const u16,
) -> *const u16 {
    // SAFETY: the title's range.
    let found = unsafe { units(first, last) }
        .iter()
        .position(|&c| wide_class(c) & mask == 0);
    // SAFETY: within the range.
    found.map_or(last, |i| unsafe { first.add(i) })
}

unsafe extern "win64" fn ctype_do_tolower(_this: *const CtypeW, c: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) {
        c + 0x20
    } else {
        c
    }
}

unsafe extern "win64" fn ctype_do_toupper(_this: *const CtypeW, c: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) {
        c - 0x20
    } else {
        c
    }
}

unsafe extern "win64" fn ctype_do_tolower_range(
    this: *const CtypeW,
    first: *mut u16,
    last: *const u16,
) -> *const u16 {
    // SAFETY: the title's range.
    let n = unsafe { units(first.cast_const(), last) }.len();
    for i in 0..n {
        // SAFETY: the title's range.
        unsafe {
            first
                .add(i)
                .write(ctype_do_tolower(this, first.add(i).read()))
        };
    }
    last
}

unsafe extern "win64" fn ctype_do_toupper_range(
    this: *const CtypeW,
    first: *mut u16,
    last: *const u16,
) -> *const u16 {
    // SAFETY: the title's range.
    let n = unsafe { units(first.cast_const(), last) }.len();
    for i in 0..n {
        // SAFETY: the title's range.
        unsafe {
            first
                .add(i)
                .write(ctype_do_toupper(this, first.add(i).read()))
        };
    }
    last
}

/// `do_widen(char)`: Latin-1.
unsafe extern "win64" fn ctype_do_widen(_this: *const CtypeW, c: u8) -> u16 {
    u16::from(c)
}

unsafe extern "win64" fn ctype_do_widen_range(
    _this: *const CtypeW,
    first: *const u8,
    last: *const u8,
    dest: *mut u16,
) -> *const u8 {
    let n = (last as usize).saturating_sub(first as usize);
    for i in 0..n {
        // SAFETY: the title's range and room for it.
        unsafe { dest.add(i).write(u16::from(first.add(i).read())) };
    }
    last
}

/// `do_narrow(c, dflt)`: Latin-1, `dflt` above it.
unsafe extern "win64" fn ctype_do_narrow(_this: *const CtypeW, c: u16, dflt: u8) -> u8 {
    u8::try_from(c).unwrap_or(dflt)
}

unsafe extern "win64" fn ctype_do_narrow_range(
    _this: *const CtypeW,
    first: *const u16,
    last: *const u16,
    dflt: u8,
    dest: *mut u8,
) -> *const u16 {
    // SAFETY: the title's range and room for it.
    unsafe {
        for (i, &c) in units(first, last).iter().enumerate() {
            dest.add(i).write(u8::try_from(c).unwrap_or(dflt));
        }
    }
    last
}

/// `ctype<wchar_t>::widen(char)`: the virtual `do_widen`.
pub extern "win64" fn ctype_w_widen(this: *const CtypeW, c: u8) -> u16 {
    // SAFETY: the title's facet.
    unsafe {
        let vt = &*(*this).facet.vftable.cast::<CtypeWVtable>();
        (vt.do_widen)(this, c)
    }
}

// ---------------------------------------------------------------------------
// `_Fiopen`.

/// `fiopen.cpp`'s valid combinations of open flags, and their `fopen`
/// modes.
const FIOPEN_MODES: [(i32, &str); 14] = [
    (IN, "r"),
    (OUT, "w"),
    (OUT | TRUNC, "w"),
    (OUT | APP, "a"),
    (IN | BINARY, "rb"),
    (OUT | BINARY, "wb"),
    (OUT | TRUNC | BINARY, "wb"),
    (OUT | APP | BINARY, "ab"),
    (IN | OUT, "r+"),
    (IN | OUT | TRUNC, "w+"),
    (IN | OUT | APP, "a+"),
    (IN | OUT | BINARY, "r+b"),
    (IN | OUT | TRUNC | BINARY, "w+b"),
    (IN | OUT | APP | BINARY, "a+b"),
];

/// `_Xfiopen`: the mode by the table (`_Nocreate` adds `in`, `app` adds
/// `out`; another combination is null); with `_Noreplace` and output, a
/// file that opens for reading is closed and null; opened with `open(mode,
/// prot)` (`_fsopen`); with `ate`, at the end (else closed, null).
fn fiopen(mode: i32, open: impl Fn(&str) -> *mut stdio::FILE) -> *mut stdio::FILE {
    let at_end = mode & ATE != 0;
    let no_replace = mode & NOREPLACE != 0;
    let mut mode = mode;
    if mode & NOCREATE != 0 {
        mode |= IN;
    }
    if mode & APP != 0 {
        mode |= OUT;
    }
    mode &= !(ATE | NOCREATE | NOREPLACE);
    let Some(&(_, fopen_mode)) = FIOPEN_MODES.iter().find(|&&(m, _)| m == mode) else {
        return ptr::null_mut();
    };
    if no_replace && mode & (OUT | APP) != 0 {
        let existing = open("r");
        if !existing.is_null() {
            stdio::fclose(existing);
            return ptr::null_mut();
        }
    }
    let fp = open(fopen_mode);
    if fp.is_null() {
        return fp;
    }
    if !at_end || stdio::fseek(fp, 0, 2) == 0 {
        return fp;
    }
    stdio::fclose(fp);
    ptr::null_mut()
}

/// `std::_Fiopen(const char*, openmode, prot)`.
pub extern "win64" fn fiopen_narrow(name: *const c_char, mode: i32, prot: i32) -> *mut stdio::FILE {
    fiopen(mode, |m| {
        let m: Vec<u8> = m.bytes().chain([0]).collect();
        stdio::_fsopen(name, m.as_ptr().cast(), prot)
    })
}

/// `std::_Fiopen(const wchar_t*, openmode, prot)`.
pub extern "win64" fn fiopen_wide(name: *const u16, mode: i32, prot: i32) -> *mut stdio::FILE {
    fiopen(mode, |m| {
        let m: Vec<u16> = m.encode_utf16().chain([0]).collect();
        stdio::_wfsopen(name, m.as_ptr(), prot)
    })
}

// ---------------------------------------------------------------------------
// The shims of the exports that may throw.

io_shim! {
    /// `basic_ios<char>::clear`.
    clear_c_shim => basic_ios_clear::<u8>
}
io_shim! {
    /// `basic_ios<char>::setstate`.
    setstate_c_shim => basic_ios_setstate::<u8>
}
io_shim! {
    /// `basic_ios<wchar_t>::setstate`.
    setstate_w_shim => basic_ios_setstate::<u16>
}
io_shim! {
    /// `basic_istream<char>::_Ipfx`.
    ipfx_shim => istream_ipfx
}
io_shim! {
    /// `basic_istream<char>::operator>>(int&)`.
    extract_int_shim => istream_extract_int
}
io_shim! {
    /// `basic_istream<char>::read`.
    read_shim => istream_read
}
io_shim! {
    /// `basic_istream<char>::seekg(pos_type)`.
    seekg_pos_shim => istream_seekg_pos
}
io_shim! {
    /// `basic_istream<char>::seekg(off_type, seekdir)`.
    seekg_off_shim => istream_seekg_off
}
io_shim! {
    /// `basic_istream<char>::tellg`.
    tellg_shim => istream_tellg
}
io_shim! {
    /// `basic_ostream<char>::flush`.
    flush_c_shim => ostream_flush::<u8>
}
io_shim! {
    /// `basic_ostream<wchar_t>::flush`.
    flush_w_shim => ostream_flush::<u16>
}
io_shim! {
    /// `basic_ostream<char>::write`.
    write_shim => ostream_write
}
io_shim! {
    /// `basic_ostream<char>::tellp`.
    tellp_shim => ostream_tellp
}
io_shim! {
    /// `basic_ostream<char>::operator<<(int)`.
    insert_int_shim => ostream_insert_int
}
io_shim! {
    /// `basic_ostream<char>::operator<<(unsigned int)`.
    insert_uint_shim => ostream_insert_uint
}
io_shim! {
    /// `basic_ostream<char>::operator<<(long)`.
    insert_long_shim => ostream_insert_long
}
io_shim! {
    /// `basic_ostream<char>::operator<<(float)`.
    insert_float_shim => ostream_insert_float
}
io_shim! {
    /// `basic_ostream<char>::operator<<(const void*)`.
    insert_ptr_shim => ostream_insert_ptr
}
io_shim! {
    /// `basic_ostream<char>::operator<<(unsigned __int64)`.
    insert_u64_shim => ostream_insert_u64
}

// ---------------------------------------------------------------------------
// The exports.

/// An export under its mangled name.
macro_rules! export {
    ($name:expr, $f:path) => {
        HleExport {
            name: $name,
            address: $f as *const () as usize,
        }
    };
}

/// A data export: the address of `$data`.
macro_rules! data {
    ($name:expr, $data:expr) => {
        HleExport {
            name: $name,
            address: (&raw const $data) as usize,
        }
    };
}

pub(crate) fn exports() -> Vec<HleExport> {
    vec![
        // ios_base.
        export!("??0ios_base@std@@IEAA@XZ", ios_base_ctor),
        export!("??1ios_base@std@@UEAA@XZ", ios_base_dtor),
        export!(
            "?_Ios_base_dtor@ios_base@std@@CAXPEAV12@@Z",
            ios_base_dtor_static
        ),
        export!("?good@ios_base@std@@QEBA_NXZ", ios_base_good),
        export!("?getloc@ios_base@std@@QEBA?AVlocale@2@XZ", ios_base_getloc),
        data!("??_7ios_base@std@@6B@", IOS_BASE_VFTABLE.slots),
        // basic_ios.
        export!(
            "??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ",
            basic_ios_ctor::<u8>
        ),
        export!(
            "??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ",
            basic_ios_dtor::<u8>
        ),
        export!(
            "??1?$basic_ios@_WU?$char_traits@_W@std@@@std@@UEAA@XZ",
            basic_ios_dtor::<u16>
        ),
        export!(
            "?init@?$basic_ios@DU?$char_traits@D@std@@@std@@IEAAXPEAV?$basic_streambuf@DU?$char_traits@D@std@@@2@_N@Z",
            basic_ios_init::<u8>
        ),
        export!(
            "?clear@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z",
            clear_c_shim
        ),
        export!(
            "?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z",
            setstate_c_shim
        ),
        export!(
            "?setstate@?$basic_ios@_WU?$char_traits@_W@std@@@std@@QEAAXH_N@Z",
            setstate_w_shim
        ),
        export!(
            "?imbue@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAA?AVlocale@2@AEBV32@@Z",
            basic_ios_imbue::<u8>
        ),
        data!(
            "??_7?$basic_ios@DU?$char_traits@D@std@@@std@@6B@",
            BASIC_IOS_C_VFTABLE.slots
        ),
        data!(
            "??_7?$basic_ios@_WU?$char_traits@_W@std@@@std@@6B@",
            BASIC_IOS_W_VFTABLE.slots
        ),
        // basic_streambuf.
        export!(
            "??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ",
            streambuf_ctor::<u8>
        ),
        export!(
            "??0?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAA@XZ",
            streambuf_ctor::<u16>
        ),
        export!(
            "??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ",
            streambuf_dtor::<u8>
        ),
        export!(
            "??1?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@UEAA@XZ",
            streambuf_dtor::<u16>
        ),
        export!(
            "?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ",
            streambuf_init::<u8>
        ),
        export!(
            "?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ",
            streambuf_lock::<u8>
        ),
        export!(
            "?_Lock@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@UEAAXXZ",
            streambuf_lock::<u16>
        ),
        export!(
            "?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ",
            streambuf_unlock::<u8>
        ),
        export!(
            "?_Unlock@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@UEAAXXZ",
            streambuf_unlock::<u16>
        ),
        export!(
            "?_Gninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ",
            streambuf_gninc::<u8>
        ),
        export!(
            "?_Pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ",
            streambuf_pninc::<u8>
        ),
        export!(
            "?_Pninc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAAPEA_WXZ",
            streambuf_pninc::<u16>
        ),
        export!(
            "?sbumpc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ",
            streambuf_sbumpc::<u8>
        ),
        export!(
            "?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z",
            streambuf_sputc::<u8>
        ),
        export!(
            "?sputc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEAAG_W@Z",
            streambuf_sputc::<u16>
        ),
        export!(
            "?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z",
            streambuf_xsgetn::<u8>
        ),
        export!(
            "?xsgetn@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAA_JPEA_W_J@Z",
            streambuf_xsgetn::<u16>
        ),
        export!(
            "?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z",
            streambuf_xsputn::<u8>
        ),
        export!(
            "?xsputn@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAA_JPEB_W_J@Z",
            streambuf_xsputn::<u16>
        ),
        export!(
            "?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ",
            streambuf_showmanyc::<u8>
        ),
        export!(
            "?showmanyc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAA_JXZ",
            streambuf_showmanyc::<u16>
        ),
        export!(
            "?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ",
            streambuf_uflow::<u8>
        ),
        export!(
            "?uflow@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAGXZ",
            streambuf_uflow::<u16>
        ),
        export!(
            "?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z",
            streambuf_setbuf::<u8>
        ),
        export!(
            "?setbuf@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAPEAV12@PEA_W_J@Z",
            streambuf_setbuf::<u16>
        ),
        export!(
            "?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ",
            streambuf_sync::<u8>
        ),
        export!(
            "?sync@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAHXZ",
            streambuf_sync::<u16>
        ),
        export!(
            "?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z",
            streambuf_imbue::<u8>
        ),
        export!(
            "?imbue@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAXAEBVlocale@2@@Z",
            streambuf_imbue::<u16>
        ),
        export!(
            "?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ",
            streambuf_getloc::<u8>
        ),
        // basic_istream<char>.
        export!(
            "??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z",
            istream_ctor
        ),
        export!(
            "??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ",
            istream_dtor
        ),
        export!(
            "?_Ipfx@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA_N_N@Z",
            ipfx_shim
        ),
        export!(
            "??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEAH@Z",
            extract_int_shim
        ),
        export!(
            "?read@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z",
            read_shim
        ),
        export!(
            "?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z",
            seekg_pos_shim
        ),
        export!(
            "?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@_JH@Z",
            seekg_off_shim
        ),
        export!(
            "?tellg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ",
            tellg_shim
        ),
        // basic_ostream.
        export!(
            "??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z",
            ostream_ctor::<u8>
        ),
        export!(
            "??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ",
            ostream_dtor::<u8>
        ),
        export!(
            "?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ",
            ostream_osfx::<u8>
        ),
        export!(
            "?_Osfx@?$basic_ostream@_WU?$char_traits@_W@std@@@std@@QEAAXXZ",
            ostream_osfx::<u16>
        ),
        export!(
            "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ",
            flush_c_shim
        ),
        export!(
            "?flush@?$basic_ostream@_WU?$char_traits@_W@std@@@std@@QEAAAEAV12@XZ",
            flush_w_shim
        ),
        export!(
            "?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z",
            write_shim
        ),
        export!(
            "?tellp@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ",
            tellp_shim
        ),
        export!(
            "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z",
            insert_int_shim
        ),
        export!(
            "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@I@Z",
            insert_uint_shim
        ),
        export!(
            "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@J@Z",
            insert_long_shim
        ),
        export!(
            "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@M@Z",
            insert_float_shim
        ),
        export!(
            "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@PEBX@Z",
            insert_ptr_shim
        ),
        export!(
            "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z",
            insert_u64_shim
        ),
        // basic_iostream.
        export!(
            "??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z",
            iostream_ctor::<u8>
        ),
        export!(
            "??0?$basic_iostream@_WU?$char_traits@_W@std@@@std@@QEAA@PEAV?$basic_streambuf@_WU?$char_traits@_W@std@@@1@@Z",
            iostream_ctor::<u16>
        ),
        export!(
            "??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ",
            iostream_dtor::<u8>
        ),
        export!(
            "??1?$basic_iostream@_WU?$char_traits@_W@std@@@std@@UEAA@XZ",
            iostream_dtor::<u16>
        ),
        // locale.
        export!("?classic@locale@std@@SAAEBV12@XZ", locale_classic),
        export!("?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z", locale_init),
        export!(
            "?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ",
            locale_getgloballocale
        ),
        export!(
            "?_New_Locimp@_Locimp@locale@std@@CAPEAV123@_N@Z",
            locimp_new
        ),
        export!(
            "?_Makeloc@_Locimp@locale@std@@CAPEAV123@AEBV_Locinfo@3@HPEAV123@PEBV23@@Z",
            locimp_makeloc
        ),
        export!("??Bid@locale@std@@QEAA_KXZ", locale_id),
        data!("?_Id_cnt@id@locale@std@@0HA", ID_CNT),
        export!("??0_Locinfo@std@@QEAA@HPEBD@Z", locinfo_ctor),
        export!("??1_Locinfo@std@@QEAA@XZ", locinfo_dtor),
        export!("??4?$_Yarn@D@std@@QEAAAEAV01@PEBD@Z", yarn_assign_export),
        // codecvt<char, char, mbstate_t>.
        export!(
            "?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z",
            codecvt_getcat
        ),
        export!(
            "?always_noconv@codecvt_base@std@@QEBA_NXZ",
            codecvt_always_noconv
        ),
        export!(
            "?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z",
            codecvt_in
        ),
        export!(
            "?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z",
            codecvt_out
        ),
        export!(
            "?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z",
            codecvt_unshift
        ),
        data!(
            "?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A",
            CODECVT_ID
        ),
        // ctype<wchar_t>.
        export!(
            "?_Getcat@?$ctype@_W@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z",
            ctype_w_getcat
        ),
        export!("?widen@?$ctype@_W@std@@QEBA_WD@Z", ctype_w_widen),
        data!("?id@?$ctype@_W@std@@2V0locale@2@A", CTYPE_W_ID),
        // _Fiopen.
        export!("?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z", fiopen_narrow),
        export!("?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z", fiopen_wide),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::ucrt::cxx::{HT_IS_CONST, HT_IS_REFERENCE};
    use crate::modules::ucrt::lowio::tests::{c, folder, shared, w};

    /// The tests here share the global locale's count.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn global_refs() -> u32 {
        // SAFETY: the global `_Locimp`.
        unsafe { (*locale_getgloballocale()).facet.refs }
    }

    /// A stream buffer of ours whose vftable the test replaces, with what
    /// its virtual functions saw.
    #[repr(C)]
    struct TestBuf {
        sb: Streambuf<u8>,
        out: Vec<u8>,
        syncs: u32,
        seeks: Vec<(i64, i32, i32)>,
    }

    fn this_of(this: *mut c_void) -> &'static mut TestBuf {
        // SAFETY: a `TestBuf`'s stream buffer, first in it.
        unsafe { &mut *this.cast::<TestBuf>() }
    }

    unsafe extern "win64" fn rec_overflow(this: *mut c_void, c: i32) -> i32 {
        this_of(this).out.push(c as u8);
        c
    }

    unsafe extern "win64" fn rec_xsputn(this: *mut c_void, s: *const u8, n: i64) -> i64 {
        // SAFETY: the stream's `n` bytes.
        let bytes = unsafe { std::slice::from_raw_parts(s, n as usize) };
        this_of(this).out.extend_from_slice(bytes);
        n
    }

    unsafe extern "win64" fn rec_sync(this: *mut c_void) -> i32 {
        this_of(this).syncs += 1;
        0
    }

    unsafe extern "win64" fn rec_seekoff(
        this: *mut c_void,
        out: *mut Fpos,
        off: i64,
        way: i32,
        which: i32,
    ) -> *mut Fpos {
        this_of(this).seeks.push((off, way, which));
        // SAFETY: the caller's room.
        unsafe { out.write(Fpos::at(7)) };
        out
    }

    /// A `TestBuf` made by our constructor, its vftable a copy of ours with
    /// the recording functions.
    fn test_buf() -> Box<TestBuf> {
        let mut tb = Box::new(TestBuf {
            // SAFETY: raw pointers and integers: zero is a value.
            sb: unsafe { std::mem::zeroed() },
            out: Vec::new(),
            syncs: 0,
            seeks: Vec::new(),
        });
        let this = (&raw mut tb.sb).cast::<c_void>();
        assert_eq!(streambuf_ctor::<u8>(this), this);
        let mut vt = STREAMBUF_C_VFTABLE.slots;
        vt.overflow = rec_overflow;
        vt.xsputn = rec_xsputn;
        vt.sync = rec_sync;
        vt.seekoff = rec_seekoff;
        tb.sb.vftable = ptr::from_ref(Box::leak(Box::new(vt))).cast();
        tb
    }

    fn sb_of(tb: &mut TestBuf) -> *mut c_void {
        (&raw mut tb.sb).cast()
    }

    /// Room for a complete stream.
    #[repr(C, align(16))]
    struct Room([u64; 16]);

    impl Room {
        fn new() -> Room {
            Room([0; 16])
        }

        fn at(&mut self) -> *mut c_void {
            self.0.as_mut_ptr().cast()
        }
    }

    /// Destroys a complete stream of ours through its `basic_ios` part's
    /// vftable (not freed).
    fn destroy_complete(this: *mut c_void) {
        // SAFETY: our complete stream.
        unsafe {
            let ios = ios_of::<u8>(this);
            let vt = (*ios).base.vftable.cast::<IosVtable>();
            assert_eq!(((*vt).dtor)(ios.cast(), 0), this);
        }
    }

    #[test]
    fn streambuf_puts_gets_and_overflows() {
        let _serial = serial();
        let mut room = Room::new();
        let this = room.at();
        streambuf_ctor::<u8>(this);
        let s = sbf::<u8>(this);
        // SAFETY: our stream buffer, and the test's buffers.
        unsafe {
            assert_eq!((*s).igfirst, &raw mut (*s).gfirst);
            assert_eq!((*s).ipcount, &raw mut (*s).pcount);
            assert!(!(*s).plocale.is_null());
            let mut put = [0u8; 3];
            *(*s).ipfirst = put.as_mut_ptr();
            *(*s).ipnext = put.as_mut_ptr();
            *(*s).ipcount = 3;
            for b in *b"abc" {
                assert_eq!(streambuf_sputc::<u8>(this, b), i32::from(b));
            }
            assert_eq!(&put, b"abc");
            assert_eq!(streambuf_sputc::<u8>(this, b'd'), -1, "base overflow");
            let mut get = *b"xyz";
            *(*s).igfirst = get.as_mut_ptr();
            *(*s).ignext = get.as_mut_ptr();
            *(*s).igcount = 3;
            assert_eq!(streambuf_sbumpc::<u8>(this), i32::from(b'x'));
            let mut two = [0u8; 4];
            assert_eq!(streambuf_xsgetn::<u8>(this, two.as_mut_ptr(), 4), 2);
            assert_eq!(&two[..2], b"yz");
            assert_eq!(streambuf_sbumpc::<u8>(this), -1, "base underflow");
            assert_eq!(streambuf_uflow::<u8>(this), -1);
            assert_eq!(streambuf_showmanyc::<u8>(this), 0);
            assert_eq!(streambuf_sync::<u8>(this), 0);
            assert_eq!(streambuf_setbuf::<u8>(this, ptr::null_mut(), 0), this);
            let mut pos = Fpos::default();
            (sb_vt::<u8>(this).seekoff)(this, &mut pos, 0, CUR, IN);
            assert_eq!(pos.offset(), -1);
            // `xsputn` with no room: `overflow` (eof) stops it.
            assert_eq!(streambuf_xsputn::<u8>(this, b"q".as_ptr(), 1), 0);
            let mut loc = Locale {
                ptr: ptr::null_mut(),
            };
            streambuf_getloc::<u8>(this, &mut loc);
            assert_eq!(loc.ptr, locale_getgloballocale());
            locale_destroy(&mut loc);
            streambuf_dtor::<u8>(this);
            assert!((*s).plocale.is_null());
        }
        // The wide one: `int_type` is `unsigned short`.
        let mut room = Room::new();
        let this = room.at();
        streambuf_ctor::<u16>(this);
        let s = sbf::<u16>(this);
        // SAFETY: as above.
        unsafe {
            let mut put = [0u16; 1];
            *(*s).ipnext = put.as_mut_ptr();
            *(*s).ipcount = 1;
            assert_eq!(streambuf_sputc::<u16>(this, 0x263A), 0x263A);
            assert_eq!(put, [0x263A]);
            assert_eq!(streambuf_sputc::<u16>(this, 0x41), 0xFFFF);
            assert_eq!(
                streambuf_pninc::<u16>(this),
                put.as_mut_ptr().wrapping_add(1)
            );
        }
        streambuf_dtor::<u16>(this);
    }

    #[test]
    fn ostreams_format_and_flush() {
        let _serial = serial();
        let mut tb = test_buf();
        let sb = sb_of(&mut tb);
        let mut room = Room::new();
        let os = room.at();
        let before = global_refs();
        assert_eq!(ostream_ctor::<u8>(os, 1, sb, 0), os);
        // SAFETY: the stream just made.
        let ios = unsafe { ios_of::<u8>(os) };
        assert_eq!(ios.cast::<c_void>(), os.wrapping_byte_add(OSTREAM_IOS));
        // SAFETY: as above.
        unsafe {
            assert_eq!((*ios).base.fmtfl, SKIPWS | DEC);
            assert_eq!((*ios).base.prec, 6);
            assert_eq!((*ios).strbuf, sb);
            assert_eq!((*ios).fill, b' ');
            assert_eq!(
                (*ios).base.vftable,
                (&raw const OSTREAM_VFTABLE.slots).cast()
            );
            assert_eq!(global_refs(), before + 1);

            (*ios).base.wide = 6;
            (*ios).fill = b'*';
            assert_eq!(ostream_insert_int(os, -42), os);
            assert_eq!(tb.out, b"***-42");
            assert_eq!((*ios).base.wide, 0, "width(0)");
            tb.out.clear();

            (*ios).base.fmtfl = SKIPWS | HEX | SHOWBASE | UPPERCASE;
            ostream_insert_int(os, 42);
            assert_eq!(tb.out, b"0X2A");
            tb.out.clear();
            (*ios).base.fmtfl |= INTERNAL;
            (*ios).base.wide = 8;
            (*ios).fill = b'0';
            ostream_insert_u64(os, 0xBEEF);
            assert_eq!(tb.out, b"0X00BEEF", "internal: after the prefix");
            tb.out.clear();
            (*ios).base.fmtfl = SKIPWS | DEC | LEFT | SHOWPOS;
            (*ios).base.wide = 5;
            (*ios).fill = b'.';
            ostream_insert_uint(os, 7);
            ostream_insert_long(os, 7);
            assert_eq!(tb.out, b"7....+7", "showpos is for signed only; width once");
            tb.out.clear();
            (*ios).base.fmtfl = SKIPWS | DEC;

            ostream_insert_float(os, 1.5);
            assert_eq!(tb.out, b"1.5");
            tb.out.clear();
            (*ios).base.fmtfl = SKIPWS | DEC | FIXED;
            (*ios).base.prec = 2;
            ostream_insert_float(os, 2.0);
            assert_eq!(tb.out, b"2.00");
            tb.out.clear();
            (*ios).base.fmtfl = SKIPWS | DEC | SCIENTIFIC | UPPERCASE;
            ostream_insert_float(os, 1500.0);
            assert_eq!(tb.out, b"1.50E+03");
            tb.out.clear();
            (*ios).base.fmtfl = SKIPWS | DEC;
            (*ios).base.prec = 6;

            ostream_insert_ptr(os, 0x1234_ABCD as *const c_void);
            assert_eq!(tb.out, b"000000001234ABCD");
            tb.out.clear();

            ostream_write(os, b"hello".as_ptr(), 5);
            assert_eq!(tb.out, b"hello");
            assert_eq!(ostream_flush::<u8>(os), os);
            assert_eq!(tb.syncs, 1);
            (*ios).base.fmtfl |= UNITBUF;
            ostream_osfx::<u8>(os);
            assert_eq!(tb.syncs, 2);
            ostream_insert_int(os, 1);
            assert_eq!(tb.syncs, 3, "the sentry's _Osfx");
            let mut pos = Fpos::default();
            assert_eq!(ostream_tellp(os, &mut pos), &raw mut pos);
            assert_eq!(pos.offset(), 7);
            assert_eq!(tb.seeks, [(0, CUR, OUT)]);
            assert_eq!((*ios).base.mystate, GOODBIT);
            assert!(!is_pending());

            // A failed write is `badbit`, and then nothing goes out.
            let mut vt = *sb_vt::<u8>(sb);
            vt.xsputn = streambuf_xsputn::<u8>;
            vt.overflow = streambuf_overflow::<u8>;
            tb.sb.vftable = ptr::from_ref(Box::leak(Box::new(vt))).cast();
            ostream_insert_int(os, 5);
            assert_eq!((*ios).base.mystate, BADBIT);
            ostream_write(os, b"x".as_ptr(), 1);
            assert_eq!((*ios).base.mystate, BADBIT);
        }
        destroy_complete(os);
        assert_eq!(global_refs(), before);
        streambuf_dtor::<u8>(sb);
    }

    #[test]
    fn istreams_extract_read_and_seek() {
        let _serial = serial();
        let mut tb = test_buf();
        let sb = sb_of(&mut tb);
        let mut text = *b" 123 x";
        // SAFETY: the test's stream buffer and its get area.
        unsafe {
            *tb.sb.igfirst = text.as_mut_ptr();
            *tb.sb.ignext = text.as_mut_ptr();
            *tb.sb.igcount = 6;
        }
        let mut room = Room::new();
        let is = room.at();
        assert_eq!(istream_ctor(is, 1, sb, 0), is);
        // SAFETY: the stream just made.
        unsafe {
            let ios = ios_of::<u8>(is);
            assert_eq!(ios.cast::<c_void>(), is.wrapping_byte_add(ISTREAM_IOS));
            let mut v = 0;
            istream_extract_int(is, &mut v);
            assert_eq!(v, 123);
            assert_eq!((*ios).base.mystate, GOODBIT);
            v = 9;
            istream_extract_int(is, &mut v);
            assert_eq!(v, 0);
            assert_eq!((*ios).base.mystate, FAILBIT);
            basic_ios_clear::<u8>(ios, GOODBIT, 0);
            let mut two = [0u8; 2];
            istream_read(is, two.as_mut_ptr(), 2);
            assert_eq!(two[0], b'x');
            assert_eq!(is.byte_add(CHCOUNT).cast::<i64>().read(), 1, "gcount");
            assert_eq!((*ios).base.mystate, EOFBIT | FAILBIT);
            basic_ios_clear::<u8>(ios, GOODBIT, 0);
            *tb.sb.ignext = text.as_mut_ptr();
            *tb.sb.igcount = 6;
            istream_read(is, two.as_mut_ptr(), 2);
            assert_eq!(&two, b" 1");
            assert_eq!(is.byte_add(CHCOUNT).cast::<i64>().read(), 2, "gcount");
            istream_seekg_off(is, 0, 0);
            assert_eq!(tb.seeks, [(0, 0, IN)]);
            assert_eq!((*ios).base.mystate, GOODBIT);
            let mut pos = Fpos::default();
            istream_tellg(is, &mut pos);
            assert_eq!(pos.offset(), 7);
            // The base `seekpos` fails.
            istream_seekg_pos(is, &Fpos::at(3));
            assert_eq!((*ios).base.mystate, FAILBIT);
            istream_tellg(is, &mut pos);
            assert_eq!(pos.offset(), -1);
            // Hex, a sign, overflow and eof.
            basic_ios_clear::<u8>(ios, GOODBIT, 0);
            let mut more = *b"-0x1f 99999999999";
            *tb.sb.ignext = more.as_mut_ptr();
            *tb.sb.igcount = more.len() as i32;
            (*ios).base.fmtfl = SKIPWS;
            istream_extract_int(is, &mut v);
            assert_eq!((v, (*ios).base.mystate), (-31, GOODBIT));
            (*ios).base.fmtfl = SKIPWS | DEC;
            istream_extract_int(is, &mut v);
            assert_eq!((v, (*ios).base.mystate), (i32::MAX, FAILBIT | EOFBIT));
            assert_eq!(istream_ipfx(is, 1), 0);
        }
        destroy_complete(is);
        streambuf_dtor::<u8>(sb);
    }

    #[test]
    fn iostreams_have_two_vbptrs() {
        let _serial = serial();
        let mut tb = test_buf();
        let sb = sb_of(&mut tb);
        let mut room = Room::new();
        let io = room.at();
        assert_eq!(iostream_ctor::<u8>(io, 1, sb), io);
        // SAFETY: the stream just made.
        unsafe {
            let ios = ios_of::<u8>(io);
            assert_eq!(ios.cast::<c_void>(), io.wrapping_byte_add(IOSTREAM_IOS));
            let os = io.byte_add(IOSTREAM_OSTREAM);
            assert_eq!(ios_of::<u8>(os), ios, "the ostream part's vbptr");
            assert_eq!((*ios).strbuf, sb);
            ostream_insert_int(os, 12);
            assert_eq!(tb.out, b"12");
            iostream_dtor::<u8>(io);
        }
        destroy_complete(io);
        streambuf_dtor::<u8>(sb);
        // The wide one.
        let mut room = Room::new();
        let io = room.at();
        iostream_ctor::<u16>(io, 1, ptr::null_mut());
        // SAFETY: as above.
        unsafe {
            let ios = ios_of::<u16>(io);
            assert_eq!((*ios).fill, u16::from(b' '));
            assert_eq!((*ios).base.mystate, BADBIT, "no buffer");
            ostream_osfx::<u16>(io.byte_add(IOSTREAM_OSTREAM));
            ostream_flush::<u16>(io.byte_add(IOSTREAM_OSTREAM));
            basic_ios_setstate::<u16>(ios, EOFBIT, 0);
            assert_eq!((*ios).base.mystate, BADBIT | EOFBIT);
        }
        destroy_complete(io);
    }

    #[test]
    fn basic_ios_clears_and_records_failures() {
        let _serial = serial();
        let mut room = Room::new();
        let ios = room.at().cast::<BasicIos<u8>>();
        basic_ios_ctor::<u8>(ios);
        // SAFETY: the object just made.
        unsafe {
            assert_eq!((*ios).base.vftable, u8::ios_vftable());
            assert!((*ios).base.ploc.is_null());
            let mut tb = test_buf();
            basic_ios_init::<u8>(ios, sb_of(&mut tb), 0);
            assert_eq!(ios_base_good(ios.cast()), 1);
            basic_ios_clear::<u8>(ios, FAILBIT, 0);
            assert_eq!(ios_base_good(ios.cast()), 0);
            assert!(!is_pending(), "no exception mask");
            basic_ios_setstate::<u8>(ios, EOFBIT | 0x40, 0);
            assert_eq!((*ios).base.mystate, FAILBIT | EOFBIT, "_Statmask");
            // Through the export's shim, which returns as the body does.
            let shim = std::mem::transmute::<
                *const (),
                extern "win64" fn(*mut BasicIos<u8>, i32, u8),
            >(clear_c_shim as *const ());
            shim(ios, GOODBIT, 0);
            assert_eq!((*ios).base.mystate, GOODBIT);
            // With the mask: a throw is recorded, by the first bit.
            (*ios).base.except = FAILBIT | BADBIT;
            basic_ios_clear::<u8>(ios, FAILBIT | EOFBIT, 0);
            assert_eq!(
                take_pending(),
                Some(Pending::Failure("ios_base::failbit set"))
            );
            basic_ios_setstate::<u8>(ios, BADBIT, 0);
            assert_eq!(
                take_pending(),
                Some(Pending::Failure("ios_base::badbit set"))
            );
            basic_ios_clear::<u8>(ios, BADBIT, 1);
            assert_eq!(take_pending(), Some(Pending::Reraise));
            (*ios).base.except = 0;
            // `imbue`: the old one out, the buffer's too.
            let classic = locale_classic();
            let mut old = Locale {
                ptr: ptr::null_mut(),
            };
            basic_ios_imbue::<u8>(ios, &mut old, classic);
            assert_eq!(old.ptr, (*classic).ptr);
            locale_destroy(&mut old);
            assert_eq!((*(*ios).base.ploc).ptr, (*classic).ptr);
            let mut loc = Locale {
                ptr: ptr::null_mut(),
            };
            ios_base_getloc(ios.cast(), &mut loc);
            assert_eq!(loc.ptr, (*classic).ptr);
            locale_destroy(&mut loc);
            basic_ios_dtor::<u8>(ios);
            assert!((*ios).base.ploc.is_null());
            streambuf_dtor::<u8>(sb_of(&mut tb));
        }
        // An `ios_base` alone, and a standard stream (left alone while open
        // twice).
        let base = room.at().cast::<IosBase>();
        assert_eq!(ios_base_ctor(base), base);
        // SAFETY: as above.
        unsafe {
            assert_eq!((*base).vftable, (&raw const IOS_BASE_VFTABLE.slots).cast());
            ios_base_dtor(base);
            basic_ios_init::<u8>(base.cast(), ptr::null_mut(), 1);
            assert_eq!((*base).mystate, BADBIT);
            let slot = (*base).stdstr;
            assert!(slot >= 1);
            add_std(base);
            assert_eq!((*base).stdstr, slot);
            ios_base_dtor_static(base);
            assert!(!(*base).ploc.is_null(), "still open once");
            ios_base_dtor_static(base);
            assert!((*base).ploc.is_null());
        }
    }

    #[test]
    fn failures_match_their_bases() {
        let (mut object, info) = msvcp::make_failure("ios_base::failbit set");
        let t = cxx::thrown_from(object.as_ptr(), info.cast());
        // SAFETY: our object and tables, alive here.
        unsafe {
            for name in [
                ".?AVfailure@ios_base@std@@",
                ".?AVsystem_error@std@@",
                ".?AV_System_error@std@@",
                ".?AVruntime_error@std@@",
                ".?AVexception@std@@",
            ] {
                assert!(
                    t.catchable_as(HT_IS_REFERENCE | HT_IS_CONST, Some(name.as_bytes()))
                        .is_some(),
                    "{name}"
                );
            }
            assert_eq!(t.size(), 40);
            let what = (*object.as_ptr().cast::<msvcp::StdException>()).data.what;
            assert_eq!(
                CStr::from_ptr(what).to_str(),
                Ok("ios_base::failbit set: iostream stream error")
            );
            let code = object
                .as_ptr()
                .byte_add(24)
                .cast::<msvcp::ErrorCode>()
                .read();
            assert_eq!(code.value, 1);
            assert_eq!(code.category, msvcp::iostream_category());
            t.destroy();
        }
    }

    #[test]
    fn locales_ids_and_facets() {
        let _serial = serial();
        let classic = locale_classic();
        let global = locale_getgloballocale();
        // SAFETY: our locale objects and facets.
        unsafe {
            assert_eq!((*classic).ptr, global);
            assert_eq!(CStr::from_ptr(yarn_c_str(&(*global).name).cast()), c"C");
            assert_eq!((*global).catmask, M_ALL);
            let before = global_refs();
            assert_eq!(locale_init(1), global);
            assert_eq!(global_refs(), before + 1);
            assert_eq!(locale_init(0), global);
            assert_eq!(global_refs(), before + 1);
            release(global.cast());
            assert_eq!(global_refs(), before);
            // The global one is never freed.
            for _ in 0..before + 3 {
                release(global.cast());
            }
            assert_eq!(global_refs(), 1);
            for _ in 1..before {
                incref(global.cast());
            }

            // A fresh `_Locimp`, made and named by `_Makeloc`, freed at 0.
            let imp = locimp_new(1);
            assert_eq!(((*imp).facet.refs, (*imp).xparent), (1, 1));
            assert_eq!(CStr::from_ptr(yarn_c_str(&(*imp).name).cast()), c"*");
            let mut info = std::mem::MaybeUninit::<Locinfo>::uninit();
            locinfo_ctor(info.as_mut_ptr(), M_ALL, c"C".as_ptr());
            let info = info.as_mut_ptr();
            assert_eq!(locimp_makeloc(info, 2, imp, classic), imp);
            assert_eq!((*imp).catmask, 2);
            assert_eq!(CStr::from_ptr(yarn_c_str(&(*imp).name).cast()), c"C");
            assert!(
                CStr::from_ptr(yarn_c_str(&(*info).days).cast())
                    .to_bytes()
                    .starts_with(b":Sun:Sunday")
            );
            assert_eq!(*yarn_c_str(&(*info).w_months).add(1), u16::from(b'J'));
            assert_eq!(CStr::from_ptr(yarn_c_str(&(*info).oldlocname).cast()), c"C");
            locinfo_dtor(info);
            assert!((*info).days.myptr.is_null());
            let mut info2 = std::mem::MaybeUninit::<Locinfo>::uninit();
            locinfo_ctor(info2.as_mut_ptr(), M_ALL, c"".as_ptr());
            assert_eq!(
                CStr::from_ptr(yarn_c_str(&(*info2.as_ptr()).newlocname).cast()),
                c"C"
            );
            locinfo_dtor(info2.as_mut_ptr());
            assert_eq!(locimp_decref(imp.cast()), imp.cast(), "the last reference");
            locimp_deleting_dtor(imp.cast(), 1);

            // `_Yarn<char>::operator=`.
            let mut yarn = Yarn::<u8> {
                myptr: ptr::null_mut(),
                nul: 0,
            };
            assert_eq!(
                yarn_assign_export(&mut yarn, c"abc".as_ptr()),
                &raw mut yarn
            );
            assert_eq!(CStr::from_ptr(yarn.myptr.cast()), c"abc");
            yarn_assign_export(&mut yarn, ptr::null());
            assert!(yarn.myptr.is_null());
            assert_eq!(*yarn_c_str(&yarn), 0);
        }

        // `locale::id`: numbered on first use, then stable.
        let mut a = 0usize;
        let mut b = 0usize;
        let n = locale_id(&mut a);
        assert_ne!(n, 0);
        assert_eq!(locale_id(&mut a), n);
        assert_eq!(locale_id(&mut b), n + 1);
        assert!(ID_CNT.load(Ordering::SeqCst) as usize > n);
        let codecvt_id = locale_id((&raw const CODECVT_ID).cast_mut().cast());
        assert_eq!(CODECVT_ID.load(Ordering::SeqCst), codecvt_id);

        // The facets.
        let mut f: *const Facet = ptr::null();
        assert_eq!(codecvt_getcat(&mut f, classic), X_CTYPE);
        assert!(!f.is_null());
        let first = f;
        assert_eq!(codecvt_getcat(&mut f, classic), X_CTYPE);
        assert_eq!(f, first, "kept when set");
        let cvt = f.cast::<Codecvt>();
        assert_eq!(codecvt_always_noconv(cvt), 1);
        let text = *b"ab";
        let mut room = [0u8; 2];
        let mut mid1 = ptr::null();
        let mut mid2 = ptr::null_mut();
        let mut state = Mbstatet::default();
        let r = text.as_ptr_range();
        let o = room.as_mut_ptr_range();
        assert_eq!(
            codecvt_in(
                cvt, &mut state, r.start, r.end, &mut mid1, o.start, o.end, &mut mid2
            ),
            NOCONV
        );
        assert_eq!((mid1, mid2), (r.start, o.start));
        assert_eq!(
            codecvt_out(
                cvt, &mut state, r.start, r.end, &mut mid1, o.start, o.end, &mut mid2
            ),
            NOCONV
        );
        assert_eq!(
            codecvt_unshift(cvt, &mut state, o.start, o.end, &mut mid2),
            NOCONV
        );
        // SAFETY: our facet.
        unsafe {
            let vt = cvt_vt(cvt);
            assert_eq!((vt.do_max_length)(cvt), 1);
            assert_eq!((vt.do_length)(cvt, &mut state, r.start, r.end, 5), 2);
            incref(f.cast_mut());
            release(f.cast_mut());
            release(f.cast_mut());
            assert_eq!((*f).refs, 1, "a singleton");
        }
        let mut wf: *const Facet = ptr::null();
        assert_eq!(ctype_w_getcat(&mut wf, classic), X_CTYPE);
        let ct = wf.cast::<CtypeW>();
        assert_eq!(ctype_w_widen(ct, b'a'), u16::from(b'a'));
        assert_eq!(ctype_w_widen(ct, 0xE9), 0xE9);
        // SAFETY: our facet.
        unsafe {
            let vt = &*(*ct).facet.vftable.cast::<CtypeWVtable>();
            assert_eq!((vt.do_is)(ct, 8, u16::from(b' ')), 1);
            assert_eq!((vt.do_is)(ct, 8, u16::from(b'x')), 0);
            assert_eq!((vt.do_toupper)(ct, u16::from(b'q')), u16::from(b'Q'));
            assert_eq!((vt.do_narrow)(ct, 0x263A, b'?'), b'?');
            let wide = w("a B");
            let span = wide[..3].as_ptr_range();
            assert_eq!(
                (vt.do_scan_is)(ct, 8, span.start, span.end),
                span.start.add(1)
            );
            let mut classes = [0i16; 3];
            (vt.do_is_range)(ct, span.start, span.end, classes.as_mut_ptr());
            assert_eq!(classes[1], 8 | 0x40);
        }
    }

    #[test]
    fn fiopen_follows_the_table() {
        let _shared = shared();
        let dir = folder("msvcp-io-fiopen");
        let path = c(&format!(r"{dir}\file.txt"));
        let name = path.as_ptr().cast::<c_char>();
        let open = |mode| fiopen_narrow(name, mode, 0x40);
        assert!(open(IN).is_null(), "not there yet");
        let fp = open(OUT | TRUNC);
        assert!(!fp.is_null());
        assert_eq!(stdio::fwrite(b"abc".as_ptr().cast(), 1, 3, fp), 3);
        assert_eq!(stdio::fclose(fp), 0);
        let fp = open(IN);
        assert!(!fp.is_null());
        assert_eq!(stdio::fclose(fp), 0);
        let fp = open(APP);
        assert!(!fp.is_null());
        assert_eq!(stdio::fclose(fp), 0);
        let fp = open(IN | OUT | ATE);
        assert!(!fp.is_null());
        assert_eq!(stdio::ftell(fp), 3, "at the end");
        assert_eq!(stdio::fclose(fp), 0);
        let fp = open(IN | BINARY);
        assert!(!fp.is_null());
        assert_eq!(stdio::fclose(fp), 0);
        assert!(open(APP | TRUNC).is_null(), "not a valid combination");
        assert!(open(TRUNC).is_null());
        assert!(open(OUT | NOREPLACE).is_null(), "it exists");
        let wide = w(&format!(r"{dir}\wide.txt"));
        let fp = fiopen_wide(wide.as_ptr(), OUT | BINARY, 0x40);
        assert!(!fp.is_null());
        assert_eq!(stdio::fclose(fp), 0);
        assert!(fiopen_wide(wide.as_ptr(), OUT | NOREPLACE, 0x40).is_null());
        let fresh = w(&format!(r"{dir}\fresh.txt"));
        let fp = fiopen_wide(fresh.as_ptr(), OUT | NOREPLACE, 0x40);
        assert!(!fp.is_null(), "a new file");
        assert_eq!(stdio::fclose(fp), 0);
    }

    #[test]
    fn every_export_is_listed() {
        assert_eq!(exports().len(), 93);
    }
}
