//! `crypt32.dll` off Windows: there is no certificate store here (the title
//! is offline), so stores open empty, finds find nothing and no chain can be
//! built; the string and binary conversions (`CryptStringToBinary`,
//! `CryptBinaryToString`: base64, with or without PEM lines, and hex) are
//! real.
#![allow(non_snake_case)]
// Title code calls these through its import table, passing pointers the real
// API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
// Windows' own type names, so that signatures read as its documentation.
#![allow(clippy::upper_case_acronyms, non_camel_case_types)]
// Windows' signatures, as they are.
#![allow(clippy::too_many_arguments)]

use std::ffi::c_void;

use super::win32::handles::set_last_error;
use crate::{HleExport, HleModule, hle_export};

type BOOL = i32;
type HCERTSTORE = *mut c_void;
type PCCERT_CONTEXT = *const c_void;

const TRUE: BOOL = 1;
const FALSE: BOOL = 0;

const ERROR_INVALID_DATA: u32 = 13;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_MORE_DATA: u32 = 234;
const CRYPT_E_NOT_FOUND: u32 = 0x8009_2004;
const CRYPT_E_ASN1_BADTAG: u32 = 0x8009_310B;

const CRYPT_STRING_BASE64HEADER: u32 = 0;
const CRYPT_STRING_BASE64: u32 = 1;
const CRYPT_STRING_BINARY: u32 = 2;
const CRYPT_STRING_BASE64REQUESTHEADER: u32 = 3;
const CRYPT_STRING_HEX: u32 = 4;
const CRYPT_STRING_BASE64_ANY: u32 = 6;
const CRYPT_STRING_ANY: u32 = 7;
const CRYPT_STRING_HEX_ANY: u32 = 8;
const CRYPT_STRING_BASE64X509CRLHEADER: u32 = 9;
const CRYPT_STRING_HEXRAW: u32 = 12;
const CRYPT_STRING_NOCRLF: u32 = 0x4000_0000;
const CRYPT_STRING_NOCR: u32 = 0x8000_0000;
/// The format; the bits above are options (`CRYPT_STRING_STRICT` and the
/// line ends).
const FORMAT_MASK: u32 = 0xFFFF;

/// Characters on a base64 line.
const LINE: usize = 64;

/// A certificate store: none holds anything here.
struct Store {
    _certificates: usize,
}

fn fail<T>(error: u32, value: T) -> T {
    set_last_error(error);
    value
}

fn new_store() -> HCERTSTORE {
    Box::into_raw(Box::new(Store { _certificates: 0 })).cast()
}

// Stores.

/// An empty store, for any provider: the caller goes on to find nothing.
pub extern "win64" fn CertOpenStore(
    _provider: *const i8,
    _encoding: u32,
    _prov_handle: usize,
    _flags: u32,
    _para: *const c_void,
) -> HCERTSTORE {
    new_store()
}

/// See [`CertOpenStore`].
pub extern "win64" fn CertOpenSystemStoreW(_prov: usize, _name: *const u16) -> HCERTSTORE {
    new_store()
}

/// See [`CertOpenStore`].
pub extern "win64" fn CertOpenSystemStoreA(_prov: usize, _name: *const i8) -> HCERTSTORE {
    new_store()
}

/// Frees a store of [`CertOpenStore`].
pub extern "win64" fn CertCloseStore(store: HCERTSTORE, _flags: u32) -> BOOL {
    if store.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: a store of ours (`new_store`), closed once.
    drop(unsafe { Box::from_raw(store.cast::<Store>()) });
    TRUE
}

/// No certificate is in any store.
pub extern "win64" fn CertEnumCertificatesInStore(
    _store: HCERTSTORE,
    _prev: PCCERT_CONTEXT,
) -> PCCERT_CONTEXT {
    std::ptr::null()
}

/// See [`CertEnumCertificatesInStore`].
pub extern "win64" fn CertFindCertificateInStore(
    _store: HCERTSTORE,
    _encoding: u32,
    _flags: u32,
    _find_type: u32,
    _find_para: *const c_void,
    _prev: PCCERT_CONTEXT,
) -> PCCERT_CONTEXT {
    fail(CRYPT_E_NOT_FOUND, std::ptr::null())
}

/// See [`CertEnumCertificatesInStore`].
pub extern "win64" fn CertFindChainInStore(
    _store: HCERTSTORE,
    _encoding: u32,
    _flags: u32,
    _find_type: u32,
    _find_para: *const c_void,
    _prev: *const c_void,
) -> *const c_void {
    fail(CRYPT_E_NOT_FOUND, std::ptr::null())
}

/// Stores keep nothing.
pub extern "win64" fn CertAddCertificateContextToStore(
    _store: HCERTSTORE,
    _ctx: PCCERT_CONTEXT,
    _disposition: u32,
    _out: *mut PCCERT_CONTEXT,
) -> BOOL {
    fail(ERROR_NOT_SUPPORTED, FALSE)
}

/// See [`CertAddCertificateContextToStore`].
pub extern "win64" fn CertAddEncodedCertificateToStore(
    _store: HCERTSTORE,
    _encoding: u32,
    _encoded: *const u8,
    _len: u32,
    _disposition: u32,
    _out: *mut PCCERT_CONTEXT,
) -> BOOL {
    fail(ERROR_NOT_SUPPORTED, FALSE)
}

// Contexts and chains.

pub extern "win64" fn CertFreeCertificateContext(_ctx: PCCERT_CONTEXT) -> BOOL {
    TRUE
}

pub extern "win64" fn CertDuplicateCertificateContext(ctx: PCCERT_CONTEXT) -> PCCERT_CONTEXT {
    ctx
}

/// No certificate is decoded here.
pub extern "win64" fn CertCreateCertificateContext(
    _encoding: u32,
    _encoded: *const u8,
    _len: u32,
) -> PCCERT_CONTEXT {
    fail(CRYPT_E_ASN1_BADTAG, std::ptr::null())
}

/// No chain can be built: no store holds an issuer.
pub extern "win64" fn CertGetCertificateChain(
    _engine: *mut c_void,
    _cert: PCCERT_CONTEXT,
    _time: *const c_void,
    _additional_store: HCERTSTORE,
    _para: *const c_void,
    _flags: u32,
    _reserved: *mut c_void,
    _out: *mut *const c_void,
) -> BOOL {
    fail(CRYPT_E_NOT_FOUND, FALSE)
}

pub extern "win64" fn CertFreeCertificateChain(_chain: *const c_void) {}

/// See [`CertGetCertificateChain`].
pub extern "win64" fn CertVerifyCertificateChainPolicy(
    _policy: *const i8,
    _chain: *const c_void,
    _para: *const c_void,
    _status: *mut c_void,
) -> BOOL {
    fail(ERROR_NOT_SUPPORTED, FALSE)
}

/// An empty name (the NUL alone): 1.
fn empty_name(out: *mut u16, size: u32) -> u32 {
    if !out.is_null() && size >= 1 {
        // SAFETY: checked non-null; the title's buffer of `size` units.
        unsafe { out.write(0) };
    }
    1
}

/// See [`empty_name`].
pub extern "win64" fn CertGetNameStringW(
    _ctx: PCCERT_CONTEXT,
    _kind: u32,
    _flags: u32,
    _type_para: *const c_void,
    name: *mut u16,
    size: u32,
) -> u32 {
    empty_name(name, size)
}

/// See [`empty_name`].
pub extern "win64" fn CertNameToStrW(
    _encoding: u32,
    _name: *const c_void,
    _kind: u32,
    out: *mut u16,
    size: u32,
) -> u32 {
    empty_name(out, size)
}

/// Nothing is decoded here.
pub extern "win64" fn CryptQueryObject(
    _object_type: u32,
    _object: *const c_void,
    _expected_content: u32,
    _expected_format: u32,
    _flags: u32,
    _encoding: *mut u32,
    _content_type: *mut u32,
    _format_type: *mut u32,
    _store: *mut HCERTSTORE,
    _msg: *mut *mut c_void,
    _context: *mut *const c_void,
) -> BOOL {
    fail(ERROR_NOT_SUPPORTED, FALSE)
}

/// See [`CryptQueryObject`].
pub extern "win64" fn CryptDecodeObjectEx(
    _encoding: u32,
    _struct_type: *const i8,
    _encoded: *const u8,
    _len: u32,
    _flags: u32,
    _para: *const c_void,
    _out: *mut c_void,
    _size: *mut u32,
) -> BOOL {
    fail(ERROR_NOT_SUPPORTED, FALSE)
}

/// See [`CryptQueryObject`].
pub extern "win64" fn PFXImportCertStore(
    _pfx: *const c_void,
    _password: *const u16,
    _flags: u32,
) -> HCERTSTORE {
    fail(ERROR_NOT_SUPPORTED, std::ptr::null_mut())
}

/// In-process protection: the data stays as it is.
pub extern "win64" fn CryptProtectMemory(_data: *mut c_void, _size: u32, _flags: u32) -> BOOL {
    TRUE
}

/// See [`CryptProtectMemory`].
pub extern "win64" fn CryptUnprotectMemory(_data: *mut c_void, _size: u32, _flags: u32) -> BOOL {
    TRUE
}

// Strings and binary.

/// The value of a base64 character.
fn sextet(unit: u16) -> Option<u8> {
    Some(match u8::try_from(unit).ok()? {
        c @ b'A'..=b'Z' => c - b'A',
        c @ b'a'..=b'z' => c - b'a' + 26,
        c @ b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

fn is_space(unit: u16) -> bool {
    matches!(unit, 0x20 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D)
}

/// Base64, whitespace ignored, padding optional.
fn base64_decode(text: &[u16]) -> Option<Vec<u8>> {
    let mut bits = Vec::with_capacity(text.len());
    let mut padded = false;
    for &unit in text.iter().filter(|&&u| !is_space(u)) {
        if unit == u16::from(b'=') {
            padded = true;
            continue;
        }
        if padded {
            return None;
        }
        bits.push(sextet(unit)?);
    }
    if bits.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bits.len() * 3 / 4);
    for group in bits.chunks(4) {
        let mut word = 0u32;
        for (i, &b) in group.iter().enumerate() {
            word |= u32::from(b) << (18 - 6 * i);
        }
        let bytes = word.to_be_bytes();
        out.extend_from_slice(&bytes[1..group.len()]);
    }
    Some(out)
}

/// Hex digits in pairs, whitespace skipped.
fn hex_decode(text: &[u16]) -> Option<Vec<u8>> {
    let digits = text
        .iter()
        .filter(|&&u| !is_space(u))
        .map(|&u| char::from_u32(u32::from(u))?.to_digit(16))
        .collect::<Option<Vec<u32>>>()?;
    if digits.len() % 2 != 0 {
        return None;
    }
    Some(digits.chunks(2).map(|p| (p[0] * 16 + p[1]) as u8).collect())
}

fn find(text: &[u16], what: &str, from: usize) -> Option<usize> {
    let what: Vec<u16> = what.encode_utf16().collect();
    (from..text.len().saturating_sub(what.len() - 1)).find(|&i| text[i..].starts_with(&what))
}

/// Base64 between a `-----BEGIN ...-----` line and its `-----END ...-----`;
/// the characters skipped to reach the data.
fn base64_header_decode(text: &[u16]) -> Option<(Vec<u8>, u32)> {
    let begin = find(text, "-----BEGIN", 0)?;
    let close = find(text, "-----", begin + 10)? + 5;
    let mut start = close;
    while start < text.len() && (text[start] == 0x0D || text[start] == 0x0A) {
        start += 1;
    }
    let end = find(text, "-----END", start)?;
    Some((base64_decode(&text[start..end])?, start as u32))
}

/// The bytes of `text` in format `flags`, the characters skipped and the
/// format that matched; `bytes` is the string as it is (for
/// `CRYPT_STRING_BINARY`).
fn decode(text: &[u16], bytes: &[u8], flags: u32) -> Option<(Vec<u8>, u32, u32)> {
    let plain = |data: Option<Vec<u8>>, flag| data.map(|d| (d, 0, flag));
    match flags & FORMAT_MASK {
        f @ (CRYPT_STRING_BASE64HEADER
        | CRYPT_STRING_BASE64REQUESTHEADER
        | CRYPT_STRING_BASE64X509CRLHEADER) => {
            base64_header_decode(text).map(|(d, skip)| (d, skip, f))
        }
        CRYPT_STRING_BASE64 => plain(base64_decode(text), CRYPT_STRING_BASE64),
        CRYPT_STRING_BINARY => Some((bytes.to_vec(), 0, CRYPT_STRING_BINARY)),
        f @ (CRYPT_STRING_HEX | CRYPT_STRING_HEXRAW) => plain(hex_decode(text), f),
        CRYPT_STRING_HEX_ANY => plain(hex_decode(text), CRYPT_STRING_HEX),
        CRYPT_STRING_BASE64_ANY => decode(text, bytes, CRYPT_STRING_BASE64HEADER)
            .or_else(|| decode(text, bytes, CRYPT_STRING_BASE64)),
        CRYPT_STRING_ANY => decode(text, bytes, CRYPT_STRING_BASE64_ANY)
            .or_else(|| decode(text, bytes, CRYPT_STRING_BINARY)),
        _ => None,
    }
}

/// The shared half of `CryptStringToBinary`: the size protocol.
fn string_to_binary(
    text: &[u16],
    bytes: &[u8],
    flags: u32,
    binary: *mut u8,
    size: *mut u32,
    skip: *mut u32,
    out_flags: *mut u32,
) -> BOOL {
    if size.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let Some((data, skipped, matched)) = decode(text, bytes, flags) else {
        return fail(ERROR_INVALID_DATA, FALSE);
    };
    // SAFETY: checked non-null, or tested before each write; the title's
    // outputs, and `binary` holds `*size` bytes.
    unsafe {
        if !skip.is_null() {
            skip.write(skipped);
        }
        if !out_flags.is_null() {
            out_flags.write(matched);
        }
        let room = size.read() as usize;
        size.write(data.len() as u32);
        if binary.is_null() {
            return TRUE;
        }
        if room < data.len() {
            return fail(ERROR_MORE_DATA, FALSE);
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), binary, data.len());
    }
    TRUE
}

/// `len` units of `text`, or up to its NUL for 0.
///
/// # Safety
/// `text` is the title's string, of `len` units or NUL-terminated.
unsafe fn units<'a, T: Copy + Default + PartialEq>(text: *const T, len: u32) -> &'a [T] {
    // SAFETY: the caller's string.
    unsafe {
        let len = match len {
            0 => (0..).take_while(|&i| *text.add(i) != T::default()).count(),
            n => n as usize,
        };
        std::slice::from_raw_parts(text, len)
    }
}

/// The bytes of a base64 (with or without `-----BEGIN` lines) or hex
/// string, by the size protocol: a null `binary` asks for the size.
pub extern "win64" fn CryptStringToBinaryW(
    string: *const u16,
    len: u32,
    flags: u32,
    binary: *mut u8,
    size: *mut u32,
    skip: *mut u32,
    out_flags: *mut u32,
) -> BOOL {
    if string.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the title's string.
    let text = unsafe { units(string, len) };
    let bytes: Vec<u8> = text.iter().flat_map(|u| u.to_le_bytes()).collect();
    string_to_binary(text, &bytes, flags, binary, size, skip, out_flags)
}

/// See [`CryptStringToBinaryW`].
pub extern "win64" fn CryptStringToBinaryA(
    string: *const u8,
    len: u32,
    flags: u32,
    binary: *mut u8,
    size: *mut u32,
    skip: *mut u32,
    out_flags: *mut u32,
) -> BOOL {
    if string.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the title's string.
    let bytes = unsafe { units(string, len) };
    let text: Vec<u16> = bytes.iter().map(|&b| u16::from(b)).collect();
    string_to_binary(&text, bytes, flags, binary, size, skip, out_flags)
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for group in data.chunks(3) {
        let mut word = [0u8; 4];
        word[1..=group.len()].copy_from_slice(group);
        let word = u32::from_be_bytes(word);
        for i in 0..4 {
            if i <= group.len() {
                out.push(BASE64[((word >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The text of `data` in format `flags`; `None` for a format not written.
fn encode(data: &[u8], flags: u32) -> Option<String> {
    let eol = if flags & CRYPT_STRING_NOCR != 0 {
        "\n"
    } else {
        "\r\n"
    };
    let lines = |text: String| {
        if flags & CRYPT_STRING_NOCRLF != 0 {
            return text;
        }
        let mut out = String::with_capacity(text.len() + text.len() / LINE * 2 + 2);
        for line in text.as_bytes().chunks(LINE) {
            out.push_str(std::str::from_utf8(line).unwrap_or_default());
            out.push_str(eol);
        }
        out
    };
    Some(match flags & FORMAT_MASK {
        CRYPT_STRING_BASE64 => lines(base64_encode(data)),
        CRYPT_STRING_HEXRAW => data.iter().map(|b| format!("{b:02x}")).collect(),
        CRYPT_STRING_BASE64HEADER => {
            let mut body = lines(base64_encode(data));
            if !body.ends_with('\n') {
                body.push_str(eol);
            }
            format!("-----BEGIN CERTIFICATE-----{eol}{body}-----END CERTIFICATE-----{eol}")
        }
        _ => return None,
    })
}

/// The shared half of `CryptBinaryToString`: the size protocol, in units
/// with the NUL; on success `*size` is the units written without it.
fn binary_to_string<T: Copy + Default>(
    binary: *const u8,
    len: u32,
    flags: u32,
    string: *mut T,
    size: *mut u32,
    unit: impl Fn(char) -> T,
) -> BOOL {
    if size.is_null() || (binary.is_null() && len != 0) {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let data = match len {
        0 => &[][..],
        // SAFETY: checked non-null; the title's `len` bytes.
        n => unsafe { std::slice::from_raw_parts(binary, n as usize) },
    };
    let Some(text) = encode(data, flags) else {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    };
    let needed = text.len() + 1;
    // SAFETY: checked non-null, or tested before the writes; the title's
    // outputs, and `string` holds `*size` units.
    unsafe {
        if string.is_null() {
            size.write(needed as u32);
            return TRUE;
        }
        if (size.read() as usize) < needed {
            size.write(needed as u32);
            return fail(ERROR_MORE_DATA, FALSE);
        }
        for (i, c) in text.chars().chain(Some('\0')).enumerate() {
            string.add(i).write(unit(c));
        }
        size.write(text.len() as u32);
    }
    TRUE
}

/// Base64 (lines of 64 characters, as Windows writes them, `\r\n` unless `CRYPT_STRING_NOCRLF`,
/// `\n` with `CRYPT_STRING_NOCR`), with certificate lines, or raw hex.
pub extern "win64" fn CryptBinaryToStringW(
    binary: *const u8,
    len: u32,
    flags: u32,
    string: *mut u16,
    size: *mut u32,
) -> BOOL {
    binary_to_string(binary, len, flags, string, size, |c| c as u16)
}

/// See [`CryptBinaryToStringW`].
pub extern "win64" fn CryptBinaryToStringA(
    binary: *const u8,
    len: u32,
    flags: u32,
    string: *mut u8,
    size: *mut u32,
) -> BOOL {
    binary_to_string(binary, len, flags, string, size, |c| c as u8)
}

fn exports() -> Vec<HleExport> {
    vec![
        hle_export!(CertOpenStore),
        hle_export!(CertOpenSystemStoreW),
        hle_export!(CertOpenSystemStoreA),
        hle_export!(CertCloseStore),
        hle_export!(CertEnumCertificatesInStore),
        hle_export!(CertFindCertificateInStore),
        hle_export!(CertFindChainInStore),
        hle_export!(CertAddCertificateContextToStore),
        hle_export!(CertAddEncodedCertificateToStore),
        hle_export!(CertFreeCertificateContext),
        hle_export!(CertDuplicateCertificateContext),
        hle_export!(CertCreateCertificateContext),
        hle_export!(CertGetCertificateChain),
        hle_export!(CertFreeCertificateChain),
        hle_export!(CertVerifyCertificateChainPolicy),
        hle_export!(CertGetNameStringW),
        hle_export!(CertNameToStrW),
        hle_export!(CryptQueryObject),
        hle_export!(CryptDecodeObjectEx),
        hle_export!(PFXImportCertStore),
        hle_export!(CryptProtectMemory),
        hle_export!(CryptUnprotectMemory),
        hle_export!(CryptStringToBinaryW),
        hle_export!(CryptStringToBinaryA),
        hle_export!(CryptBinaryToStringW),
        hle_export!(CryptBinaryToStringA),
    ]
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "crypt32",
        dlls: &["crypt32.dll"],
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

    fn bytes(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 37 + 11 + i / 7) as u8).collect()
    }

    fn to_string(data: &[u8], flags: u32) -> Vec<u16> {
        let mut size = 0;
        let len = data.len() as u32;
        assert_eq!(
            CryptBinaryToStringW(data.as_ptr(), len, flags, null(), &mut size),
            TRUE
        );
        let mut text = vec![0xFFFFu16; size as usize];
        let needed = size;
        assert_eq!(
            CryptBinaryToStringW(data.as_ptr(), len, flags, text.as_mut_ptr(), &mut size),
            TRUE
        );
        assert_eq!(size + 1, needed);
        assert_eq!(text.pop(), Some(0));
        text
    }

    fn to_binary(text: &[u16], flags: u32) -> (Vec<u8>, u32, u32) {
        let (mut size, mut skip, mut matched) = (0, 0, 0);
        let len = text.len() as u32;
        let ok = CryptStringToBinaryW(
            text.as_ptr(),
            len,
            flags,
            null(),
            &mut size,
            &mut skip,
            &mut matched,
        );
        assert_eq!(ok, TRUE, "flags {flags}");
        let mut data = vec![0u8; size as usize];
        let ok = CryptStringToBinaryW(
            text.as_ptr(),
            len,
            flags,
            data.as_mut_ptr(),
            &mut size,
            &mut skip,
            &mut matched,
        );
        assert_eq!(ok, TRUE, "flags {flags}");
        assert_eq!(size as usize, data.len());
        (data, skip, matched)
    }

    #[test]
    fn base64_round_trips() {
        victory_loader::teb::attach_current_thread();
        for n in 1..=100 {
            let data = bytes(n);
            let plain = to_string(&data, CRYPT_STRING_BASE64);
            assert_eq!(to_binary(&plain, CRYPT_STRING_BASE64).0, data, "{n}");
            assert_eq!(
                to_binary(&plain, CRYPT_STRING_ANY),
                (data.clone(), 0, CRYPT_STRING_BASE64)
            );
            let pem = to_string(&data, CRYPT_STRING_BASE64HEADER);
            let (back, skip, matched) = to_binary(&pem, CRYPT_STRING_BASE64HEADER);
            assert_eq!(back, data, "{n}");
            assert_eq!(skip as usize, "-----BEGIN CERTIFICATE-----\r\n".len());
            assert_eq!(matched, CRYPT_STRING_BASE64HEADER);
            let any = to_binary(&pem, CRYPT_STRING_ANY);
            assert_eq!(any, (data, skip, CRYPT_STRING_BASE64HEADER));
        }
        // Lines of 64, each ended; none with `CRYPT_STRING_NOCRLF`.
        let text = String::from_utf16(&to_string(&bytes(60), CRYPT_STRING_BASE64)).unwrap();
        let lines: Vec<&str> = text.split_terminator("\r\n").collect();
        assert_eq!(lines.iter().map(|l| l.len()).collect::<Vec<_>>(), [64, 16]);
        let flat = to_string(&bytes(60), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF);
        assert_eq!(flat.len(), 80);
        let lf = to_string(&bytes(3), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCR);
        assert_eq!(String::from_utf16(&lf).unwrap(), "CzBV\n");
        // Missing padding is accepted; whitespace ignored.
        let short: Vec<u16> = "Cz BV\r\nhg".encode_utf16().collect();
        assert_eq!(
            to_binary(&short, CRYPT_STRING_BASE64).0,
            [0x0B, 0x30, 0x55, 0x86]
        );
        // Anything else as is.
        let raw: Vec<u16> = "*".encode_utf16().collect();
        assert_eq!(to_binary(&raw, CRYPT_STRING_ANY), (vec![b'*', 0], 0, 2));
    }

    #[test]
    fn sizes_follow_the_protocol() {
        victory_loader::teb::attach_current_thread();
        let data = bytes(10);
        let mut size = 3;
        let mut text = [0u16; 3];
        let flags = CRYPT_STRING_HEXRAW;
        assert_eq!(
            CryptBinaryToStringW(data.as_ptr(), 10, flags, text.as_mut_ptr(), &mut size),
            FALSE
        );
        assert_eq!((last_error(), size), (ERROR_MORE_DATA, 21));
        let hex: Vec<u16> = "0b 30 55".encode_utf16().chain(Some(0)).collect();
        let (mut out, mut size) = ([0u8; 2], 2);
        let ok = CryptStringToBinaryW(
            hex.as_ptr(),
            0,
            4,
            out.as_mut_ptr(),
            &mut size,
            null(),
            null(),
        );
        assert_eq!((ok, last_error(), size), (FALSE, ERROR_MORE_DATA, 3));
        let mut size = 0;
        let ok = CryptStringToBinaryW(hex.as_ptr(), 0, 4, null(), &mut size, null(), null());
        assert_eq!((ok, size), (TRUE, 3));
        let bad: Vec<u16> = "Cz*V".encode_utf16().collect();
        let ok = CryptStringToBinaryW(bad.as_ptr(), 4, 1, null(), &mut size, null(), null());
        assert_eq!((ok, last_error()), (FALSE, ERROR_INVALID_DATA));
        // The narrow forms agree.
        let mut out = [0u8; 4];
        let mut size = 4;
        let ok = CryptStringToBinaryA(
            b"CzBV".as_ptr(),
            4,
            1,
            out.as_mut_ptr(),
            &mut size,
            null(),
            null(),
        );
        assert_eq!((ok, size, &out[..3]), (TRUE, 3, &[0x0B, 0x30, 0x55][..]));
        let mut text = [0u8; 8];
        let mut size = 8;
        let ok = CryptBinaryToStringA(out.as_ptr(), 3, 12, text.as_mut_ptr(), &mut size);
        assert_eq!((ok, size, &text[..7]), (TRUE, 6, &b"0b3055\0"[..]));
    }

    #[test]
    fn hex_goes_both_ways() {
        victory_loader::teb::attach_current_thread();
        let data = bytes(33);
        let text = to_string(&data, CRYPT_STRING_HEXRAW);
        assert_eq!(text.len(), 66);
        assert!(
            !text.iter().any(|u| (0x41..=0x46).contains(u)),
            "lower-case"
        );
        assert_eq!(to_binary(&text, CRYPT_STRING_HEXRAW), (data.clone(), 0, 12));
        assert_eq!(to_binary(&text, CRYPT_STRING_HEX_ANY), (data, 0, 4));
    }

    #[test]
    fn stores_open_empty_and_close() {
        victory_loader::teb::attach_current_thread();
        let name: Vec<u16> = "ROOT".encode_utf16().chain(Some(0)).collect();
        let store = CertOpenSystemStoreW(0, name.as_ptr());
        assert!(!store.is_null());
        assert!(CertEnumCertificatesInStore(store, none()).is_null());
        assert!(CertFindCertificateInStore(store, 1, 0, 0, none(), none()).is_null());
        assert_eq!(last_error(), CRYPT_E_NOT_FOUND);
        assert!(CertFindChainInStore(store, 1, 0, 1, none(), none()).is_null());
        assert_eq!(last_error(), CRYPT_E_NOT_FOUND);
        assert_eq!(CertCloseStore(store, 0), TRUE);
        assert_eq!(CertCloseStore(std::ptr::null_mut(), 0), FALSE);
        assert_eq!(last_error(), ERROR_INVALID_PARAMETER);
        let other = CertOpenStore(none(), 0, 0, 0, none());
        assert_eq!(CertCloseStore(other, 0), TRUE);
        let mut name = [7u16; 2];
        assert_eq!(
            CertGetNameStringW(none(), 4, 0, none(), name.as_mut_ptr(), 2),
            1
        );
        assert_eq!(name[0], 0);
    }

    #[test]
    fn every_export_is_listed() {
        assert_eq!(exports().len(), 26);
    }
}
