//! A console without a network cable: the title reaches loopback only.
//!
//! Every way out of Winsock and WinHTTP a title can import or look up by
//! name is vetted here; the rest of both DLLs is the host's own.
//!
//! * Connects (also by name, by list, `ConnectEx` from `WSAIoctl`) and
//!   datagram sends to anything but 127.0.0.0/8 and ::1 fail with
//!   `WSAENETUNREACH`.
//! * Forward lookups other than `localhost` and IP literals fail with
//!   `WSAHOST_NOT_FOUND`; reverse lookups of other addresses come back
//!   numeric, or fail if a name is required, as with no network.
//! * `WinHttpConnect` to a host that is not loopback fails with
//!   `ERROR_WINHTTP_CANNOT_CONNECT`, so no request (or WebSocket) handle can
//!   exist for one. Proxies are off and proxy auto-detection (WPAD, PAC
//!   downloads) fails with `ERROR_WINHTTP_AUTODETECTION_FAILED`.
//! * A bind to all interfaces is narrowed to loopback, so nothing on the
//!   network can connect in.
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]
#![allow(clippy::too_many_arguments)]
// Off Windows the last error is ours (`win32::handles`), whose functions are
// safe to call: the code stays as it is on Windows.
#![cfg_attr(not(windows), allow(unused_unsafe))]

use std::ffi::{CStr, c_char, c_void};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

#[cfg(windows)]
use windows_sys::Win32::Foundation::SetLastError;

#[cfg(not(windows))]
use super::win32::handles::set_last_error as SetLastError;
#[cfg(windows)]
use crate::modules::files::host;
use crate::{HleExport, HleModule, hle_export};

/// The host's `$name` from `$dll`, as the Windows `files::host!` gives it.
/// Off Windows no host DLL serves anything: the call that would reach the
/// host fails instead as a network subsystem that is not ready
/// (`WSASYSNOTREADY` as the thread's last error, which `WSAGetLastError`
/// reads; for sockets, which cannot be made, see [`absent_error`]), with the
/// failure value of its result type ([`HostFailure`]), and
/// says so once per call site. The title then has no network, as a console
/// offline has none.
#[cfg(not(windows))]
macro_rules! host {
    ($dll:literal, $name:literal: extern "win64" fn($($arg:ty),* $(,)?) $(-> $ret:ty)?) => {{
        extern "win64" fn absent($(_: $arg),*) $(-> $ret)? {
            static SAID: std::sync::Once = std::sync::Once::new();
            SAID.call_once(|| {
                tracing::warn!(dll = $dll, function = $name, "no host network off Windows: the call fails");
            });
            SetLastError(absent_error($name) as u32);
            $(<$ret as HostFailure>::FAILURE)?
        }
        absent as extern "win64" fn($($arg),*) $(-> $ret)?
    }};
}

/// The network subsystem is unavailable (`WSASYSNOTREADY`).
#[cfg(not(windows))]
const WSASYSNOTREADY: i32 = 10091;
/// Not a socket (`WSAENOTSOCK`): what a call on a socket answers, as no
/// socket can be made.
#[cfg(not(windows))]
const WSAENOTSOCK: i32 = 10038;
/// The address family is not supported (`WSAEAFNOSUPPORT`): `socket`'s
/// answer, as from a host without the family.
#[cfg(not(windows))]
const WSAEAFNOSUPPORT: i32 = 10047;

/// The last error a host call that cannot be made leaves: `socket` makes
/// none (`WSAEAFNOSUPPORT`), so every call on one is on something that is
/// not a socket (`WSAENOTSOCK`); anything else finds no network subsystem
/// (`WSASYSNOTREADY`).
#[cfg(not(windows))]
fn absent_error(function: &str) -> i32 {
    match function {
        "socket" => WSAEAFNOSUPPORT,
        "accept" | "bind" | "closesocket" | "connect" | "getsockname" | "getsockopt"
        | "ioctlsocket" | "listen" | "recv" | "recvfrom" | "select" | "send" | "sendto"
        | "setsockopt" | "shutdown" | "WSAConnect" | "WSAConnectByNameA" | "WSAConnectByNameW"
        | "WSAConnectByList" | "WSAJoinLeaf" | "WSAIoctl" | "WSASendTo" | "WSASendMsg" => {
            WSAENOTSOCK
        }
        _ => WSASYSNOTREADY,
    }
}

/// What a host network call that cannot be made returns, by result type:
/// `SOCKET_ERROR`, `INVALID_SOCKET`, a null handle.
#[cfg(not(windows))]
trait HostFailure {
    const FAILURE: Self;
}

#[cfg(not(windows))]
impl HostFailure for i32 {
    const FAILURE: Self = SOCKET_ERROR;
}

#[cfg(not(windows))]
impl HostFailure for usize {
    const FAILURE: Self = INVALID_SOCKET;
}

#[cfg(not(windows))]
impl<T> HostFailure for *mut T {
    const FAILURE: Self = std::ptr::null_mut();
}

const SOCKET_ERROR: i32 = -1;
const INVALID_SOCKET: Socket = !0;
const WSAEINVAL: i32 = 10022;
const WSAEADDRNOTAVAIL: i32 = 10049;
const WSAENETUNREACH: i32 = 10051;
const WSASERVICE_NOT_FOUND: i32 = 10108;
const WSAHOST_NOT_FOUND: i32 = 11001;
const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
const ERROR_WINHTTP_AUTODETECTION_FAILED: u32 = 12180;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const NI_NUMERICHOST: i32 = 0x02;
const NI_NAMEREQD: i32 = 0x04;
const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0006;
const SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0024;
const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const WINHTTP_OPTION_PROXY: u32 = 38;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid(u32, u16, u16, [u8; 8]);

const WSAID_CONNECTEX: Guid = Guid(
    0x25a2_07b9,
    0xddf3,
    0x4660,
    [0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e],
);
const WSAID_WSASENDMSG: Guid = Guid(
    0xa441_e712,
    0x754f,
    0x43ca,
    [0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d],
);

type Socket = usize;
type Handle = *mut c_void;

/// Logs `what` for `destination` the first time (no payload, ever).
fn once(what: &'static str, destination: String) {
    static SEEN: Mutex<Vec<(&str, String)>> = Mutex::new(Vec::new());
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if !seen.iter().any(|(w, d)| *w == what && *d == destination) {
        tracing::info!(%destination, "{what}");
        seen.push((what, destination));
    }
}

fn wsa_error(code: i32) {
    #[cfg(windows)]
    host!("ws2_32.dll", "WSASetLastError": extern "win64" fn(i32))(code);
    // Winsock's last error is the thread's.
    #[cfg(not(windows))]
    SetLastError(code as u32);
}

fn narrow(text: *const c_char) -> Option<String> {
    (!text.is_null()).then(|| {
        // SAFETY: the title passes a NUL-terminated string.
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    })
}

fn wide(text: *const u16) -> Option<String> {
    // SAFETY: the title passes a NUL-terminated string or null.
    (!text.is_null()).then(|| unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    })
}

/// An IPv4 or IPv6 `sockaddr` of `len` bytes.
fn socket_addr(addr: *const u8, len: i32) -> Option<SocketAddr> {
    let len = usize::try_from(len).ok()?;
    if addr.is_null() || len < 4 {
        return None;
    }
    // SAFETY: the title passes `len` readable bytes.
    let b = unsafe { std::slice::from_raw_parts(addr, len) };
    let port = u16::from_be_bytes([b[2], b[3]]);
    match u16::from_le_bytes([b[0], b[1]]) {
        AF_INET if len >= 16 => Some((<[u8; 4]>::try_from(&b[4..8]).ok()?, port).into()),
        AF_INET6 if len >= 28 => Some((<[u8; 16]>::try_from(&b[8..24]).ok()?, port).into()),
        _ => None,
    }
}

/// A raw address of family `kind` (`gethostbyaddr` style).
fn raw_ip(addr: *const c_char, len: i32, kind: i32) -> Option<IpAddr> {
    let len = usize::try_from(len).ok()?;
    if addr.is_null() {
        return None;
    }
    // SAFETY: the title passes `len` readable bytes.
    let b = unsafe { std::slice::from_raw_parts(addr.cast::<u8>(), len) };
    match (u16::try_from(kind).ok()?, len) {
        (AF_INET, 4..) => Some(<[u8; 4]>::try_from(&b[..4]).ok()?.into()),
        (AF_INET6, 16..) => Some(<[u8; 16]>::try_from(&b[..16]).ok()?.into()),
        _ => None,
    }
}

fn loopback(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// `localhost` or a loopback literal (bracketed IPv6 too).
fn loopback_name(name: &str) -> bool {
    let bare = name.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost") || bare.parse().is_ok_and(loopback)
}

fn shown(addr: Option<impl ToString>) -> String {
    addr.map_or_else(|| "not an IP address".into(), |a| a.to_string())
}

/// True for a loopback `sockaddr`; otherwise logs it and sets
/// `WSAENETUNREACH`. Other address families count as off the machine.
fn reachable(what: &'static str, addr: *const u8, len: i32) -> bool {
    match socket_addr(addr, len) {
        Some(a) if loopback(a.ip()) => true,
        a => {
            once(what, shown(a));
            wsa_error(WSAENETUNREACH);
            false
        }
    }
}

/// Connecting by name: only to loopback. A name would need a lookup
/// (`WSAHOST_NOT_FOUND`), an address a route (`WSAENETUNREACH`).
fn reachable_name(name: Option<String>) -> bool {
    match name {
        Some(name) if !loopback_name(&name) => {
            let literal = name.parse::<IpAddr>().is_ok();
            once("network connect blocked", name);
            wsa_error(if literal {
                WSAENETUNREACH
            } else {
                WSAHOST_NOT_FOUND
            });
            false
        }
        // No name: the host rejects the call itself.
        _ => true,
    }
}

/// Names answered without asking the network: none, `localhost`, IP
/// literals (connecting to one is vetted separately).
fn resolvable(name: Option<String>) -> bool {
    match name {
        Some(name)
            if !(name.is_empty()
                || name.eq_ignore_ascii_case("localhost")
                || name.parse::<IpAddr>().is_ok()) =>
        {
            once("network name lookup blocked", name);
            wsa_error(WSAHOST_NOT_FOUND);
            false
        }
        _ => true,
    }
}

/// Reverse lookups ask DNS unless the address is loopback.
fn reverse_resolvable(ip: Option<IpAddr>) -> bool {
    match ip {
        Some(ip) if loopback(ip) => true,
        ip => {
            once("network reverse lookup blocked", shown(ip));
            false
        }
    }
}

/// `getnameinfo` flags that keep a host name lookup on the machine: the
/// numeric form, as without a network, or `None` if a name is required.
fn name_info_flags(sa: *const u8, len: i32, host_wanted: bool, flags: i32) -> Option<i32> {
    if !host_wanted
        || flags & NI_NUMERICHOST != 0
        || reverse_resolvable(socket_addr(sa, len).map(|a| a.ip()))
    {
        Some(flags)
    } else if flags & NI_NAMEREQD != 0 {
        wsa_error(WSAHOST_NOT_FOUND);
        None
    } else {
        Some(flags | NI_NUMERICHOST)
    }
}

// Connects.

pub extern "win64" fn connect(s: Socket, name: *const u8, len: i32) -> i32 {
    if !reachable("network connect blocked", name, len) {
        return SOCKET_ERROR;
    }
    host!("ws2_32.dll", "connect": extern "win64" fn(Socket, *const u8, i32) -> i32)(s, name, len)
}

pub extern "win64" fn WSAConnect(
    s: Socket,
    name: *const u8,
    len: i32,
    caller_data: *const c_void,
    callee_data: *mut c_void,
    sqos: *const c_void,
    gqos: *const c_void,
) -> i32 {
    if !reachable("network connect blocked", name, len) {
        return SOCKET_ERROR;
    }
    host!("ws2_32.dll", "WSAConnect": extern "win64" fn(Socket, *const u8, i32, *const c_void, *mut c_void, *const c_void, *const c_void) -> i32)(
        s,
        name,
        len,
        caller_data,
        callee_data,
        sqos,
        gqos,
    )
}

pub extern "win64" fn WSAConnectByNameA(
    s: Socket,
    node: *const c_char,
    service: *const c_char,
    local_len: *mut u32,
    local: *mut c_void,
    remote_len: *mut u32,
    remote: *mut c_void,
    timeout: *const c_void,
    reserved: *mut c_void,
) -> i32 {
    if !reachable_name(narrow(node)) {
        return 0;
    }
    host!("ws2_32.dll", "WSAConnectByNameA": extern "win64" fn(Socket, *const c_char, *const c_char, *mut u32, *mut c_void, *mut u32, *mut c_void, *const c_void, *mut c_void) -> i32)(
        s, node, service, local_len, local, remote_len, remote, timeout, reserved,
    )
}

pub extern "win64" fn WSAConnectByNameW(
    s: Socket,
    node: *const u16,
    service: *const u16,
    local_len: *mut u32,
    local: *mut c_void,
    remote_len: *mut u32,
    remote: *mut c_void,
    timeout: *const c_void,
    reserved: *mut c_void,
) -> i32 {
    if !reachable_name(wide(node)) {
        return 0;
    }
    host!("ws2_32.dll", "WSAConnectByNameW": extern "win64" fn(Socket, *const u16, *const u16, *mut u32, *mut c_void, *mut u32, *mut c_void, *const c_void, *mut c_void) -> i32)(
        s, node, service, local_len, local, remote_len, remote, timeout, reserved,
    )
}

/// `SOCKET_ADDRESS`; a `SOCKET_ADDRESS_LIST` is an `i32` count, then these
/// (pointer aligned).
#[repr(C)]
struct SocketAddress {
    addr: *const u8,
    len: i32,
}

/// Every candidate must be loopback.
pub extern "win64" fn WSAConnectByList(
    s: Socket,
    list: *const u8,
    local_len: *mut u32,
    local: *mut c_void,
    remote_len: *mut u32,
    remote: *mut c_void,
    timeout: *const c_void,
    reserved: *mut c_void,
) -> i32 {
    if !list.is_null() {
        // SAFETY: the title passes a `SOCKET_ADDRESS_LIST`.
        let entries = unsafe {
            let count = usize::try_from(list.cast::<i32>().read()).unwrap_or(0);
            std::slice::from_raw_parts(list.add(8).cast::<SocketAddress>(), count)
        };
        if !entries
            .iter()
            .all(|e| reachable("network connect blocked", e.addr, e.len))
        {
            return 0;
        }
    }
    host!("ws2_32.dll", "WSAConnectByList": extern "win64" fn(Socket, *const u8, *mut u32, *mut c_void, *mut u32, *mut c_void, *const c_void, *mut c_void) -> i32)(
        s, list, local_len, local, remote_len, remote, timeout, reserved,
    )
}

pub extern "win64" fn WSAJoinLeaf(
    s: Socket,
    name: *const u8,
    len: i32,
    caller_data: *const c_void,
    callee_data: *mut c_void,
    sqos: *const c_void,
    gqos: *const c_void,
    flags: u32,
) -> Socket {
    if !reachable("network connect blocked", name, len) {
        return INVALID_SOCKET;
    }
    host!("ws2_32.dll", "WSAJoinLeaf": extern "win64" fn(Socket, *const u8, i32, *const c_void, *mut c_void, *const c_void, *const c_void, u32) -> Socket)(
        s,
        name,
        len,
        caller_data,
        callee_data,
        sqos,
        gqos,
        flags,
    )
}

/// `ConnectEx` as `WSAIoctl` hands it out: vetted, then the socket's own.
extern "win64" fn connect_ex(
    s: Socket,
    name: *const u8,
    len: i32,
    send: *const c_void,
    send_len: u32,
    sent: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    if !reachable("network connect blocked", name, len) {
        return 0;
    }
    let (mut real, mut size) = (0usize, 0u32);
    let ioctl = host!("ws2_32.dll", "WSAIoctl": extern "win64" fn(Socket, u32, *const c_void, u32, *mut c_void, u32, *mut u32, *mut c_void, *const c_void) -> i32);
    let guid = WSAID_CONNECTEX;
    let found = ioctl(
        s,
        SIO_GET_EXTENSION_FUNCTION_POINTER,
        (&raw const guid).cast(),
        16,
        (&raw mut real).cast(),
        8,
        &mut size,
        std::ptr::null_mut(),
        std::ptr::null(),
    );
    if found != 0 || real == 0 {
        return 0;
    }
    // SAFETY: the provider's `ConnectEx` for this socket.
    let real = unsafe {
        std::mem::transmute::<
            usize,
            extern "win64" fn(
                Socket,
                *const u8,
                i32,
                *const c_void,
                u32,
                *mut u32,
                *mut c_void,
            ) -> i32,
        >(real)
    };
    real(s, name, len, send, send_len, sent, overlapped)
}

/// The `ConnectEx` and `WSASendMsg` pointers it hands out are ours; the
/// multi-pointer query (Registered I/O, whose `RIOSendEx` takes any
/// address) is refused as by an old system. Other controls pass through.
pub extern "win64" fn WSAIoctl(
    s: Socket,
    code: u32,
    input: *const c_void,
    input_len: u32,
    output: *mut c_void,
    output_len: u32,
    returned: *mut u32,
    overlapped: *mut c_void,
    completion: *const c_void,
) -> i32 {
    if code == SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER {
        wsa_error(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let result = host!("ws2_32.dll", "WSAIoctl": extern "win64" fn(Socket, u32, *const c_void, u32, *mut c_void, u32, *mut u32, *mut c_void, *const c_void) -> i32)(
        s, code, input, input_len, output, output_len, returned, overlapped, completion,
    );
    if result == 0 && code == SIO_GET_EXTENSION_FUNCTION_POINTER && input_len >= 16 {
        // SAFETY: the host just read a GUID from `input` and wrote a pointer to `output`.
        unsafe {
            let ours = match input.cast::<Guid>().read_unaligned() {
                WSAID_CONNECTEX => connect_ex as *const () as usize,
                WSAID_WSASENDMSG => WSASendMsg as *const () as usize,
                _ => return result,
            };
            output.cast::<usize>().write_unaligned(ours);
        }
    }
    result
}

// Datagram sends.

/// Without an address it sends to the connected peer, which `connect` vetted;
/// so does a stream socket whatever `to` says (Winsock ignores it there).
pub extern "win64" fn sendto(
    s: Socket,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const u8,
    to_len: i32,
) -> i32 {
    if !to.is_null() && !stream(s) && !reachable("network datagram blocked", to, to_len) {
        return SOCKET_ERROR;
    }
    host!("ws2_32.dll", "sendto": extern "win64" fn(Socket, *const u8, i32, i32, *const u8, i32) -> i32)(
        s, buf, len, flags, to, to_len,
    )
}

pub extern "win64" fn WSASendTo(
    s: Socket,
    buffers: *const c_void,
    count: u32,
    sent: *mut u32,
    flags: u32,
    to: *const u8,
    to_len: i32,
    overlapped: *mut c_void,
    completion: *const c_void,
) -> i32 {
    if !to.is_null() && !stream(s) && !reachable("network datagram blocked", to, to_len) {
        return SOCKET_ERROR;
    }
    host!("ws2_32.dll", "WSASendTo": extern "win64" fn(Socket, *const c_void, u32, *mut u32, u32, *const u8, i32, *mut c_void, *const c_void) -> i32)(
        s, buffers, count, sent, flags, to, to_len, overlapped, completion,
    )
}

/// A connection-oriented socket, whose sends go to the peer `connect` vetted.
fn stream(s: Socket) -> bool {
    const SOL_SOCKET: i32 = 0xffff;
    const SO_TYPE: i32 = 0x1008;
    const SOCK_STREAM: i32 = 1;
    let (mut kind, mut len) = (0i32, 4i32);
    let getsockopt = host!("ws2_32.dll", "getsockopt": extern "win64" fn(Socket, i32, i32, *mut i32, *mut i32) -> i32);
    getsockopt(s, SOL_SOCKET, SO_TYPE, &mut kind, &mut len) == 0 && kind == SOCK_STREAM
}

/// The start of a `WSAMSG`: the destination.
#[repr(C)]
struct MessageName {
    name: *const u8,
    len: i32,
}

pub extern "win64" fn WSASendMsg(
    s: Socket,
    message: *const c_void,
    flags: u32,
    sent: *mut u32,
    overlapped: *mut c_void,
    completion: *const c_void,
) -> i32 {
    // SAFETY: the title passes a `WSAMSG` or null.
    if let Some(m) = unsafe { message.cast::<MessageName>().as_ref() }
        && !m.name.is_null()
        && !reachable("network datagram blocked", m.name, m.len)
    {
        return SOCKET_ERROR;
    }
    host!("ws2_32.dll", "WSASendMsg": extern "win64" fn(Socket, *const c_void, u32, *mut u32, *mut c_void, *const c_void) -> i32)(
        s, message, flags, sent, overlapped, completion,
    )
}

/// All interfaces become loopback, the only one an unplugged console has;
/// any other address is not ours (`WSAEADDRNOTAVAIL`).
// shortcut: `[::]` becomes `[::1]`, so a dual-stack listener no longer hears
// 127.0.0.1; bind both families if a title relies on that.
pub extern "win64" fn bind(s: Socket, name: *const u8, len: i32) -> i32 {
    let host_bind = host!("ws2_32.dll", "bind": extern "win64" fn(Socket, *const u8, i32) -> i32);
    match socket_addr(name, len) {
        Some(a) if loopback(a.ip()) => host_bind(s, name, len),
        Some(a) if a.ip().is_unspecified() => {
            once("network bind narrowed to loopback", a.to_string());
            // SAFETY: `socket_addr` checked `len` readable bytes.
            let mut local = unsafe { std::slice::from_raw_parts(name, len as usize) }.to_vec();
            match a {
                SocketAddr::V4(_) => local[4..8].copy_from_slice(&[127, 0, 0, 1]),
                SocketAddr::V6(_) => local[23] = 1,
            }
            host_bind(s, local.as_ptr(), len)
        }
        a => {
            once("network bind blocked", shown(a));
            wsa_error(WSAEADDRNOTAVAIL);
            SOCKET_ERROR
        }
    }
}

// Forward lookups.

fn blocked_lookup(result: *mut *mut c_void) -> i32 {
    if !result.is_null() {
        // SAFETY: a non-null result points to the caller's output slot.
        unsafe { result.write(std::ptr::null_mut()) };
    }
    WSAHOST_NOT_FOUND
}

pub extern "win64" fn getaddrinfo(
    node: *const c_char,
    service: *const c_char,
    hints: *const c_void,
    result: *mut *mut c_void,
) -> i32 {
    if !resolvable(narrow(node)) {
        return blocked_lookup(result);
    }
    host!("ws2_32.dll", "getaddrinfo": extern "win64" fn(*const c_char, *const c_char, *const c_void, *mut *mut c_void) -> i32)(
        node, service, hints, result,
    )
}

pub extern "win64" fn GetAddrInfoW(
    node: *const u16,
    service: *const u16,
    hints: *const c_void,
    result: *mut *mut c_void,
) -> i32 {
    if !resolvable(wide(node)) {
        return blocked_lookup(result);
    }
    host!("ws2_32.dll", "GetAddrInfoW": extern "win64" fn(*const u16, *const u16, *const c_void, *mut *mut c_void) -> i32)(
        node, service, hints, result,
    )
}

pub extern "win64" fn GetAddrInfoExA(
    name: *const c_char,
    service: *const c_char,
    namespace: u32,
    provider: *const c_void,
    hints: *const c_void,
    result: *mut *mut c_void,
    timeout: *const c_void,
    overlapped: *mut c_void,
    completion: *const c_void,
    handle: *mut Handle,
) -> i32 {
    if !resolvable(narrow(name)) {
        return blocked_lookup(result);
    }
    host!("ws2_32.dll", "GetAddrInfoExA": extern "win64" fn(*const c_char, *const c_char, u32, *const c_void, *const c_void, *mut *mut c_void, *const c_void, *mut c_void, *const c_void, *mut Handle) -> i32)(
        name, service, namespace, provider, hints, result, timeout, overlapped, completion, handle,
    )
}

pub extern "win64" fn GetAddrInfoExW(
    name: *const u16,
    service: *const u16,
    namespace: u32,
    provider: *const c_void,
    hints: *const c_void,
    result: *mut *mut c_void,
    timeout: *const c_void,
    overlapped: *mut c_void,
    completion: *const c_void,
    handle: *mut Handle,
) -> i32 {
    if !resolvable(wide(name)) {
        return blocked_lookup(result);
    }
    host!("ws2_32.dll", "GetAddrInfoExW": extern "win64" fn(*const u16, *const u16, u32, *const c_void, *const c_void, *mut *mut c_void, *const c_void, *mut c_void, *const c_void, *mut Handle) -> i32)(
        name, service, namespace, provider, hints, result, timeout, overlapped, completion, handle,
    )
}

pub extern "win64" fn gethostbyname(name: *const c_char) -> *mut c_void {
    if !resolvable(narrow(name)) {
        return std::ptr::null_mut();
    }
    host!("ws2_32.dll", "gethostbyname": extern "win64" fn(*const c_char) -> *mut c_void)(name)
}

pub extern "win64" fn WSAAsyncGetHostByName(
    window: Handle,
    message: u32,
    name: *const c_char,
    buf: *mut c_char,
    buf_len: i32,
) -> Handle {
    if !resolvable(narrow(name)) {
        return std::ptr::null_mut();
    }
    host!("ws2_32.dll", "WSAAsyncGetHostByName": extern "win64" fn(Handle, u32, *const c_char, *mut c_char, i32) -> Handle)(
        window, message, name, buf, buf_len,
    )
}

/// Name-space queries (DNS, also network lists and Bluetooth) are refused
/// as a console without a network answers them.
// shortcut: local name spaces are refused too; pass those through if a title
// needs one.
pub extern "win64" fn WSALookupServiceBeginA(
    _restrictions: *const c_void,
    _flags: u32,
    _lookup: *mut Handle,
) -> i32 {
    once("network name-space query blocked", "any".into());
    wsa_error(WSASERVICE_NOT_FOUND);
    SOCKET_ERROR
}

/// See [`WSALookupServiceBeginA`].
pub extern "win64" fn WSALookupServiceBeginW(
    restrictions: *const c_void,
    flags: u32,
    lookup: *mut Handle,
) -> i32 {
    WSALookupServiceBeginA(restrictions, flags, lookup)
}

// Reverse lookups.

pub extern "win64" fn gethostbyaddr(addr: *const c_char, len: i32, kind: i32) -> *mut c_void {
    if !reverse_resolvable(raw_ip(addr, len, kind)) {
        wsa_error(WSAHOST_NOT_FOUND);
        return std::ptr::null_mut();
    }
    host!("ws2_32.dll", "gethostbyaddr": extern "win64" fn(*const c_char, i32, i32) -> *mut c_void)(
        addr, len, kind,
    )
}

pub extern "win64" fn WSAAsyncGetHostByAddr(
    window: Handle,
    message: u32,
    addr: *const c_char,
    len: i32,
    kind: i32,
    buf: *mut c_char,
    buf_len: i32,
) -> Handle {
    if !reverse_resolvable(raw_ip(addr, len, kind)) {
        wsa_error(WSAHOST_NOT_FOUND);
        return std::ptr::null_mut();
    }
    host!("ws2_32.dll", "WSAAsyncGetHostByAddr": extern "win64" fn(Handle, u32, *const c_char, i32, i32, *mut c_char, i32) -> Handle)(
        window, message, addr, len, kind, buf, buf_len,
    )
}

pub extern "win64" fn getnameinfo(
    sa: *const u8,
    sa_len: i32,
    host: *mut c_char,
    host_len: u32,
    serv: *mut c_char,
    serv_len: u32,
    flags: i32,
) -> i32 {
    let Some(flags) = name_info_flags(sa, sa_len, !host.is_null(), flags) else {
        return WSAHOST_NOT_FOUND;
    };
    host!("ws2_32.dll", "getnameinfo": extern "win64" fn(*const u8, i32, *mut c_char, u32, *mut c_char, u32, i32) -> i32)(
        sa, sa_len, host, host_len, serv, serv_len, flags,
    )
}

pub extern "win64" fn GetNameInfoW(
    sa: *const u8,
    sa_len: i32,
    host: *mut u16,
    host_len: u32,
    serv: *mut u16,
    serv_len: u32,
    flags: i32,
) -> i32 {
    let Some(flags) = name_info_flags(sa, sa_len, !host.is_null(), flags) else {
        return WSAHOST_NOT_FOUND;
    };
    host!("ws2_32.dll", "GetNameInfoW": extern "win64" fn(*const u8, i32, *mut u16, u32, *mut u16, u32, i32) -> i32)(
        sa, sa_len, host, host_len, serv, serv_len, flags,
    )
}

// WinHTTP.

/// The one door to a server: requests, uploads and WebSockets all hang off
/// the handle this returns.
pub extern "win64" fn WinHttpConnect(
    session: Handle,
    server: *const u16,
    port: u16,
    reserved: u32,
) -> Handle {
    if let Some(name) = wide(server)
        && !loopback_name(&name)
    {
        once("HTTP connection blocked", format!("{name}:{port}"));
        // SAFETY: no pointers.
        unsafe { SetLastError(ERROR_WINHTTP_CANNOT_CONNECT) };
        return std::ptr::null_mut();
    }
    host!("winhttp.dll", "WinHttpConnect": extern "win64" fn(Handle, *const u16, u16, u32) -> Handle)(
        session, server, port, reserved,
    )
}

/// Sessions never use a proxy: only loopback is reachable, and a proxy
/// (named, or found by auto-detection) would carry it off the machine.
pub extern "win64" fn WinHttpOpen(
    agent: *const u16,
    access: u32,
    _proxy: *const u16,
    _bypass: *const u16,
    flags: u32,
) -> Handle {
    if access != WINHTTP_ACCESS_TYPE_NO_PROXY {
        once("HTTP proxy ignored", format!("access type {access}"));
    }
    host!("winhttp.dll", "WinHttpOpen": extern "win64" fn(*const u16, u32, *const u16, *const u16, u32) -> Handle)(
        agent,
        WINHTTP_ACCESS_TYPE_NO_PROXY,
        std::ptr::null(),
        std::ptr::null(),
        flags,
    )
}

/// See [`WinHttpOpen`]: a proxy set later is accepted and not used.
pub extern "win64" fn WinHttpSetOption(
    handle: Handle,
    option: u32,
    buffer: *const c_void,
    len: u32,
) -> i32 {
    if option == WINHTTP_OPTION_PROXY {
        once("HTTP proxy ignored", "WINHTTP_OPTION_PROXY".into());
        return 1;
    }
    host!("winhttp.dll", "WinHttpSetOption": extern "win64" fn(Handle, u32, *const c_void, u32) -> i32)(
        handle, option, buffer, len,
    )
}

/// Proxy auto-detection asks the network (DHCP, DNS, a PAC download).
fn no_auto_proxy() -> u32 {
    once("HTTP proxy auto-detection blocked", "WPAD/PAC".into());
    ERROR_WINHTTP_AUTODETECTION_FAILED
}

pub extern "win64" fn WinHttpDetectAutoProxyConfigUrl(_flags: u32, _url: *mut *mut u16) -> i32 {
    // SAFETY: no pointers.
    unsafe { SetLastError(no_auto_proxy()) };
    0
}

pub extern "win64" fn WinHttpGetProxyForUrl(
    _session: Handle,
    _url: *const u16,
    _options: *const c_void,
    _info: *mut c_void,
) -> i32 {
    // SAFETY: no pointers.
    unsafe { SetLastError(no_auto_proxy()) };
    0
}

pub extern "win64" fn WinHttpGetProxyForUrlEx(
    _resolver: Handle,
    _url: *const u16,
    _options: *const c_void,
    _context: usize,
) -> u32 {
    no_auto_proxy()
}

pub extern "win64" fn WinHttpGetProxyForUrlEx2(
    _resolver: Handle,
    _url: *const u16,
    _options: *const c_void,
    _selection_len: u32,
    _selection: *const u8,
    _context: usize,
) -> u32 {
    no_auto_proxy()
}

pub extern "win64" fn WinHttpGetProxySettingsEx(
    _resolver: Handle,
    _kind: i32,
    _params: *const c_void,
    _context: usize,
) -> u32 {
    no_auto_proxy()
}

/// Winsock imports by ordinal; the Winsock 1.1 numbers are fixed.
fn ordinal(name: &'static str, f: usize) -> HleExport {
    HleExport { name, address: f }
}

/// Off Windows the rest of what titles import from both DLLs, all offline:
/// Winsock starts and answers what needs no network (byte order, address
/// text, the host's name, `fd_set`s, the last error), but no socket can be
/// made, so every call on one fails; WinHTTP parses URLs, and as no
/// session exists (`WinHttpOpen` reaches for the host, which has none) every
/// call on a handle fails.
#[cfg(not(windows))]
mod offline {
    use std::ops::Range;

    use super::*;
    use crate::modules::win32::handles::last_error;

    // Winsock.

    /// `WSADATA` as x64 lays it out.
    #[repr(C)]
    pub struct WsaData {
        pub version: u16,
        pub high_version: u16,
        pub max_sockets: u16,
        pub max_udp_datagram: u16,
        pub vendor_info: *mut c_char,
        pub description: [u8; 257],
        pub system_status: [u8; 129],
    }

    const _: () = assert!(std::mem::size_of::<WsaData>() == 408);
    const _: () = assert!(std::mem::offset_of!(WsaData, description) == 16);
    const _: () = assert!(std::mem::offset_of!(WsaData, system_status) == 273);

    const WSAEFAULT: i32 = 10014;
    const WSAVERNOTSUPPORTED: i32 = 10092;
    const INADDR_NONE: u32 = u32::MAX;

    /// Winsock 2.2 at most; a version below 1.1 is not supported. The data
    /// is Windows' (the socket limits only mean something to 1.x).
    pub extern "win64" fn WSAStartup(version: u16, data: *mut WsaData) -> i32 {
        let (major, minor) = (version as u8, (version >> 8) as u8);
        if major == 0 || (major, minor) == (1, 0) {
            return WSAVERNOTSUPPORTED;
        }
        if data.is_null() {
            return WSAEFAULT;
        }
        let granted = if (major, minor) > (2, 2) {
            0x0202
        } else {
            version
        };
        let old = major < 2;
        let mut out = WsaData {
            version: granted,
            high_version: 0x0202,
            max_sockets: if old { 32767 } else { 0 },
            max_udp_datagram: if old { 65467 } else { 0 },
            vendor_info: std::ptr::null_mut(),
            description: [0; 257],
            system_status: [0; 129],
        };
        out.description[..11].copy_from_slice(b"WinSock 2.0");
        out.system_status[..7].copy_from_slice(b"Running");
        // SAFETY: checked non-null; the title's `WSADATA`.
        unsafe { data.write_unaligned(out) };
        0
    }

    /// The thread's last error, the one `SetLastError` sets.
    pub extern "win64" fn WSAGetLastError() -> i32 {
        last_error() as i32
    }

    pub extern "win64" fn htons(value: u16) -> u16 {
        value.to_be()
    }

    pub extern "win64" fn ntohs(value: u16) -> u16 {
        u16::from_be(value)
    }

    pub extern "win64" fn htonl(value: u32) -> u32 {
        value.to_be()
    }

    pub extern "win64" fn ntohl(value: u32) -> u32 {
        u32::from_be(value)
    }

    /// An IPv4 address as `inet_addr` reads it: one to four parts, each
    /// decimal, octal (a leading 0) or hexadecimal (`0x`); the last part
    /// fills the bytes left.
    pub(super) fn ipv4(text: &str) -> Option<u32> {
        let parts: Vec<&str> = text.split('.').collect();
        if parts.len() > 4 {
            return None;
        }
        let mut values = Vec::with_capacity(parts.len());
        for part in &parts {
            let (digits, radix) =
                if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                    (hex, 16)
                } else if part.len() > 1 && part.starts_with('0') {
                    (&part[1..], 8)
                } else {
                    (*part, 10)
                };
            if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                return None;
            }
            values.push(u32::from_str_radix(digits, radix).ok()?);
        }
        let (last, leading) = values.split_last()?;
        if leading.iter().any(|&v| v > 255) {
            return None;
        }
        let room = 8 * (4 - leading.len() as u32);
        if room < 32 && *last >> room != 0 {
            return None;
        }
        let high = leading
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &v)| acc | v << (24 - 8 * i as u32));
        Some(high | *last)
    }

    /// The address in network order; `INADDR_NONE` for text that is not
    /// one (which `255.255.255.255` also gives, as on Windows).
    pub extern "win64" fn inet_addr(text: *const c_char) -> u32 {
        narrow(text)
            .and_then(|t| ipv4(&t))
            .map_or(INADDR_NONE, |a| u32::from_ne_bytes(a.to_be_bytes()))
    }

    /// The machine's name is `victory`.
    pub extern "win64" fn gethostname(name: *mut c_char, len: i32) -> i32 {
        const NAME: &[u8] = b"victory\0";
        if name.is_null() || usize::try_from(len).map_or(true, |n| n < NAME.len()) {
            wsa_error(WSAEFAULT);
            return SOCKET_ERROR;
        }
        // SAFETY: the title's buffer of `len` bytes, checked long enough.
        unsafe { std::ptr::copy_nonoverlapping(NAME.as_ptr(), name.cast(), NAME.len()) };
        0
    }

    /// `FD_ISSET`: whether `s` is among the set's `fd_count` sockets (a
    /// `u32`, then the array of them from offset 8).
    pub extern "win64" fn __WSAFDIsSet(s: Socket, set: *mut c_void) -> i32 {
        if set.is_null() {
            return 0;
        }
        // SAFETY: the title's `fd_set`: its count, then that many sockets.
        let found = unsafe {
            let count = set.cast::<u32>().read_unaligned() as usize;
            let array = set.cast::<u8>().add(8).cast::<Socket>();
            (0..count).any(|i| array.add(i).read_unaligned() == s)
        };
        i32::from(found)
    }

    /// Our `getaddrinfo` never gives a list (a lookup is refused, or fails
    /// with no host network), so there is nothing to free.
    pub extern "win64" fn freeaddrinfo(_list: *mut c_void) {}

    // Calls on sockets: there are none ([`absent_error`]).

    pub extern "win64" fn socket(family: i32, kind: i32, protocol: i32) -> Socket {
        host!("ws2_32.dll", "socket": extern "win64" fn(i32, i32, i32) -> Socket)(
            family, kind, protocol,
        )
    }

    pub extern "win64" fn accept(s: Socket, addr: *mut u8, len: *mut i32) -> Socket {
        host!("ws2_32.dll", "accept": extern "win64" fn(Socket, *mut u8, *mut i32) -> Socket)(
            s, addr, len,
        )
    }

    pub extern "win64" fn closesocket(s: Socket) -> i32 {
        host!("ws2_32.dll", "closesocket": extern "win64" fn(Socket) -> i32)(s)
    }

    pub extern "win64" fn getsockname(s: Socket, name: *mut u8, len: *mut i32) -> i32 {
        host!("ws2_32.dll", "getsockname": extern "win64" fn(Socket, *mut u8, *mut i32) -> i32)(
            s, name, len,
        )
    }

    pub extern "win64" fn getsockopt(
        s: Socket,
        level: i32,
        name: i32,
        value: *mut c_char,
        len: *mut i32,
    ) -> i32 {
        host!("ws2_32.dll", "getsockopt": extern "win64" fn(Socket, i32, i32, *mut c_char, *mut i32) -> i32)(
            s, level, name, value, len,
        )
    }

    pub extern "win64" fn ioctlsocket(s: Socket, command: i32, argument: *mut u32) -> i32 {
        host!("ws2_32.dll", "ioctlsocket": extern "win64" fn(Socket, i32, *mut u32) -> i32)(
            s, command, argument,
        )
    }

    pub extern "win64" fn listen(s: Socket, backlog: i32) -> i32 {
        host!("ws2_32.dll", "listen": extern "win64" fn(Socket, i32) -> i32)(s, backlog)
    }

    pub extern "win64" fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32 {
        host!("ws2_32.dll", "recv": extern "win64" fn(Socket, *mut u8, i32, i32) -> i32)(
            s, buf, len, flags,
        )
    }

    pub extern "win64" fn recvfrom(
        s: Socket,
        buf: *mut u8,
        len: i32,
        flags: i32,
        from: *mut u8,
        from_len: *mut i32,
    ) -> i32 {
        host!("ws2_32.dll", "recvfrom": extern "win64" fn(Socket, *mut u8, i32, i32, *mut u8, *mut i32) -> i32)(
            s, buf, len, flags, from, from_len,
        )
    }

    pub extern "win64" fn select(
        count: i32,
        read: *mut c_void,
        write: *mut c_void,
        except: *mut c_void,
        timeout: *const c_void,
    ) -> i32 {
        host!("ws2_32.dll", "select": extern "win64" fn(i32, *mut c_void, *mut c_void, *mut c_void, *const c_void) -> i32)(
            count, read, write, except, timeout,
        )
    }

    pub extern "win64" fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32 {
        host!("ws2_32.dll", "send": extern "win64" fn(Socket, *const u8, i32, i32) -> i32)(
            s, buf, len, flags,
        )
    }

    pub extern "win64" fn setsockopt(
        s: Socket,
        level: i32,
        name: i32,
        value: *const c_char,
        len: i32,
    ) -> i32 {
        host!("ws2_32.dll", "setsockopt": extern "win64" fn(Socket, i32, i32, *const c_char, i32) -> i32)(
            s, level, name, value, len,
        )
    }

    pub extern "win64" fn shutdown(s: Socket, how: i32) -> i32 {
        host!("ws2_32.dll", "shutdown": extern "win64" fn(Socket, i32) -> i32)(s, how)
    }

    // WinHTTP.

    const ERROR_INVALID_HANDLE: u32 = 6;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_WINHTTP_INVALID_URL: u32 = 12005;
    const ERROR_WINHTTP_UNRECOGNIZED_SCHEME: u32 = 12006;
    const WINHTTP_INVALID_STATUS_CALLBACK: usize = usize::MAX;
    const ICU_REJECT_USERPWD: u32 = 0x0000_4000;
    const ICU_DECODE: u32 = 0x1000_0000;

    /// What a call on a WinHTTP handle answers: none of ours exists.
    fn no_handle<T>(failure: T) -> T {
        // SAFETY: no pointers.
        unsafe { SetLastError(ERROR_INVALID_HANDLE) };
        failure
    }

    /// Only from a connection, which cannot exist.
    pub extern "win64" fn WinHttpOpenRequest(
        _connection: Handle,
        _verb: *const u16,
        _object: *const u16,
        _version: *const u16,
        _referrer: *const u16,
        _accept_types: *const *const u16,
        _flags: u32,
    ) -> Handle {
        no_handle(std::ptr::null_mut())
    }

    pub extern "win64" fn WinHttpSendRequest(
        _request: Handle,
        _headers: *const u16,
        _headers_len: u32,
        _optional: *const c_void,
        _optional_len: u32,
        _total_len: u32,
        _context: usize,
    ) -> i32 {
        no_handle(0)
    }

    pub extern "win64" fn WinHttpReceiveResponse(_request: Handle, _reserved: *mut c_void) -> i32 {
        no_handle(0)
    }

    pub extern "win64" fn WinHttpQueryDataAvailable(_request: Handle, _available: *mut u32) -> i32 {
        no_handle(0)
    }

    pub extern "win64" fn WinHttpReadData(
        _request: Handle,
        _buffer: *mut c_void,
        _len: u32,
        _read: *mut u32,
    ) -> i32 {
        no_handle(0)
    }

    pub extern "win64" fn WinHttpWriteData(
        _request: Handle,
        _buffer: *const c_void,
        _len: u32,
        _written: *mut u32,
    ) -> i32 {
        no_handle(0)
    }

    pub extern "win64" fn WinHttpQueryHeaders(
        _request: Handle,
        _level: u32,
        _name: *const u16,
        _buffer: *mut c_void,
        _len: *mut u32,
        _index: *mut u32,
    ) -> i32 {
        no_handle(0)
    }

    pub extern "win64" fn WinHttpAddRequestHeaders(
        _request: Handle,
        _headers: *const u16,
        _len: u32,
        _modifiers: u32,
    ) -> i32 {
        no_handle(0)
    }

    /// Would succeed on a session handle; there is none.
    pub extern "win64" fn WinHttpSetTimeouts(
        _session: Handle,
        _resolve: i32,
        _connect: i32,
        _send: i32,
        _receive: i32,
    ) -> i32 {
        no_handle(0)
    }

    /// See [`WinHttpSetTimeouts`]; the failure is
    /// `WINHTTP_INVALID_STATUS_CALLBACK`.
    pub extern "win64" fn WinHttpSetStatusCallback(
        _handle: Handle,
        _callback: usize,
        _flags: u32,
        _reserved: usize,
    ) -> usize {
        no_handle(WINHTTP_INVALID_STATUS_CALLBACK)
    }

    /// No handle of ours to close.
    pub extern "win64" fn WinHttpCloseHandle(_handle: Handle) -> i32 {
        no_handle(0)
    }

    /// No handle of ours has options to read; a null `length` is refused
    /// first.
    pub extern "win64" fn WinHttpQueryOption(
        _handle: Handle,
        _option: u32,
        _buffer: *mut c_void,
        length: *mut u32,
    ) -> i32 {
        if length.is_null() {
            // SAFETY: no pointers.
            unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
            return 0;
        }
        no_handle(0)
    }

    /// `URL_COMPONENTS` as x64 lays it out: for each part, a pointer and a
    /// length.
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct UrlComponents {
        pub struct_size: u32,
        pub scheme: *mut u16,
        pub scheme_len: u32,
        pub n_scheme: i32,
        pub host: *mut u16,
        pub host_len: u32,
        pub port: u16,
        pub user: *mut u16,
        pub user_len: u32,
        pub password: *mut u16,
        pub password_len: u32,
        pub path: *mut u16,
        pub path_len: u32,
        pub extra: *mut u16,
        pub extra_len: u32,
    }

    const _: () = assert!(std::mem::size_of::<UrlComponents>() == 104);
    const _: () = assert!(std::mem::offset_of!(UrlComponents, port) == 36);
    const _: () = assert!(std::mem::offset_of!(UrlComponents, extra_len) == 96);

    /// Where each part of a URL is, by unit index.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Cracked {
        pub scheme: Range<usize>,
        pub n_scheme: i32,
        pub host: Range<usize>,
        pub port: u16,
        pub user: Option<Range<usize>>,
        pub password: Option<Range<usize>>,
        pub path: Range<usize>,
        pub extra: Range<usize>,
    }

    /// `scheme://[user[:password]@]host[:port][/path][?extra]`, for `http`
    /// and `https` (ports 80 and 443 unless given); an IPv6 host keeps its
    /// brackets. The extra information starts at `?` or `#`.
    pub(super) fn crack(url: &[u16]) -> Result<Cracked, u32> {
        let is = |c: u16, ascii: u8| c == u16::from(ascii);
        let find = |range: Range<usize>, ascii: &[u8]| {
            let start = range.start;
            url[range]
                .iter()
                .position(|&c| ascii.iter().any(|&a| is(c, a)))
                .map(|i| start + i)
        };
        let colon = find(0..url.len(), b":").ok_or(ERROR_WINHTTP_UNRECOGNIZED_SCHEME)?;
        let scheme = String::from_utf16_lossy(&url[..colon]).to_ascii_lowercase();
        let (n_scheme, default_port) = match scheme.as_str() {
            "http" => (1, 80),
            "https" => (2, 443),
            _ => return Err(ERROR_WINHTTP_UNRECOGNIZED_SCHEME),
        };
        if !url
            .get(colon + 1..colon + 3)
            .is_some_and(|s| s.iter().all(|&c| is(c, b'/')))
        {
            return Err(ERROR_WINHTTP_INVALID_URL);
        }
        let start = colon + 3;
        let end = find(start..url.len(), b"/?#").unwrap_or(url.len());
        let at = url[start..end]
            .iter()
            .rposition(|&c| is(c, b'@'))
            .map(|i| start + i);
        let (user, password, host_start) = match at {
            Some(at) => match find(start..at, b":") {
                Some(c) => (Some(start..c), Some(c + 1..at), at + 1),
                None => (Some(start..at), None, at + 1),
            },
            None => (None, None, start),
        };
        let after_host = if url.get(host_start).is_some_and(|&c| is(c, b'[')) {
            find(host_start..end, b"]").ok_or(ERROR_WINHTTP_INVALID_URL)? + 1
        } else {
            find(host_start..end, b":").unwrap_or(end)
        };
        let host = host_start..after_host;
        let port = if after_host < end {
            if !is(url[after_host], b':') {
                return Err(ERROR_WINHTTP_INVALID_URL);
            }
            let digits = String::from_utf16_lossy(&url[after_host + 1..end]);
            if digits.is_empty() {
                default_port
            } else if digits.bytes().all(|b| b.is_ascii_digit()) {
                digits.parse().map_err(|_| ERROR_WINHTTP_INVALID_URL)?
            } else {
                return Err(ERROR_WINHTTP_INVALID_URL);
            }
        } else {
            default_port
        };
        if host.is_empty() {
            return Err(ERROR_WINHTTP_INVALID_URL);
        }
        let query = find(end..url.len(), b"?#").unwrap_or(url.len());
        Ok(Cracked {
            scheme: 0..colon,
            n_scheme,
            host,
            port,
            user,
            password,
            path: end..query,
            extra: query..url.len(),
        })
    }

    /// `%xx` escapes as the unit of that value (not UTF-8), as `ICU_DECODE`
    /// decodes them.
    fn decoded(text: &[u16]) -> Vec<u16> {
        let hex = |c: u16| char::from_u32(u32::from(c)).and_then(|c| c.to_digit(16));
        let mut out = Vec::with_capacity(text.len());
        let mut i = 0;
        while i < text.len() {
            let escape = (text[i] == u16::from(b'%'))
                .then(|| Some((hex(*text.get(i + 1)?)?, hex(*text.get(i + 2)?)?)))
                .flatten();
            match escape {
                Some((high, low)) => {
                    out.push((high * 16 + low) as u16);
                    i += 3;
                }
                None => {
                    out.push(text[i]);
                    i += 1;
                }
            }
        }
        out
    }

    /// One part into the title's `URL_COMPONENTS`: a null pointer and a
    /// length of 0 do not want it; a null pointer and another length want
    /// a pointer into the URL (null for a part the URL lacks); a buffer of
    /// that many units wants a copy with its NUL, and then the length is
    /// the copy's without it, or the units needed with it when the buffer
    /// is too small (false).
    fn fill(
        url: *const u16,
        units: &[u16],
        part: Option<Range<usize>>,
        decode: bool,
        pointer: &mut *mut u16,
        len: &mut u32,
    ) -> bool {
        if *len == 0 {
            return true;
        }
        if pointer.is_null() {
            match part {
                Some(range) => {
                    *pointer = url.wrapping_add(range.start).cast_mut();
                    *len = range.len() as u32;
                }
                None => *len = 0,
            }
            return true;
        }
        let text = part.map_or_else(Vec::new, |range| units[range].to_vec());
        let text = if decode { decoded(&text) } else { text };
        if (*len as usize) <= text.len() {
            *len = text.len() as u32 + 1;
            return false;
        }
        // SAFETY: the title's buffer of `*len` units, more than the text.
        unsafe {
            std::ptr::copy_nonoverlapping(text.as_ptr(), *pointer, text.len());
            pointer.add(text.len()).write(0);
        }
        *len = text.len() as u32;
        true
    }

    /// Splits a URL into its parts, with no network.
    pub extern "win64" fn WinHttpCrackUrl(
        url: *const u16,
        len: u32,
        flags: u32,
        parts: *mut UrlComponents,
    ) -> i32 {
        let fail = |code: u32| {
            // SAFETY: no pointers.
            unsafe { SetLastError(code) };
            0
        };
        if url.is_null() || parts.is_null() {
            return fail(ERROR_INVALID_PARAMETER);
        }
        // SAFETY: checked non-null; the title's `URL_COMPONENTS`.
        let mut c = unsafe { parts.read_unaligned() };
        if c.struct_size as usize != std::mem::size_of::<UrlComponents>() {
            return fail(ERROR_INVALID_PARAMETER);
        }
        let units = if len == 0 {
            // SAFETY: a NUL-terminated URL when no length is given.
            let n = (0..).take_while(|&i| unsafe { *url.add(i) } != 0).count();
            // SAFETY: as above, `n` units before the NUL.
            unsafe { std::slice::from_raw_parts(url, n) }
        } else {
            // SAFETY: the title's `len` units.
            unsafe { std::slice::from_raw_parts(url, len as usize) }
        };
        let at = match crack(units) {
            Ok(at) => at,
            Err(code) => return fail(code),
        };
        if flags & ICU_REJECT_USERPWD != 0 && (at.user.is_some() || at.password.is_some()) {
            return fail(ERROR_WINHTTP_INVALID_URL);
        }
        let decode = flags & ICU_DECODE != 0;
        c.n_scheme = at.n_scheme;
        c.port = at.port;
        let fields = [
            (Some(at.scheme), false, &mut c.scheme, &mut c.scheme_len),
            (Some(at.host), decode, &mut c.host, &mut c.host_len),
            (at.user, decode, &mut c.user, &mut c.user_len),
            (at.password, decode, &mut c.password, &mut c.password_len),
            (Some(at.path), decode, &mut c.path, &mut c.path_len),
            (Some(at.extra), decode, &mut c.extra, &mut c.extra_len),
        ];
        let mut fits = true;
        for (part, decode, pointer, len) in fields {
            fits &= fill(url, units, part, decode, pointer, len);
        }
        // SAFETY: as above.
        unsafe { parts.write_unaligned(c) };
        if !fits {
            return fail(ERROR_INSUFFICIENT_BUFFER);
        }
        1
    }

    pub(super) fn exports() -> Vec<HleExport> {
        vec![
            hle_export!(WSAStartup),
            hle_export!(WSAGetLastError),
            hle_export!(htons),
            hle_export!(ntohs),
            hle_export!(htonl),
            hle_export!(ntohl),
            hle_export!(inet_addr),
            hle_export!(gethostname),
            hle_export!(__WSAFDIsSet),
            hle_export!(freeaddrinfo),
            hle_export!(socket),
            hle_export!(accept),
            hle_export!(closesocket),
            hle_export!(getsockname),
            hle_export!(getsockopt),
            hle_export!(ioctlsocket),
            hle_export!(listen),
            hle_export!(recv),
            hle_export!(recvfrom),
            hle_export!(select),
            hle_export!(send),
            hle_export!(setsockopt),
            hle_export!(shutdown),
            hle_export!(WinHttpCrackUrl),
            hle_export!(WinHttpOpenRequest),
            hle_export!(WinHttpSendRequest),
            hle_export!(WinHttpReceiveResponse),
            hle_export!(WinHttpQueryDataAvailable),
            hle_export!(WinHttpReadData),
            hle_export!(WinHttpWriteData),
            hle_export!(WinHttpQueryHeaders),
            hle_export!(WinHttpAddRequestHeaders),
            hle_export!(WinHttpSetTimeouts),
            hle_export!(WinHttpSetStatusCallback),
            hle_export!(WinHttpCloseHandle),
            hle_export!(WinHttpQueryOption),
            ordinal("#1", accept as *const () as usize),
            ordinal("#3", closesocket as *const () as usize),
            ordinal("#6", getsockname as *const () as usize),
            ordinal("#7", getsockopt as *const () as usize),
            ordinal("#8", htonl as *const () as usize),
            ordinal("#9", htons as *const () as usize),
            ordinal("#10", ioctlsocket as *const () as usize),
            ordinal("#11", inet_addr as *const () as usize),
            ordinal("#13", listen as *const () as usize),
            ordinal("#14", ntohl as *const () as usize),
            ordinal("#15", ntohs as *const () as usize),
            ordinal("#16", recv as *const () as usize),
            ordinal("#17", recvfrom as *const () as usize),
            ordinal("#18", select as *const () as usize),
            ordinal("#19", send as *const () as usize),
            ordinal("#21", setsockopt as *const () as usize),
            ordinal("#22", shutdown as *const () as usize),
            ordinal("#23", socket as *const () as usize),
            ordinal("#57", gethostname as *const () as usize),
            ordinal("#111", WSAGetLastError as *const () as usize),
            ordinal("#115", WSAStartup as *const () as usize),
            ordinal("#151", __WSAFDIsSet as *const () as usize),
        ]
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn wide(text: &str) -> Vec<u16> {
            text.encode_utf16().chain([0]).collect()
        }

        #[test]
        fn winsock_starts_and_answers_without_a_network() {
            victory_loader::teb::attach_current_thread();
            // SAFETY: zero is a value of every field.
            let mut data: WsaData = unsafe { std::mem::zeroed() };
            assert_eq!(WSAStartup(0x0202, &mut data), 0);
            assert_eq!((data.version, data.high_version), (0x0202, 0x0202));
            assert_eq!((data.max_sockets, data.max_udp_datagram), (0, 0));
            assert!(data.vendor_info.is_null());
            assert_eq!(&data.description[..12], b"WinSock 2.0\0");
            assert_eq!(&data.system_status[..8], b"Running\0");
            assert_eq!(WSAGetLastError(), 0);
            assert_eq!(WSAStartup(0x0101, &mut data), 0);
            assert_eq!(data.version, 0x0101);
            assert_eq!(WSAStartup(0x0001, &mut data), WSAVERNOTSUPPORTED);
            assert_eq!(WSAStartup(0x0202, std::ptr::null_mut()), WSAEFAULT);

            assert_eq!(htons(0x1234), 0x3412);
            assert_eq!(ntohs(htons(80)), 80);
            assert_eq!(htonl(0x1122_3344), 0x4433_2211);
            assert_eq!(ntohl(0x4433_2211), 0x1122_3344);
            assert_eq!(inet_addr(c"127.0.0.1".as_ptr()), 0x0100_007F);
            assert_eq!(inet_addr(c"10.1".as_ptr()), 0x0100_000A);
            assert_eq!(inet_addr(c"0x7f.1".as_ptr()), 0x0100_007F);
            assert_eq!(inet_addr(c"256.0.0.1".as_ptr()), INADDR_NONE);
            assert_eq!(inet_addr(c"1.2.3.4.5".as_ptr()), INADDR_NONE);
            assert_eq!(inet_addr(c"host".as_ptr()), INADDR_NONE);
            assert_eq!(inet_addr(c"".as_ptr()), INADDR_NONE);

            let mut name = [1 as c_char; 16];
            assert_eq!(gethostname(name.as_mut_ptr(), 16), 0);
            // SAFETY: NUL-terminated by `gethostname`.
            assert_eq!(unsafe { CStr::from_ptr(name.as_ptr()) }, c"victory");
            assert_eq!(gethostname(name.as_mut_ptr(), 7), SOCKET_ERROR);
            assert_eq!(WSAGetLastError(), WSAEFAULT);
        }

        #[test]
        fn fd_sets_are_scanned() {
            #[repr(C)]
            struct FdSet {
                count: u32,
                array: [Socket; 64],
            }
            let mut set = FdSet {
                count: 2,
                array: [0; 64],
            };
            set.array[..3].copy_from_slice(&[5, 9, 12]);
            let set = (&raw mut set).cast();
            assert_eq!(__WSAFDIsSet(9, set), 1);
            assert_eq!(__WSAFDIsSet(12, set), 0, "past the count");
            assert_eq!(__WSAFDIsSet(7, set), 0);
            assert_eq!(__WSAFDIsSet(5, std::ptr::null_mut()), 0);
            freeaddrinfo(std::ptr::null_mut());
        }

        #[test]
        fn no_socket_can_be_made() {
            victory_loader::teb::attach_current_thread();
            assert_eq!(socket(2, 1, 6), INVALID_SOCKET);
            assert_eq!(WSAGetLastError(), 10047);
            assert_eq!(recv(5, std::ptr::null_mut(), 0, 0), SOCKET_ERROR);
            assert_eq!(WSAGetLastError(), 10038);
            assert_eq!(closesocket(5), SOCKET_ERROR);
            assert_eq!(WSAGetLastError(), 10038);
            let null: *mut c_void = std::ptr::null_mut();
            assert_eq!(accept(5, null.cast(), null.cast()), INVALID_SOCKET);
            assert_eq!(select(0, null, null, null, std::ptr::null()), SOCKET_ERROR);
            assert_eq!(WSAGetLastError(), 10038);
            // The named overrides fail the same way once vetted.
            let home = [2, 0, 0, 80, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(connect(5, home.as_ptr(), 16), SOCKET_ERROR);
            assert_eq!(WSAGetLastError(), 10038);
        }

        #[test]
        fn urls_are_cracked_into_pointers() {
            victory_loader::teb::attach_current_thread();
            let url = wide("https://user:pw@host.example:8443/p/a?q=1");
            // SAFETY: zero is a value of every field.
            let mut c: UrlComponents = unsafe { std::mem::zeroed() };
            c.struct_size = 104;
            (c.scheme_len, c.host_len, c.user_len) = (1, 1, 1);
            (c.password_len, c.path_len, c.extra_len) = (1, 1, 1);
            assert_eq!(WinHttpCrackUrl(url.as_ptr(), 0, 0, &mut c), 1);
            let part = |p: *mut u16, len: u32| {
                // SAFETY: a pointer into `url` and a length within it.
                String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len as usize) })
            };
            assert_eq!(part(c.scheme, c.scheme_len), "https");
            assert_eq!((c.n_scheme, c.port), (2, 8443));
            assert_eq!(part(c.host, c.host_len), "host.example");
            assert_eq!(part(c.user, c.user_len), "user");
            assert_eq!(part(c.password, c.password_len), "pw");
            assert_eq!(part(c.path, c.path_len), "/p/a");
            assert_eq!(part(c.extra, c.extra_len), "?q=1");
            assert_eq!(c.host, url.as_ptr().wrapping_add(16).cast_mut());

            // Default ports; a part not wanted is left alone.
            let plain = wide("http://h");
            // SAFETY: as above.
            let mut d: UrlComponents = unsafe { std::mem::zeroed() };
            d.struct_size = 104;
            d.host_len = 1;
            assert_eq!(WinHttpCrackUrl(plain.as_ptr(), 8, 0, &mut d), 1);
            assert_eq!((d.n_scheme, d.port, d.host_len), (1, 80, 1));
            assert!(d.scheme.is_null());

            let ftp = wide("ftp://h/x");
            assert_eq!(WinHttpCrackUrl(ftp.as_ptr(), 0, 0, &mut d), 0);
            assert_eq!(last_error(), ERROR_WINHTTP_UNRECOGNIZED_SCHEME);
            let reject = ICU_REJECT_USERPWD;
            assert_eq!(WinHttpCrackUrl(url.as_ptr(), 0, reject, &mut d), 0);
            assert_eq!(last_error(), ERROR_WINHTTP_INVALID_URL);
            d.struct_size = 100;
            assert_eq!(WinHttpCrackUrl(plain.as_ptr(), 0, 0, &mut d), 0);
            assert_eq!(last_error(), ERROR_INVALID_PARAMETER);
        }

        #[test]
        fn urls_are_cracked_into_buffers() {
            victory_loader::teb::attach_current_thread();
            let url = wide("https://user:pw@host.example:8443/p/a?q=1");
            let mut buffers = [[0u16; 32]; 6];
            // SAFETY: zero is a value of every field.
            let mut c: UrlComponents = unsafe { std::mem::zeroed() };
            c.struct_size = 104;
            let [scheme, host, user, password, path, extra] = &mut buffers;
            (c.scheme, c.host) = (scheme.as_mut_ptr(), host.as_mut_ptr());
            (c.user, c.password) = (user.as_mut_ptr(), password.as_mut_ptr());
            (c.path, c.extra) = (path.as_mut_ptr(), extra.as_mut_ptr());
            (c.scheme_len, c.host_len, c.user_len) = (32, 32, 32);
            (c.password_len, c.path_len, c.extra_len) = (32, 32, 32);
            assert_eq!(WinHttpCrackUrl(url.as_ptr(), 0, 0, &mut c), 1);
            let text = |b: &[u16; 32], len: u32| {
                assert_eq!(b[len as usize], 0, "NUL-terminated");
                String::from_utf16_lossy(&b[..len as usize])
            };
            let first = [c.scheme_len, c.host_len, c.user_len];
            let rest = [c.password_len, c.path_len, c.extra_len];
            let lens = [first, rest].concat();
            let got: Vec<String> = buffers.iter().zip(lens).map(|(b, n)| text(b, n)).collect();
            assert_eq!(got, ["https", "host.example", "user", "pw", "/p/a", "?q=1"]);
            assert_eq!((c.n_scheme, c.port), (2, 8443));

            // Too small a buffer: the units needed, with the NUL.
            c.host_len = 12;
            c.scheme_len = 32;
            (c.user_len, c.password_len, c.path_len, c.extra_len) = (0, 0, 0, 0);
            assert_eq!(WinHttpCrackUrl(url.as_ptr(), 0, 0, &mut c), 0);
            assert_eq!(last_error(), ERROR_INSUFFICIENT_BUFFER);
            assert_eq!(c.host_len, 13);

            // Escapes are decoded into buffers on request.
            let escaped = wide("http://h/a%20b");
            c.host_len = 32;
            c.path_len = 32;
            assert_eq!(WinHttpCrackUrl(escaped.as_ptr(), 0, ICU_DECODE, &mut c), 1);
            assert_eq!(text(&buffers[4], c.path_len), "/a b");
        }

        #[test]
        fn requests_fail_for_want_of_a_handle() {
            victory_loader::teb::attach_current_thread();
            let null = std::ptr::null_mut();
            let none = std::ptr::null();
            let (count, list) = (std::ptr::null_mut(), std::ptr::null());
            assert!(WinHttpOpenRequest(null, none, none, none, none, list, 0).is_null());
            assert_eq!(last_error(), ERROR_INVALID_HANDLE);
            assert_eq!(WinHttpSendRequest(null, none, 0, null, 0, 0, 0), 0);
            assert_eq!(WinHttpReceiveResponse(null, null), 0);
            assert_eq!(WinHttpQueryDataAvailable(null, count), 0);
            assert_eq!(WinHttpReadData(null, null, 0, count), 0);
            assert_eq!(WinHttpWriteData(null, null, 0, count), 0);
            assert_eq!(WinHttpQueryHeaders(null, 0, none, null, count, count), 0);
            assert_eq!(WinHttpAddRequestHeaders(null, none, 0, 0), 0);
            assert_eq!(last_error(), ERROR_INVALID_HANDLE);
            // No session exists off Windows: `WinHttpOpen` fails.
            assert!(WinHttpOpen(none, 1, none, none, 0).is_null());
            assert_eq!(WinHttpSetTimeouts(null, 0, 0, 0, 0), 0);
            assert_eq!(
                WinHttpSetStatusCallback(null, 0, 0, 0),
                WINHTTP_INVALID_STATUS_CALLBACK
            );
            assert_eq!(WinHttpCloseHandle(null), 0);
            assert_eq!(last_error(), ERROR_INVALID_HANDLE);
            let mut len = 4;
            assert_eq!(WinHttpQueryOption(null, 31, null, &mut len), 0);
            assert_eq!(last_error(), ERROR_INVALID_HANDLE);
            assert_eq!(WinHttpQueryOption(null, 31, null, count), 0);
            assert_eq!(last_error(), ERROR_INVALID_PARAMETER);
        }

        #[test]
        fn ordinals_name_their_functions() {
            let m = module();
            let by = |name: &str| m.exports.iter().find(|e| e.name == name).unwrap().address;
            for (n, name) in [("#9", "htons"), ("#23", "socket"), ("#115", "WSAStartup")] {
                assert_eq!(by(n), by(name), "{n}");
            }
            let found = crate::registry::lookup("ws2_32.dll", "#151");
            assert_eq!(found, Some(by("__WSAFDIsSet")));
        }
    }
}

pub(crate) fn module() -> HleModule {
    #[cfg_attr(windows, allow(unused_mut))]
    let mut module = HleModule {
        name: "net",
        dlls: &["ws2_32.dll", "winhttp.dll"],
        exports: vec![
            hle_export!(connect),
            hle_export!(WSAConnect),
            hle_export!(WSAConnectByNameA),
            hle_export!(WSAConnectByNameW),
            hle_export!(WSAConnectByList),
            hle_export!(WSAJoinLeaf),
            hle_export!(WSAIoctl),
            hle_export!(sendto),
            hle_export!(WSASendTo),
            hle_export!(WSASendMsg),
            hle_export!(bind),
            hle_export!(getaddrinfo),
            hle_export!(GetAddrInfoW),
            hle_export!(GetAddrInfoExA),
            hle_export!(GetAddrInfoExW),
            hle_export!(gethostbyname),
            hle_export!(WSAAsyncGetHostByName),
            hle_export!(WSALookupServiceBeginA),
            hle_export!(WSALookupServiceBeginW),
            hle_export!(gethostbyaddr),
            hle_export!(WSAAsyncGetHostByAddr),
            hle_export!(getnameinfo),
            hle_export!(GetNameInfoW),
            hle_export!(WinHttpConnect),
            hle_export!(WinHttpOpen),
            hle_export!(WinHttpSetOption),
            hle_export!(WinHttpDetectAutoProxyConfigUrl),
            hle_export!(WinHttpGetProxyForUrl),
            hle_export!(WinHttpGetProxyForUrlEx),
            hle_export!(WinHttpGetProxyForUrlEx2),
            hle_export!(WinHttpGetProxySettingsEx),
            ordinal("#2", bind as *const () as usize),
            ordinal("#4", connect as *const () as usize),
            ordinal("#20", sendto as *const () as usize),
            ordinal("#51", gethostbyaddr as *const () as usize),
            ordinal("#52", gethostbyname as *const () as usize),
            ordinal("#102", WSAAsyncGetHostByAddr as *const () as usize),
            ordinal("#103", WSAAsyncGetHostByName as *const () as usize),
        ],
    };
    #[cfg(not(windows))]
    module.exports.extend(offline::exports());
    module
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use victory_pe::ImportSymbol;

    #[cfg(windows)]
    fn v4(ip: [u8; 4], port: u16) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[..2].copy_from_slice(&AF_INET.to_le_bytes());
        a[2..4].copy_from_slice(&port.to_be_bytes());
        a[4..8].copy_from_slice(&ip);
        a
    }

    // TEST-NET-1 (192.0.2.0/24): never routed, and never tried here.
    #[cfg(windows)]
    const AWAY: [u8; 4] = [192, 0, 2, 1];
    #[cfg(windows)]
    const HOME: [u8; 4] = [127, 0, 0, 1];

    #[test]
    fn blocked_name_lookups_clear_the_result() {
        let ansi = c"blocked.invalid".as_ptr();
        let wide: Vec<u16> = "blocked.invalid\0".encode_utf16().collect();
        let wide = wide.as_ptr();
        let null = std::ptr::null();
        let null_mut = std::ptr::null_mut();
        let check = |lookup: &dyn Fn(*mut *mut c_void) -> i32| {
            let mut result = std::ptr::dangling_mut::<c_void>();
            assert_eq!(lookup(&mut result), WSAHOST_NOT_FOUND);
            assert!(result.is_null());
            assert_eq!(lookup(std::ptr::null_mut()), WSAHOST_NOT_FOUND);
        };
        check(&|result| getaddrinfo(ansi, std::ptr::null(), null, result));
        check(&|result| GetAddrInfoW(wide, std::ptr::null(), null, result));
        check(&|result| {
            GetAddrInfoExA(
                ansi,
                std::ptr::null(),
                0,
                null,
                null,
                result,
                null,
                null_mut,
                null,
                std::ptr::null_mut(),
            )
        });
        check(&|result| {
            GetAddrInfoExW(
                wide,
                std::ptr::null(),
                0,
                null,
                null,
                result,
                null,
                null_mut,
                null,
                std::ptr::null_mut(),
            )
        });
    }

    // Calls the host's Winsock and compares ordinals with its exports.
    #[cfg(windows)]
    #[test]
    fn only_loopback_is_reachable() {
        // Also starts Winsock for the raw calls below.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let socket = host!("ws2_32.dll", "socket": extern "win64" fn(i32, i32, i32) -> Socket);
        let close = host!("ws2_32.dll", "closesocket": extern "win64" fn(Socket) -> i32);
        let last_error = host!("ws2_32.dll", "WSAGetLastError": extern "win64" fn() -> i32);
        let null = std::ptr::null_mut::<c_void>();

        // Connects.
        let s = socket(2, 1, 6);
        assert_ne!(s, INVALID_SOCKET);
        assert_eq!(connect(s, v4(AWAY, 80).as_ptr(), 16), SOCKET_ERROR);
        assert_eq!(last_error(), WSAENETUNREACH);
        let n = null.cast();
        assert_eq!(
            WSAConnectByNameA(
                s,
                c"example.com".as_ptr(),
                c"80".as_ptr(),
                n,
                null,
                n,
                null,
                null,
                null
            ),
            0
        );
        assert_eq!(last_error(), WSAHOST_NOT_FOUND);
        assert_eq!(connect(s, v4(HOME, port).as_ptr(), 16), 0);
        listener.accept().unwrap();
        // A stream socket sends to its vetted peer whatever `to` says.
        assert_eq!(sendto(s, b"x".as_ptr(), 1, 0, v4(AWAY, 9).as_ptr(), 16), 1);
        close(s);

        // `ConnectEx` from `WSAIoctl` is the vetted one.
        let s = socket(2, 1, 6);
        let mut f = 0usize;
        let mut size = 0u32;
        let guid = WSAID_CONNECTEX;
        let got = WSAIoctl(
            s,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast(),
            16,
            (&raw mut f).cast(),
            8,
            &mut size,
            null,
            null,
        );
        assert_eq!((got, f), (0, connect_ex as *const () as usize));
        assert_eq!(
            connect_ex(s, v4(AWAY, 80).as_ptr(), 16, null, 0, n, null),
            0
        );
        assert_eq!(last_error(), WSAENETUNREACH);
        close(s);

        // Datagram sends.
        let u = socket(2, 2, 17);
        assert_eq!(
            sendto(u, b"x".as_ptr(), 1, 0, v4(AWAY, 9).as_ptr(), 16),
            SOCKET_ERROR
        );
        assert_eq!(last_error(), WSAENETUNREACH);
        assert_eq!(
            sendto(u, b"x".as_ptr(), 1, 0, v4(HOME, port).as_ptr(), 16),
            1
        );
        close(u);

        // Forward and reverse lookups.
        let mut result = null;
        assert_eq!(
            getaddrinfo(
                c"example.com".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                &mut result
            ),
            WSAHOST_NOT_FOUND
        );
        let name: Vec<u16> = "example.com\0".encode_utf16().collect();
        assert_eq!(
            GetAddrInfoW(
                name.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                &mut result
            ),
            WSAHOST_NOT_FOUND
        );
        let mut text = [0 as c_char; 64];
        let away = v4(AWAY, 80);
        assert_eq!(
            getnameinfo(
                away.as_ptr(),
                16,
                text.as_mut_ptr(),
                64,
                std::ptr::null_mut(),
                0,
                0
            ),
            0
        );
        // SAFETY: NUL-terminated by `getnameinfo`.
        let numeric = unsafe { CStr::from_ptr(text.as_ptr()) };
        assert_eq!(numeric.to_str(), Ok("192.0.2.1"));
        assert_eq!(
            getnameinfo(
                away.as_ptr(),
                16,
                text.as_mut_ptr(),
                64,
                std::ptr::null_mut(),
                0,
                NI_NAMEREQD
            ),
            WSAHOST_NOT_FOUND
        );
        assert!(gethostbyaddr(AWAY.as_ptr().cast(), 4, 2).is_null());

        // WinHTTP.
        assert!(WinHttpConnect(null, name.as_ptr(), 443, 0).is_null());
        // SAFETY: no arguments.
        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        assert_eq!(error, ERROR_WINHTTP_CANNOT_CONNECT);
        assert_eq!(
            WinHttpGetProxyForUrlEx(null, name.as_ptr(), std::ptr::null(), 0),
            ERROR_WINHTTP_AUTODETECTION_FAILED
        );

        // The ordinals we override name the functions they stand for.
        let m = module();
        for e in m.exports.iter().filter(|e| e.name.starts_with('#')) {
            let named = m
                .exports
                .iter()
                .find(|n| n.address == e.address && !n.name.starts_with('#'))
                .unwrap();
            let by_ordinal = ImportSymbol::Ordinal(e.name[1..].parse().unwrap());
            assert_eq!(
                crate::HostPolicy::default().resolve("ws2_32.dll", &by_ordinal),
                crate::host::function("ws2_32.dll", named.name),
                "{} is not {}",
                e.name,
                named.name
            );
        }
        // Every override names a real export of its DLL. Some exports only
        // exist on newer Windows (WinHttpGetProxySettingsEx is absent from
        // Windows 10's winhttp.dll); the HLE supplies those itself, so skip
        // them only when the host really lacks them.
        const NEWER_WINDOWS_ONLY: &[&str] = &["WinHttpGetProxySettingsEx"];
        for e in m.exports.iter().filter(|e| !e.name.starts_with('#')) {
            let dll = if e.name.starts_with("WinHttp") {
                "winhttp.dll"
            } else {
                "ws2_32.dll"
            };
            let present = crate::host::function(dll, e.name).is_some();
            if !present && NEWER_WINDOWS_ONLY.contains(&e.name) {
                continue;
            }
            assert!(present, "{dll} lacks {}", e.name);
        }
    }
}
