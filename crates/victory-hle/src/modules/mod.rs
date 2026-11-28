//! Implementations, one module per area of the console API.
//!
//! Adding an API: write an `extern "system"` function named exactly like
//! the import, then list it with `hle_export!` in the module's `module()`.
//! Run `victory census` over your titles to see what is still missing.
//!
//! Planned areas (driven by census results, not by completeness):
//! `file` (package paths), `thread` (TLS callbacks for title threads),
//! `xaudio2`, `xstore` stubs.

pub mod apu;
pub mod audio;
#[cfg(not(windows))]
pub mod bcrypt;
#[cfg(not(windows))]
pub mod com;
#[cfg(not(windows))]
pub mod crypt32;
pub mod d3d12x;
pub mod display;
pub mod dsp;
pub mod dstorage;
#[cfg(not(windows))]
pub mod etw;
#[cfg(windows)]
pub mod files;
pub mod gameinput;
pub mod kernel;
pub mod lifecycle;
pub mod media;
#[cfg(not(windows))]
pub mod msvcp;
#[cfg(not(windows))]
pub mod msvcp_io;
pub mod net;
#[cfg(not(windows))]
pub mod oleaut32;
pub mod rpcrt4;
pub mod speech;
pub mod storage;
#[cfg(not(windows))]
pub mod wer;
#[cfg(not(windows))]
pub mod window;
#[cfg(not(windows))]
pub mod winrt;
pub mod xasync;
#[cfg(not(windows))]
pub mod xaudio2;
pub mod xg;
pub mod xgame;
pub mod xgameruntime;
pub mod xgamesave;
pub mod xgameui;
#[cfg(not(windows))]
pub mod ucrt;
#[cfg(not(windows))]
pub mod win32;
#[cfg(windows)]
pub mod xmem;
#[cfg(not(windows))]
#[path = "xmem_sections.rs"]
pub mod xmem;
pub mod xnetworking;
pub mod xpackage;
pub mod xstore;
pub mod xsystem;
pub mod xuser;

use crate::HleModule;

pub(crate) fn all() -> Vec<HleModule> {
    let mut all = vec![
        kernel::module(),
        xgameruntime::module(),
        gameinput::module(),
        d3d12x::module(),
        audio::module(),
        dsp::module(),
        xg::module(),
    ];
    all.push(apu::module());
    all.push(media::module());
    all.push(dstorage::module());
    #[cfg(windows)]
    all.push(files::module());
    all.push(lifecycle::module());
    all.push(net::module());
    all.push(rpcrt4::module());
    all.push(xmem::module());
    // `advapi32.dll` exports the event tracing functions too.
    #[cfg_attr(windows, allow(unused_mut))]
    let mut system = xsystem::module();
    #[cfg(not(windows))]
    system.exports.extend(etw::exports());
    all.push(system);
    #[cfg(not(windows))]
    all.push(msvcp::module());
    #[cfg(not(windows))]
    all.push(ucrt::module());
    #[cfg(not(windows))]
    all.push(bcrypt::module());
    #[cfg(not(windows))]
    all.push(com::module());
    #[cfg(not(windows))]
    all.push(xaudio2::module());
    #[cfg(not(windows))]
    all.push(wer::module());
    #[cfg(not(windows))]
    all.push(etw::module());
    #[cfg(not(windows))]
    all.push(crypt32::module());
    #[cfg(not(windows))]
    all.push(oleaut32::module());
    #[cfg(not(windows))]
    all.push(winrt::module());
    #[cfg(not(windows))]
    all.push(window::module());
    #[cfg(not(windows))]
    all.push(win32::module());
    all
}
