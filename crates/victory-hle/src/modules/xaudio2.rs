//! XAudio2 off Windows (`xaudio2_9.dll`; on Windows the host's DLL serves
//! the title, see `host.rs`): our own engine and voices, whose mixed output
//! goes to a [`Sink`]. The only sink yet is a null sink that discards what
//! it is given, so the title hears silence, but every callback and every
//! clock it relies on runs: buffers are consumed at the voices' rates, one
//! pass per quantum (10 ms, or 1024 frames with `XAUDIO2_1024_QUANTUM`) on
//! an engine thread of ours paced by the host clock. The SDL3 audio stream
//! becomes the sink at M3 (`set_sink_factory`), without touching the engine.
//!
//! What it leaves out: operation sets are applied at once (`CommitChanges`
//! does nothing); sends and submix voices are stored but every source voice
//! mixes into the mastering voice; effects and filters are stored, not
//! applied; resampling is nearest-neighbour; PCM and float formats only (no
//! ADPCM, XMA or WMA); `XAUDIO2_STOP_ENGINE_WHEN_IDLE` is ignored.
#![allow(non_snake_case)]
#![allow(non_camel_case_types)]
// Title code calls these through its import table and the vtables, passing
// pointers the real API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
// Windows' own type names and signatures, as they are.
#![allow(clippy::upper_case_acronyms)]
#![allow(clippy::too_many_arguments)]

use std::cell::Cell;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::xasync::{E_INVALIDARG, E_NOTIMPL};
use super::xgameruntime::{Guid, HRESULT, S_OK};
use crate::{HleExport, HleModule, hle_export};

type BOOL = i32;

pub const XAUDIO2_E_INVALID_CALL: HRESULT = 0x8896_0001_u32 as i32;
pub const XAUDIO2_E_DEVICE_INVALIDATED: HRESULT = 0x8896_0004_u32 as i32;
const E_NOINTERFACE: HRESULT = 0x8000_4002_u32 as i32;
const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;

/// `XAudio2Create`'s flags (`XAUDIO2_DEBUG_ENGINE` 1 and
/// `XAUDIO2_STOP_ENGINE_WHEN_IDLE` 0x2000 are ignored).
const XAUDIO2_1024_QUANTUM: u32 = 0x8000;
/// A source voice's flags.
const XAUDIO2_VOICE_NOPITCH: u32 = 2;
/// `GetState`'s flags.
const XAUDIO2_VOICE_NOSAMPLESPLAYED: u32 = 0x100;
/// `XAUDIO2_BUFFER`'s flags.
const XAUDIO2_END_OF_STREAM: u32 = 0x40;
const XAUDIO2_LOOP_INFINITE: u32 = 255;
const XAUDIO2_MAX_LOOP_COUNT: u32 = 254;
const XAUDIO2_MAX_QUEUED_BUFFERS: usize = 64;
const XAUDIO2_MAX_FREQ_RATIO: f32 = 1024.0;
const XAUDIO2_MIN_FREQ_RATIO: f32 = 1.0 / 1024.0;
const XAUDIO2_DEFAULT_FREQ_RATIO: f32 = 2.0;
const XAUDIO2_MAX_VOLUME_LEVEL: f32 = 16_777_216.0;
const XAUDIO2_QUANTUM_DENOMINATOR: u32 = 100;
const XAUDIO2_MIN_SAMPLE_RATE: u32 = 1000;
const XAUDIO2_MAX_SAMPLE_RATE: u32 = 200_000;
const XAUDIO2_MAX_AUDIO_CHANNELS: u32 = 64;
/// The most channels a source voice's format may have.
const MAX_SOURCE_CHANNELS: u16 = 8;

const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
const KSDATAFORMAT_SUBTYPE_PCM: [u8; 16] = guid(
    0x0000_0001,
    0x0000,
    0x0010,
    [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
);
const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: [u8; 16] = guid(
    0x0000_0003,
    0x0000,
    0x0010,
    [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
);

const IID_IUNKNOWN: Guid = Guid::new(0, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_IXAUDIO2: Guid = Guid::new(
    0x2B02_E3CF,
    0x2E0B,
    0x4EC3,
    [0xBE, 0x45, 0x1B, 0x2A, 0x3F, 0xE7, 0x21, 0x0D],
);

const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let (a, b, c) = (a.to_le_bytes(), b.to_le_bytes(), c.to_le_bytes());
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Logs `message` the first time `what` is seen.
fn warn_once(what: &str, message: &str) {
    static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let mut seen = lock(&SEEN);
    if !seen.iter().any(|s| s == what) {
        tracing::warn!(what, "{message}");
        seen.push(what.to_owned());
    }
}

thread_local! {
    /// Set on the engine thread while it is inside a pass, where title
    /// callbacks run.
    static IN_PASS: Cell<bool> = const { Cell::new(false) };
}

// The structures.

#[repr(C, packed(2))]
#[derive(Debug, Clone, Copy)]
pub struct WAVEFORMATEX {
    pub format_tag: u16,
    pub channels: u16,
    pub samples_per_sec: u32,
    pub avg_bytes_per_sec: u32,
    pub block_align: u16,
    pub bits_per_sample: u16,
    pub cb_size: u16,
}

#[repr(C, packed(2))]
#[derive(Debug, Clone, Copy)]
pub struct WAVEFORMATEXTENSIBLE {
    pub format: WAVEFORMATEX,
    /// Valid bits per sample.
    pub samples: u16,
    pub channel_mask: u32,
    pub sub_format: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XAUDIO2_BUFFER {
    pub flags: u32,
    pub audio_bytes: u32,
    pub audio_data: *const u8,
    pub play_begin: u32,
    pub play_length: u32,
    pub loop_begin: u32,
    pub loop_length: u32,
    pub loop_count: u32,
    pub context: *mut c_void,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XAUDIO2_VOICE_STATE {
    pub current_buffer_context: *mut c_void,
    pub buffers_queued: u32,
    pub samples_played: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XAUDIO2_SEND_DESCRIPTOR {
    pub flags: u32,
    pub output_voice: *mut c_void,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XAUDIO2_VOICE_SENDS {
    pub count: u32,
    pub sends: *const XAUDIO2_SEND_DESCRIPTOR,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XAUDIO2_PERFORMANCE_DATA {
    pub audio_cycles_since_last_query: u64,
    pub total_cycles_since_last_query: u64,
    pub minimum_cycles_per_quantum: u32,
    pub maximum_cycles_per_quantum: u32,
    pub memory_usage_in_bytes: u32,
    pub current_latency_in_samples: u32,
    pub glitches_since_engine_started: u32,
    pub active_source_voice_count: u32,
    pub total_source_voice_count: u32,
    pub active_submix_voice_count: u32,
    pub active_resampler_count: u32,
    pub active_matrix_mix_count: u32,
    pub active_xma_source_voices: u32,
    pub active_xma_streams: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct XAUDIO2_FILTER_PARAMETERS {
    pub type_: u32,
    pub frequency: f32,
    pub one_over_q: f32,
}

/// `LowPassFilter` at full bandwidth: what a voice's filter is until set.
const DEFAULT_FILTER: XAUDIO2_FILTER_PARAMETERS = XAUDIO2_FILTER_PARAMETERS {
    type_: 0,
    frequency: 1.0,
    one_over_q: 1.0,
};

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XAUDIO2_VOICE_DETAILS {
    pub creation_flags: u32,
    pub active_flags: u32,
    pub input_channels: u32,
    pub input_sample_rate: u32,
}

// The sink.

/// Where the mastering voice's mix goes, one pass at a time: interleaved
/// frames of the mastering voice's channels in [-1, 1].
pub trait Sink: Send {
    fn channels(&self) -> u32;
    fn rate(&self) -> u32;
    fn write(&mut self, interleaved: &[f32]);
}

/// Discards everything: the title hears silence.
struct NullSink;

impl Sink for NullSink {
    fn channels(&self) -> u32 {
        2
    }

    fn rate(&self) -> u32 {
        48_000
    }

    fn write(&mut self, _interleaved: &[f32]) {}
}

fn null_sink() -> Box<dyn Sink> {
    Box::new(NullSink)
}

static SINK_FACTORY: Mutex<fn() -> Box<dyn Sink>> = Mutex::new(null_sink);

/// Sets what makes each engine's sink (one per mastering voice); the host
/// calls it before the title starts. The default makes a null sink.
pub fn set_sink_factory(f: fn() -> Box<dyn Sink>) {
    *lock(&SINK_FACTORY) = f;
}

fn make_sink() -> Box<dyn Sink> {
    let factory = *lock(&SINK_FACTORY);
    factory()
}

// Title callbacks.

/// Method `index` of the COM-style object at `object`.
///
/// # Safety
///
/// `object` must point at an object whose first word points at a table
/// with at least `index + 1` function addresses.
unsafe fn slot(object: usize, index: usize) -> usize {
    // SAFETY: as the caller promises.
    unsafe { *(*(object as *const *const usize)).add(index) }
}

/// What a voice callback is told, in `IXAudio2VoiceCallback`'s slot order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    PassStart(u32),
    PassEnd,
    StreamEnd,
    BufferStart(usize),
    BufferEnd(usize),
    LoopEnd(usize),
}

/// Tells the title's `IXAudio2VoiceCallback` at `callback` of `event`, with
/// no lock of ours held.
fn notify(callback: usize, event: Event) {
    type Bare = extern "win64" fn(usize);
    type WithBytes = extern "win64" fn(usize, u32);
    type WithContext = extern "win64" fn(usize, usize);
    // SAFETY: the title gave us an `IXAudio2VoiceCallback`, whose table has
    // seven slots; each is called with its own signature.
    unsafe {
        let bare = |index| std::mem::transmute::<usize, Bare>(slot(callback, index));
        let with = |index| std::mem::transmute::<usize, WithContext>(slot(callback, index));
        match event {
            Event::PassStart(bytes) => {
                std::mem::transmute::<usize, WithBytes>(slot(callback, 0))(callback, bytes)
            }
            Event::PassEnd => bare(1)(callback),
            Event::StreamEnd => bare(2)(callback),
            Event::BufferStart(context) => with(3)(callback, context),
            Event::BufferEnd(context) => with(4)(callback, context),
            Event::LoopEnd(context) => with(5)(callback, context),
        }
    }
}

/// Calls slot `index` (0 `OnProcessingPassStart`, 1 `OnProcessingPassEnd`)
/// of the title's `IXAudio2EngineCallback` at `callback`.
fn notify_engine(callback: usize, index: usize) {
    // SAFETY: the title registered an `IXAudio2EngineCallback`; both slots
    // take only `this`.
    unsafe {
        let f = std::mem::transmute::<usize, extern "win64" fn(usize)>(slot(callback, index));
        f(callback);
    }
}

// Formats.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SampleKind {
    U8,
    I16,
    I24,
    I32,
    F32,
}

#[derive(Debug, Clone, Copy)]
struct Format {
    tag: u16,
    kind: SampleKind,
    channels: u16,
    rate: u32,
    block_align: u16,
    bits: u16,
}

impl Format {
    /// What `CreateSourceVoice` accepts, or `None`.
    ///
    /// # Safety
    ///
    /// `format` must point at a `WAVEFORMATEX`, followed by the rest of a
    /// `WAVEFORMATEXTENSIBLE` when its tag says so.
    unsafe fn read(format: *const WAVEFORMATEX) -> Option<Format> {
        // SAFETY: as the caller promises.
        let base = unsafe { format.read_unaligned() };
        let tag = base.format_tag;
        let bits = base.bits_per_sample;
        let kind = match tag {
            WAVE_FORMAT_PCM => pcm_kind(bits)?,
            WAVE_FORMAT_IEEE_FLOAT if bits == 32 => SampleKind::F32,
            WAVE_FORMAT_EXTENSIBLE if base.cb_size >= 22 => {
                // SAFETY: the tag and size say the extension follows.
                let ext = unsafe { format.cast::<WAVEFORMATEXTENSIBLE>().read_unaligned() };
                if ext.samples > bits {
                    return None;
                }
                match ext.sub_format {
                    KSDATAFORMAT_SUBTYPE_PCM => pcm_kind(bits)?,
                    KSDATAFORMAT_SUBTYPE_IEEE_FLOAT if bits == 32 => SampleKind::F32,
                    _ => return None,
                }
            }
            _ => return None,
        };
        let (channels, rate, block_align) = (base.channels, base.samples_per_sec, base.block_align);
        let valid = (1..=MAX_SOURCE_CHANNELS).contains(&channels)
            && (XAUDIO2_MIN_SAMPLE_RATE..=XAUDIO2_MAX_SAMPLE_RATE).contains(&rate)
            && u32::from(block_align) == u32::from(channels) * u32::from(bits) / 8;
        valid.then_some(Format {
            tag,
            kind,
            channels,
            rate,
            block_align,
            bits,
        })
    }

    fn sample_bytes(&self) -> usize {
        usize::from(self.bits / 8)
    }
}

fn pcm_kind(bits: u16) -> Option<SampleKind> {
    match bits {
        8 => Some(SampleKind::U8),
        16 => Some(SampleKind::I16),
        24 => Some(SampleKind::I24),
        32 => Some(SampleKind::I32),
        _ => None,
    }
}

/// One sample of `kind` from its little-endian bytes, in [-1, 1].
fn decode(kind: SampleKind, b: &[u8]) -> f32 {
    match kind {
        SampleKind::U8 => (f32::from(b[0]) - 128.0) / 128.0,
        SampleKind::I16 => f32::from(i16::from_le_bytes([b[0], b[1]])) / 32_768.0,
        SampleKind::I24 => (i32::from_le_bytes([0, b[0], b[1], b[2]]) >> 8) as f32 / 8_388_608.0,
        SampleKind::I32 => i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f32 / 2_147_483_648.0,
        SampleKind::F32 => f32::from_le_bytes([b[0], b[1], b[2], b[3]]),
    }
}

/// Reads frames `first..first + n` of the title's buffer at `data` into
/// `out`, `format.channels` samples a frame.
fn read_frames(format: &Format, data: *const u8, first: u32, n: u32, out: &mut [f32]) {
    let align = usize::from(format.block_align);
    let size = format.sample_bytes();
    // SAFETY: `SubmitSourceBuffer` checked that the frames lie within the
    // buffer's `audio_bytes`, which the title keeps until `OnBufferEnd`.
    let bytes =
        unsafe { std::slice::from_raw_parts(data.add(first as usize * align), n as usize * align) };
    for (frame, samples) in bytes
        .chunks_exact(align)
        .zip(out.chunks_exact_mut(usize::from(format.channels)))
    {
        for (c, sample) in samples.iter_mut().enumerate() {
            *sample = decode(format.kind, &frame[c * size..(c + 1) * size]);
        }
    }
}

/// The output matrix a voice has until one is set, `matrix[dst * src +
/// src_channel]`.
fn default_matrix(src: u32, dst: u32) -> Vec<f32> {
    let (s, d) = (src as usize, dst as usize);
    let mut m = vec![0.0; s * d];
    if s == 1 {
        m.fill(1.0);
    } else if s == 6 && d == 2 {
        const HALF: f32 = std::f32::consts::FRAC_1_SQRT_2;
        m[0] = 1.0;
        m[2] = HALF;
        m[4] = HALF;
        m[s + 1] = 1.0;
        m[s + 2] = HALF;
        m[s + 5] = HALF;
    } else {
        // Identity for equal counts; otherwise the first channels.
        for i in 0..s.min(d) {
            m[i * s + i] = 1.0;
        }
    }
    m
}

// Voices.

/// What every voice kind knows of itself.
pub struct Head {
    engine: Weak<Inner>,
    creation_flags: u32,
    input_channels: u32,
    input_sample_rate: u32,
}

impl Head {
    /// The mastering voice's channels, the destination of every voice's
    /// output matrix.
    fn output_channels(&self) -> Option<u32> {
        let inner = self.engine.upgrade()?;
        let mastering = lock(&inner.mastering);
        mastering.as_ref().map(|m| m.head.input_channels)
    }
}

/// A voice's levels, stored as set.
pub struct Levels {
    volume: f32,
    channel_volumes: Vec<f32>,
    matrix: Option<Vec<f32>>,
    filter: XAUDIO2_FILTER_PARAMETERS,
    /// `SetOutputVoices`' destinations: stored, not followed (every source
    /// mixes into the mastering voice).
    sends: Vec<usize>,
}

impl Levels {
    fn new(channels: u32) -> Levels {
        Levels {
            volume: 1.0,
            channel_volumes: vec![1.0; channels as usize],
            matrix: None,
            filter: DEFAULT_FILTER,
            sends: Vec::new(),
        }
    }
}

/// The three voice kinds, for the 19 methods they share.
pub trait Voice: Send + Sync + Sized + 'static {
    /// The mastering voice has no output.
    const MASTERING: bool;
    fn head(&self) -> &Head;
    fn levels<R>(&self, f: impl FnOnce(&mut Levels) -> R) -> R;
    fn sample_rate(&self) -> u32 {
        self.head().input_sample_rate
    }
    /// Takes the voice out of its engine and returns the engine's reference
    /// to it.
    fn detach(this: *const Self) -> Option<Arc<Self>>;
}

struct Queued {
    /// The title's description; its audio bytes are read in place.
    buffer: XAUDIO2_BUFFER,
    /// The next frame to play, from the buffer's start.
    position: u32,
    loops_left: u32,
    started: bool,
    play_end: u32,
    loop_begin: u32,
    loop_end: u32,
}

// SAFETY: the pointers are the title's, which it keeps valid until the
// buffer ends, whatever thread reads them.
unsafe impl Send for Queued {}

impl Queued {
    /// The frames left to play, at most `limit`.
    fn frames_left(&self, limit: u64) -> u64 {
        if self.loops_left == XAUDIO2_LOOP_INFINITE {
            return limit;
        }
        let position = u64::from(self.position);
        let left = if self.loops_left == 0 {
            u64::from(self.play_end).saturating_sub(position)
        } else {
            let length = u64::from(self.loop_end - self.loop_begin);
            u64::from(self.loop_end).saturating_sub(position)
                + u64::from(self.loops_left - 1) * length
                + u64::from(self.play_end).saturating_sub(u64::from(self.loop_begin))
        };
        left.min(limit)
    }
}

struct State {
    format: Format,
    queue: VecDeque<Queued>,
    started: bool,
    ratio: f32,
    max_ratio: f32,
    levels: Levels,
    samples_played: u64,
    /// The position within the current source frame, in frames.
    accumulator: f64,
    destroyed: bool,
    callback: Option<usize>,
}

#[repr(C)]
pub struct Source {
    vtable: &'static SourceMethods,
    head: Head,
    state: Mutex<State>,
}

#[repr(C)]
pub struct Submix {
    vtable: &'static VoiceMethods<Submix>,
    head: Head,
    levels: Mutex<Levels>,
}

#[repr(C)]
pub struct Mastering {
    vtable: &'static MasteringMethods,
    head: Head,
    levels: Mutex<Levels>,
}

impl Voice for Source {
    const MASTERING: bool = false;

    fn head(&self) -> &Head {
        &self.head
    }

    fn levels<R>(&self, f: impl FnOnce(&mut Levels) -> R) -> R {
        f(&mut lock(&self.state).levels)
    }

    fn sample_rate(&self) -> u32 {
        lock(&self.state).format.rate
    }

    fn detach(this: *const Self) -> Option<Arc<Self>> {
        // SAFETY: a live voice of ours.
        let voice = unsafe { &*this };
        lock(&voice.state).destroyed = true;
        let inner = voice.head.engine.upgrade()?;
        let mut sources = lock(&inner.sources);
        let at = sources.iter().position(|s| Arc::as_ptr(s) == this)?;
        Some(sources.remove(at))
    }
}

impl Voice for Submix {
    const MASTERING: bool = false;

    fn head(&self) -> &Head {
        &self.head
    }

    fn levels<R>(&self, f: impl FnOnce(&mut Levels) -> R) -> R {
        f(&mut lock(&self.levels))
    }

    fn detach(this: *const Self) -> Option<Arc<Self>> {
        // SAFETY: a live voice of ours.
        let inner = unsafe { &*this }.head.engine.upgrade()?;
        let mut submixes = lock(&inner.submixes);
        let at = submixes.iter().position(|s| Arc::as_ptr(s) == this)?;
        Some(submixes.remove(at))
    }
}

impl Voice for Mastering {
    const MASTERING: bool = true;

    fn head(&self) -> &Head {
        &self.head
    }

    fn levels<R>(&self, f: impl FnOnce(&mut Levels) -> R) -> R {
        f(&mut lock(&self.levels))
    }

    fn detach(this: *const Self) -> Option<Arc<Self>> {
        // SAFETY: a live voice of ours.
        let inner = unsafe { &*this }.head.engine.upgrade()?;
        let mut mastering = lock(&inner.mastering);
        if !mastering.as_ref().is_some_and(|m| Arc::as_ptr(m) == this) {
            return None;
        }
        if !lock(&inner.sources).is_empty() {
            warn_once(
                "DestroyVoice(mastering)",
                "XAudio2: the mastering voice was destroyed before its source voices",
            );
        }
        mastering.take()
    }
}

// The engine.

#[derive(Default)]
struct Pass {
    active: bool,
    generation: u64,
}

struct Inner {
    mastering: Mutex<Option<Arc<Mastering>>>,
    sources: Mutex<Vec<Arc<Source>>>,
    submixes: Mutex<Vec<Arc<Submix>>>,
    /// The title's `IXAudio2EngineCallback`s.
    callbacks: Mutex<Vec<usize>>,
    running: AtomicBool,
    /// `XAUDIO2_1024_QUANTUM` was asked for.
    quantum_1024: bool,
    /// Frames per pass at the mastering rate; 0 before the mastering voice.
    quantum_frames: AtomicU32,
    stop: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
    pass: Mutex<Pass>,
    pass_done: Condvar,
}

impl Inner {
    /// Returns once the engine thread is not inside a pass begun before.
    fn wait_for_pass(&self) {
        if IN_PASS.get() {
            return;
        }
        let pass = lock(&self.pass);
        let generation = pass.generation;
        let _pass = self
            .pass_done
            .wait_while(pass, |p| p.active && p.generation == generation)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

#[repr(C)]
pub struct Engine {
    vtable: &'static EngineMethods,
    refs: AtomicU32,
    inner: Arc<Inner>,
}

/// What the engine thread mixes with.
struct Mixer {
    sink: Box<dyn Sink>,
    channels: u32,
    rate: u32,
    quantum: u32,
    mix: Vec<f32>,
    scratch: Vec<f32>,
}

fn engine_thread(inner: Arc<Inner>, mut mixer: Mixer) {
    victory_loader::teb::attach_current_thread();
    let start = Instant::now();
    let (quantum, rate) = (u128::from(mixer.quantum), u128::from(mixer.rate));
    let due = |n: u64| {
        start + Duration::from_nanos((u128::from(n) * quantum * 1_000_000_000 / rate) as u64)
    };
    let mut done = 0u64;
    while !inner.stop.load(Ordering::Acquire) {
        let now = Instant::now();
        let next = due(done);
        if now < next {
            std::thread::sleep(next - now);
            continue;
        }
        // Late passes are caught up, never skipped, a few at a time.
        for _ in 0..4 {
            if inner.stop.load(Ordering::Acquire) || Instant::now() < due(done) {
                break;
            }
            pass(&inner, &mut mixer);
            done += 1;
        }
    }
}

fn pass(inner: &Inner, mixer: &mut Mixer) {
    lock(&inner.pass).active = true;
    if inner.running.load(Ordering::Acquire) {
        IN_PASS.set(true);
        let callbacks = lock(&inner.callbacks).clone();
        for &callback in &callbacks {
            notify_engine(callback, 0);
        }
        let mastered = lock(&inner.mastering).is_some();
        if mastered {
            mixer.mix.fill(0.0);
            let sources = lock(&inner.sources).clone();
            for source in &sources {
                process(source, mixer);
            }
            drop(sources);
            for sample in &mut mixer.mix {
                *sample = sample.clamp(-1.0, 1.0);
            }
            mixer.sink.write(&mixer.mix);
        }
        for &callback in &callbacks {
            notify_engine(callback, 1);
        }
        IN_PASS.set(false);
    }
    {
        let mut pass = lock(&inner.pass);
        pass.active = false;
        pass.generation += 1;
    }
    inner.pass_done.notify_all();
}

/// One pass of one source voice: its callback told, its queue consumed and
/// mixed in.
fn process(source: &Source, mixer: &mut Mixer) {
    let (callback, frames, accumulator, step, lacking) = {
        let state = lock(&source.state);
        if state.destroyed || !state.started {
            return;
        }
        let step = f64::from(state.format.rate) * f64::from(state.ratio) / f64::from(mixer.rate);
        let frames = (state.accumulator + step * f64::from(mixer.quantum)).floor() as u64;
        let mut available = 0u64;
        for queued in &state.queue {
            if available >= frames {
                break;
            }
            available += queued.frames_left(frames - available);
        }
        let lacking = frames.saturating_sub(available) * u64::from(state.format.block_align);
        (state.callback, frames, state.accumulator, step, lacking)
    };
    if let Some(callback) = callback {
        notify(
            callback,
            Event::PassStart(lacking.min(u64::from(u32::MAX)) as u32),
        );
    }
    let mut events = Vec::new();
    {
        let mut state = lock(&source.state);
        if !state.destroyed && state.started {
            let channels = usize::from(state.format.channels);
            mixer.scratch.clear();
            mixer.scratch.resize(frames as usize * channels, 0.0);
            consume(&mut state, frames, &mut mixer.scratch, &mut events);
            state.accumulator = accumulator + step * f64::from(mixer.quantum) - frames as f64;
            mix_into(&state, frames, accumulator, step, mixer);
        }
    }
    if let Some(callback) = callback {
        for &event in &events {
            notify(callback, event);
        }
        notify(callback, Event::PassEnd);
    }
}

/// Takes `frames` frames off the voice's queue into `out` (zeros where it
/// runs dry), recording the buffer events in the order they happen.
fn consume(state: &mut State, mut frames: u64, out: &mut [f32], events: &mut Vec<Event>) {
    let channels = usize::from(state.format.channels);
    let mut written = 0usize;
    while frames > 0 {
        let Some(front) = state.queue.front_mut() else {
            break;
        };
        let context = front.buffer.context as usize;
        if !front.started {
            front.started = true;
            events.push(Event::BufferStart(context));
        }
        let end = if front.loops_left > 0 {
            front.loop_end
        } else {
            front.play_end
        };
        let n = frames.min(u64::from(end.saturating_sub(front.position))) as u32;
        read_frames(
            &state.format,
            front.buffer.audio_data,
            front.position,
            n,
            &mut out[written * channels..],
        );
        front.position += n;
        written += n as usize;
        frames -= u64::from(n);
        state.samples_played += u64::from(n);
        if front.position < end {
            continue;
        }
        if front.loops_left > 0 {
            front.position = front.loop_begin;
            if front.loops_left != XAUDIO2_LOOP_INFINITE {
                front.loops_left -= 1;
            }
            events.push(Event::LoopEnd(context));
        } else {
            let flags = front.buffer.flags;
            state.queue.pop_front();
            events.push(Event::BufferEnd(context));
            if flags & XAUDIO2_END_OF_STREAM != 0 {
                events.push(Event::StreamEnd);
            }
        }
    }
}

/// Adds the pass's `frames` source frames (in `mixer.scratch`) to the mix,
/// nearest-neighbour resampled to the quantum.
fn mix_into(state: &State, frames: u64, accumulator: f64, step: f64, mixer: &mut Mixer) {
    if frames == 0 {
        return;
    }
    let src = usize::from(state.format.channels);
    let dst = mixer.channels as usize;
    let levels = &state.levels;
    let gains: Vec<f32> = levels
        .channel_volumes
        .iter()
        .map(|v| levels.volume * v)
        .collect();
    let default;
    let matrix = match &levels.matrix {
        Some(m) if m.len() == src * dst => m.as_slice(),
        _ => {
            default = default_matrix(src as u32, mixer.channels);
            default.as_slice()
        }
    };
    let last = frames as usize - 1;
    for (i, out) in mixer.mix.chunks_exact_mut(dst).enumerate() {
        let at = ((accumulator + i as f64 * step).floor() as usize).min(last);
        let input = &mixer.scratch[at * src..(at + 1) * src];
        for (o, sample) in out.iter_mut().enumerate() {
            let row = &matrix[o * src..(o + 1) * src];
            *sample += row
                .iter()
                .zip(input)
                .zip(&gains)
                .map(|((m, x), g)| m * x * g)
                .sum::<f32>();
        }
    }
}

// The vtables.

#[repr(C)]
struct EngineMethods {
    query_interface: extern "win64" fn(*mut Engine, *const Guid, *mut *mut c_void) -> HRESULT,
    add_ref: extern "win64" fn(*mut Engine) -> u32,
    release: extern "win64" fn(*mut Engine) -> u32,
    register_for_callbacks: extern "win64" fn(*mut Engine, *mut c_void) -> HRESULT,
    unregister_for_callbacks: extern "win64" fn(*mut Engine, *mut c_void),
    create_source_voice: extern "win64" fn(
        *mut Engine,
        *mut *mut c_void,
        *const WAVEFORMATEX,
        u32,
        f32,
        *mut c_void,
        *const XAUDIO2_VOICE_SENDS,
        *const c_void,
    ) -> HRESULT,
    create_submix_voice: extern "win64" fn(
        *mut Engine,
        *mut *mut c_void,
        u32,
        u32,
        u32,
        u32,
        *const XAUDIO2_VOICE_SENDS,
        *const c_void,
    ) -> HRESULT,
    create_mastering_voice: extern "win64" fn(
        *mut Engine,
        *mut *mut c_void,
        u32,
        u32,
        u32,
        *const u16,
        *const c_void,
        u32,
    ) -> HRESULT,
    start_engine: extern "win64" fn(*mut Engine) -> HRESULT,
    stop_engine: extern "win64" fn(*mut Engine),
    commit_changes: extern "win64" fn(*mut Engine, u32) -> HRESULT,
    get_performance_data: extern "win64" fn(*mut Engine, *mut XAUDIO2_PERFORMANCE_DATA),
    set_debug_configuration: extern "win64" fn(*mut Engine, *const c_void, *mut c_void),
}

static ENGINE_METHODS: EngineMethods = EngineMethods {
    query_interface,
    add_ref,
    release,
    register_for_callbacks,
    unregister_for_callbacks,
    create_source_voice,
    create_submix_voice,
    create_mastering_voice,
    start_engine,
    stop_engine,
    commit_changes,
    get_performance_data,
    set_debug_configuration,
};

/// `IXAudio2Voice`: the 19 slots every voice has.
#[repr(C)]
struct VoiceMethods<V> {
    get_voice_details: extern "win64" fn(*mut V, *mut XAUDIO2_VOICE_DETAILS),
    set_output_voices: extern "win64" fn(*mut V, *const XAUDIO2_VOICE_SENDS) -> HRESULT,
    set_effect_chain: extern "win64" fn(*mut V, *const c_void) -> HRESULT,
    enable_effect: extern "win64" fn(*mut V, u32, u32) -> HRESULT,
    disable_effect: extern "win64" fn(*mut V, u32, u32) -> HRESULT,
    get_effect_state: extern "win64" fn(*mut V, u32, *mut BOOL),
    set_effect_parameters: extern "win64" fn(*mut V, u32, *const c_void, u32, u32) -> HRESULT,
    get_effect_parameters: extern "win64" fn(*mut V, u32, *mut c_void, u32) -> HRESULT,
    set_filter_parameters:
        extern "win64" fn(*mut V, *const XAUDIO2_FILTER_PARAMETERS, u32) -> HRESULT,
    get_filter_parameters: extern "win64" fn(*mut V, *mut XAUDIO2_FILTER_PARAMETERS),
    set_output_filter_parameters:
        extern "win64" fn(*mut V, *mut c_void, *const XAUDIO2_FILTER_PARAMETERS, u32) -> HRESULT,
    get_output_filter_parameters:
        extern "win64" fn(*mut V, *mut c_void, *mut XAUDIO2_FILTER_PARAMETERS),
    set_volume: extern "win64" fn(*mut V, f32, u32) -> HRESULT,
    get_volume: extern "win64" fn(*mut V, *mut f32),
    set_channel_volumes: extern "win64" fn(*mut V, u32, *const f32, u32) -> HRESULT,
    get_channel_volumes: extern "win64" fn(*mut V, u32, *mut f32),
    set_output_matrix: extern "win64" fn(*mut V, *mut c_void, u32, u32, *const f32, u32) -> HRESULT,
    get_output_matrix: extern "win64" fn(*mut V, *mut c_void, u32, u32, *mut f32),
    destroy_voice: extern "win64" fn(*mut V),
}

const fn voice_methods<V: Voice>() -> VoiceMethods<V> {
    VoiceMethods {
        get_voice_details: get_voice_details::<V>,
        set_output_voices: set_output_voices::<V>,
        set_effect_chain: set_effect_chain::<V>,
        enable_effect: enable_effect::<V>,
        disable_effect: disable_effect::<V>,
        get_effect_state: get_effect_state::<V>,
        set_effect_parameters: set_effect_parameters::<V>,
        get_effect_parameters: get_effect_parameters::<V>,
        set_filter_parameters: set_filter_parameters::<V>,
        get_filter_parameters: get_filter_parameters::<V>,
        set_output_filter_parameters: set_output_filter_parameters::<V>,
        get_output_filter_parameters: get_output_filter_parameters::<V>,
        set_volume: set_volume::<V>,
        get_volume: get_volume::<V>,
        set_channel_volumes: set_channel_volumes::<V>,
        get_channel_volumes: get_channel_volumes::<V>,
        set_output_matrix: set_output_matrix::<V>,
        get_output_matrix: get_output_matrix::<V>,
        destroy_voice: destroy_voice::<V>,
    }
}

/// `IXAudio2SourceVoice`: 29 slots.
#[repr(C)]
struct SourceMethods {
    voice: VoiceMethods<Source>,
    start: extern "win64" fn(*mut Source, u32, u32) -> HRESULT,
    stop: extern "win64" fn(*mut Source, u32, u32) -> HRESULT,
    submit_source_buffer:
        extern "win64" fn(*mut Source, *const XAUDIO2_BUFFER, *const c_void) -> HRESULT,
    flush_source_buffers: extern "win64" fn(*mut Source) -> HRESULT,
    discontinuity: extern "win64" fn(*mut Source) -> HRESULT,
    exit_loop: extern "win64" fn(*mut Source, u32) -> HRESULT,
    get_state: extern "win64" fn(*mut Source, *mut XAUDIO2_VOICE_STATE, u32),
    set_frequency_ratio: extern "win64" fn(*mut Source, f32, u32) -> HRESULT,
    get_frequency_ratio: extern "win64" fn(*mut Source, *mut f32),
    set_source_sample_rate: extern "win64" fn(*mut Source, u32) -> HRESULT,
}

static SOURCE_METHODS: SourceMethods = SourceMethods {
    voice: voice_methods::<Source>(),
    start,
    stop,
    submit_source_buffer,
    flush_source_buffers,
    discontinuity,
    exit_loop,
    get_state,
    set_frequency_ratio,
    get_frequency_ratio,
    set_source_sample_rate,
};

/// `IXAudio2SubmixVoice`: the 19 shared slots.
static SUBMIX_METHODS: VoiceMethods<Submix> = voice_methods::<Submix>();

/// `IXAudio2MasteringVoice`: 20 slots.
#[repr(C)]
struct MasteringMethods {
    voice: VoiceMethods<Mastering>,
    get_channel_mask: extern "win64" fn(*mut Mastering, *mut u32) -> HRESULT,
}

static MASTERING_METHODS: MasteringMethods = MasteringMethods {
    voice: voice_methods::<Mastering>(),
    get_channel_mask,
};

// The exports.

fn create(entry: &str, out: *mut *mut c_void, flags: u32, processor: u32) -> HRESULT {
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        tracing::info!("XAudio2: {entry}(flags {flags:#x}, processor {processor:#x})");
    }
    if out.is_null() {
        return E_INVALIDARG;
    }
    let inner = Arc::new(Inner {
        mastering: Mutex::new(None),
        sources: Mutex::new(Vec::new()),
        submixes: Mutex::new(Vec::new()),
        callbacks: Mutex::new(Vec::new()),
        running: AtomicBool::new(true),
        quantum_1024: flags & XAUDIO2_1024_QUANTUM != 0,
        quantum_frames: AtomicU32::new(0),
        stop: AtomicBool::new(false),
        thread: Mutex::new(None),
        pass: Mutex::new(Pass::default()),
        pass_done: Condvar::new(),
    });
    let engine = Box::new(Engine {
        vtable: &ENGINE_METHODS,
        refs: AtomicU32::new(1),
        inner,
    });
    // SAFETY: checked non-null.
    unsafe { out.write(Box::into_raw(engine).cast()) };
    S_OK
}

/// Ordinal 1 too.
pub extern "win64" fn XAudio2Create(out: *mut *mut c_void, flags: u32, processor: u32) -> HRESULT {
    create("XAudio2Create", out, flags, processor)
}

pub extern "win64" fn XAudio2CreateWithVersionInfo(
    out: *mut *mut c_void,
    flags: u32,
    processor: u32,
    _ntddi_version: u32,
) -> HRESULT {
    create("XAudio2CreateWithVersionInfo", out, flags, processor)
}

fn not_implemented(name: &str, out: *mut *mut c_void) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null.
    unsafe { out.write(std::ptr::null_mut()) };
    warn_once(name, "XAudio2: effect not implemented");
    E_NOTIMPL
}

pub extern "win64" fn CreateAudioVolumeMeter(out: *mut *mut c_void) -> HRESULT {
    not_implemented("CreateAudioVolumeMeter", out)
}

pub extern "win64" fn CreateAudioReverb(out: *mut *mut c_void) -> HRESULT {
    not_implemented("CreateAudioReverb", out)
}

// IXAudio2.

fn engine<'a>(this: *mut Engine) -> &'a Engine {
    // SAFETY: the title calls methods on engines we made and have not freed.
    unsafe { &*this }
}

pub extern "win64" fn query_interface(
    this: *mut Engine,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: checked non-null.
    let iid = unsafe { iid.read_unaligned() };
    let found = iid == IID_IUNKNOWN || iid == IID_IXAUDIO2;
    let object = if found {
        add_ref(this);
        this.cast()
    } else {
        std::ptr::null_mut()
    };
    // SAFETY: checked non-null.
    unsafe { out.write(object) };
    if found { S_OK } else { E_NOINTERFACE }
}

pub extern "win64" fn add_ref(this: *mut Engine) -> u32 {
    engine(this).refs.fetch_add(1, Ordering::Relaxed) + 1
}

/// The last release stops the engine thread, joins it and frees the voices.
pub extern "win64" fn release(this: *mut Engine) -> u32 {
    let left = engine(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: made by `create`; this was the last reference.
        let engine = unsafe { Box::from_raw(this) };
        let inner = &engine.inner;
        inner.stop.store(true, Ordering::Release);
        let thread = lock(&inner.thread).take();
        if let Some(thread) = thread {
            if thread.thread().id() == std::thread::current().id() {
                warn_once(
                    "Release",
                    "XAudio2: the engine was released from its own callback",
                );
            } else {
                let _ = thread.join();
            }
        }
        lock(&inner.sources).clear();
        lock(&inner.submixes).clear();
        lock(&inner.mastering).take();
        lock(&inner.callbacks).clear();
    }
    left
}

pub extern "win64" fn register_for_callbacks(this: *mut Engine, callback: *mut c_void) -> HRESULT {
    if callback.is_null() {
        return E_INVALIDARG;
    }
    let mut callbacks = lock(&engine(this).inner.callbacks);
    if !callbacks.contains(&(callback as usize)) {
        callbacks.push(callback as usize);
    }
    S_OK
}

/// Returns once no pass in progress can still call `callback`.
pub extern "win64" fn unregister_for_callbacks(this: *mut Engine, callback: *mut c_void) {
    let inner = &engine(this).inner;
    lock(&inner.callbacks).retain(|&c| c != callback as usize);
    inner.wait_for_pass();
}

fn warn_effects(effects: *const c_void) {
    if !effects.is_null() {
        warn_once("effects", "XAudio2: effect chains are stored, not applied");
    }
}

fn sends_of(sends: *const XAUDIO2_VOICE_SENDS) -> Vec<usize> {
    if sends.is_null() {
        return Vec::new();
    }
    // SAFETY: the title's send list.
    let sends = unsafe { sends.read_unaligned() };
    if sends.sends.is_null() || sends.count == 0 {
        return Vec::new();
    }
    // SAFETY: `count` descriptors.
    let list = unsafe { std::slice::from_raw_parts(sends.sends, sends.count as usize) };
    list.iter().map(|s| s.output_voice as usize).collect()
}

pub extern "win64" fn create_source_voice(
    this: *mut Engine,
    out: *mut *mut c_void,
    format: *const WAVEFORMATEX,
    flags: u32,
    max_frequency_ratio: f32,
    callback: *mut c_void,
    sends: *const XAUDIO2_VOICE_SENDS,
    effects: *const c_void,
) -> HRESULT {
    if out.is_null() || format.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the title's format, extended when its tag says so.
    let Some(format) = (unsafe { Format::read(format) }) else {
        // SAFETY: as above.
        let tag = unsafe { format.read_unaligned() }.format_tag;
        warn_once(
            &format!("format {tag:#x}"),
            &format!("XAudio2: source format tag {tag:#x} is not supported (PCM and float only)"),
        );
        return XAUDIO2_E_INVALID_CALL;
    };
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        let Format {
            tag,
            kind,
            channels,
            rate,
            block_align,
            bits,
        } = format;
        tracing::info!(
            tag,
            ?kind,
            channels,
            rate,
            block_align,
            bits,
            "XAudio2: the first source voice"
        );
    }
    let inner = &engine(this).inner;
    if lock(&inner.mastering).is_none() {
        return XAUDIO2_E_INVALID_CALL;
    }
    warn_effects(effects);
    let max_ratio = if flags & XAUDIO2_VOICE_NOPITCH != 0 {
        1.0
    } else if max_frequency_ratio == 0.0 {
        XAUDIO2_DEFAULT_FREQ_RATIO
    } else {
        max_frequency_ratio.clamp(1.0, XAUDIO2_MAX_FREQ_RATIO)
    };
    let channels = u32::from(format.channels);
    let mut levels = Levels::new(channels);
    levels.sends = sends_of(sends);
    let source = Arc::new(Source {
        vtable: &SOURCE_METHODS,
        head: Head {
            engine: Arc::downgrade(inner),
            creation_flags: flags,
            input_channels: channels,
            input_sample_rate: format.rate,
        },
        state: Mutex::new(State {
            format,
            queue: VecDeque::new(),
            started: false,
            ratio: 1.0,
            max_ratio,
            levels,
            samples_played: 0,
            accumulator: 0.0,
            destroyed: false,
            callback: (!callback.is_null()).then_some(callback as usize),
        }),
    });
    let pointer = Arc::as_ptr(&source).cast_mut();
    lock(&inner.sources).push(source);
    // SAFETY: checked non-null.
    unsafe { out.write(pointer.cast()) };
    S_OK
}

pub extern "win64" fn create_submix_voice(
    this: *mut Engine,
    out: *mut *mut c_void,
    input_channels: u32,
    input_sample_rate: u32,
    flags: u32,
    _processing_stage: u32,
    sends: *const XAUDIO2_VOICE_SENDS,
    effects: *const c_void,
) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    if !(1..=XAUDIO2_MAX_AUDIO_CHANNELS).contains(&input_channels)
        || !(XAUDIO2_MIN_SAMPLE_RATE..=XAUDIO2_MAX_SAMPLE_RATE).contains(&input_sample_rate)
    {
        return XAUDIO2_E_INVALID_CALL;
    }
    warn_effects(effects);
    let inner = &engine(this).inner;
    let mut levels = Levels::new(input_channels);
    levels.sends = sends_of(sends);
    let submix = Arc::new(Submix {
        vtable: &SUBMIX_METHODS,
        head: Head {
            engine: Arc::downgrade(inner),
            creation_flags: flags,
            input_channels,
            input_sample_rate,
        },
        levels: Mutex::new(levels),
    });
    let pointer = Arc::as_ptr(&submix).cast_mut();
    lock(&inner.submixes).push(submix);
    // SAFETY: checked non-null.
    unsafe { out.write(pointer.cast()) };
    S_OK
}

/// One per engine, for its life: the engine thread and the sink are made
/// with it, so a second (even after the first is destroyed) is refused.
pub extern "win64" fn create_mastering_voice(
    this: *mut Engine,
    out: *mut *mut c_void,
    input_channels: u32,
    input_sample_rate: u32,
    flags: u32,
    _device_id: *const u16,
    effects: *const c_void,
    _stream_category: u32,
) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let inner = &engine(this).inner;
    let mut mastering = lock(&inner.mastering);
    let mut thread = lock(&inner.thread);
    if mastering.is_some() || thread.is_some() {
        return XAUDIO2_E_INVALID_CALL;
    }
    if input_sample_rate != 0
        && (!input_sample_rate.is_multiple_of(XAUDIO2_QUANTUM_DENOMINATOR)
            || !(XAUDIO2_MIN_SAMPLE_RATE..=XAUDIO2_MAX_SAMPLE_RATE).contains(&input_sample_rate))
    {
        return XAUDIO2_E_INVALID_CALL;
    }
    if input_channels > XAUDIO2_MAX_AUDIO_CHANNELS {
        return XAUDIO2_E_INVALID_CALL;
    }
    warn_effects(effects);
    // The sink gets the mastering voice's channels and rate as they are.
    let sink = make_sink();
    let channels = if input_channels == 0 {
        sink.channels()
    } else {
        input_channels
    };
    let rate = if input_sample_rate == 0 {
        sink.rate()
    } else {
        input_sample_rate
    };
    if channels == 0 || rate < XAUDIO2_MIN_SAMPLE_RATE {
        return XAUDIO2_E_DEVICE_INVALIDATED;
    }
    let quantum = if inner.quantum_1024 {
        1024
    } else {
        (rate / XAUDIO2_QUANTUM_DENOMINATOR).max(1)
    };
    inner.quantum_frames.store(quantum, Ordering::Release);
    let voice = Arc::new(Mastering {
        vtable: &MASTERING_METHODS,
        head: Head {
            engine: Arc::downgrade(inner),
            creation_flags: flags,
            input_channels: channels,
            input_sample_rate: rate,
        },
        levels: Mutex::new(Levels::new(channels)),
    });
    let mixer = Mixer {
        sink,
        channels,
        rate,
        quantum,
        mix: vec![0.0; (quantum * channels) as usize],
        scratch: Vec::new(),
    };
    let shared = Arc::clone(inner);
    let spawned = std::thread::Builder::new()
        .name("victory-xaudio2".into())
        .spawn(move || engine_thread(shared, mixer));
    let Ok(handle) = spawned else {
        return XAUDIO2_E_DEVICE_INVALIDATED;
    };
    *thread = Some(handle);
    let pointer = Arc::as_ptr(&voice).cast_mut();
    *mastering = Some(voice);
    // SAFETY: checked non-null.
    unsafe { out.write(pointer.cast()) };
    S_OK
}

pub extern "win64" fn start_engine(this: *mut Engine) -> HRESULT {
    engine(this).inner.running.store(true, Ordering::Release);
    S_OK
}

pub extern "win64" fn stop_engine(this: *mut Engine) {
    engine(this).inner.running.store(false, Ordering::Release);
}

/// Operation sets are applied at once.
pub extern "win64" fn commit_changes(_this: *mut Engine, _operation_set: u32) -> HRESULT {
    S_OK
}

pub extern "win64" fn get_performance_data(this: *mut Engine, data: *mut XAUDIO2_PERFORMANCE_DATA) {
    if data.is_null() {
        return;
    }
    let inner = &engine(this).inner;
    let (active, total) = {
        let sources = lock(&inner.sources);
        let active = sources.iter().filter(|s| lock(&s.state).started).count();
        (active as u32, sources.len() as u32)
    };
    let performance = XAUDIO2_PERFORMANCE_DATA {
        current_latency_in_samples: inner.quantum_frames.load(Ordering::Acquire),
        active_source_voice_count: active,
        total_source_voice_count: total,
        active_submix_voice_count: lock(&inner.submixes).len() as u32,
        ..Default::default()
    };
    // SAFETY: checked non-null.
    unsafe { data.write(performance) };
}

pub extern "win64" fn set_debug_configuration(
    _this: *mut Engine,
    _config: *const c_void,
    _reserved: *mut c_void,
) {
}

// IXAudio2Voice.

fn voice<'a, V: Voice>(this: *mut V) -> &'a V {
    // SAFETY: the title calls methods on voices we made and it has not
    // destroyed.
    unsafe { &*this }
}

pub extern "win64" fn get_voice_details<V: Voice>(
    this: *mut V,
    details: *mut XAUDIO2_VOICE_DETAILS,
) {
    if details.is_null() {
        return;
    }
    let voice = voice(this);
    let head = voice.head();
    let value = XAUDIO2_VOICE_DETAILS {
        creation_flags: head.creation_flags,
        active_flags: 0,
        input_channels: head.input_channels,
        input_sample_rate: voice.sample_rate(),
    };
    // SAFETY: checked non-null.
    unsafe { details.write(value) };
}

/// Stored: every source mixes into the mastering voice whatever it says.
pub extern "win64" fn set_output_voices<V: Voice>(
    this: *mut V,
    sends: *const XAUDIO2_VOICE_SENDS,
) -> HRESULT {
    let sends = sends_of(sends);
    voice(this).levels(|l| l.sends = sends);
    S_OK
}

pub extern "win64" fn set_effect_chain<V: Voice>(_this: *mut V, chain: *const c_void) -> HRESULT {
    warn_effects(chain);
    S_OK
}

pub extern "win64" fn enable_effect<V: Voice>(_this: *mut V, _index: u32, _set: u32) -> HRESULT {
    S_OK
}

pub extern "win64" fn disable_effect<V: Voice>(_this: *mut V, _index: u32, _set: u32) -> HRESULT {
    S_OK
}

pub extern "win64" fn get_effect_state<V: Voice>(_this: *mut V, _index: u32, enabled: *mut BOOL) {
    if !enabled.is_null() {
        // SAFETY: checked non-null.
        unsafe { enabled.write(0) };
    }
}

pub extern "win64" fn set_effect_parameters<V: Voice>(
    _this: *mut V,
    _index: u32,
    _params: *const c_void,
    _bytes: u32,
    _set: u32,
) -> HRESULT {
    S_OK
}

pub extern "win64" fn get_effect_parameters<V: Voice>(
    _this: *mut V,
    _index: u32,
    _params: *mut c_void,
    _bytes: u32,
) -> HRESULT {
    E_NOTIMPL
}

/// Stored, not applied.
pub extern "win64" fn set_filter_parameters<V: Voice>(
    this: *mut V,
    params: *const XAUDIO2_FILTER_PARAMETERS,
    _set: u32,
) -> HRESULT {
    if params.is_null() {
        return XAUDIO2_E_INVALID_CALL;
    }
    // SAFETY: checked non-null.
    let params = unsafe { params.read_unaligned() };
    voice(this).levels(|l| l.filter = params);
    S_OK
}

pub extern "win64" fn get_filter_parameters<V: Voice>(
    this: *mut V,
    params: *mut XAUDIO2_FILTER_PARAMETERS,
) {
    if params.is_null() {
        return;
    }
    let filter = voice(this).levels(|l| l.filter);
    // SAFETY: checked non-null.
    unsafe { params.write_unaligned(filter) };
}

pub extern "win64" fn set_output_filter_parameters<V: Voice>(
    _this: *mut V,
    _destination: *mut c_void,
    _params: *const XAUDIO2_FILTER_PARAMETERS,
    _set: u32,
) -> HRESULT {
    S_OK
}

pub extern "win64" fn get_output_filter_parameters<V: Voice>(
    _this: *mut V,
    _destination: *mut c_void,
    params: *mut XAUDIO2_FILTER_PARAMETERS,
) {
    if !params.is_null() {
        // SAFETY: checked non-null.
        unsafe { params.write_unaligned(DEFAULT_FILTER) };
    }
}

pub extern "win64" fn set_volume<V: Voice>(this: *mut V, volume: f32, _set: u32) -> HRESULT {
    let volume = volume.clamp(-XAUDIO2_MAX_VOLUME_LEVEL, XAUDIO2_MAX_VOLUME_LEVEL);
    voice(this).levels(|l| l.volume = volume);
    S_OK
}

pub extern "win64" fn get_volume<V: Voice>(this: *mut V, volume: *mut f32) {
    if !volume.is_null() {
        let value = voice(this).levels(|l| l.volume);
        // SAFETY: checked non-null.
        unsafe { volume.write_unaligned(value) };
    }
}

pub extern "win64" fn set_channel_volumes<V: Voice>(
    this: *mut V,
    channels: u32,
    volumes: *const f32,
    _set: u32,
) -> HRESULT {
    let voice = voice(this);
    if volumes.is_null() || channels != voice.head().input_channels {
        return XAUDIO2_E_INVALID_CALL;
    }
    // SAFETY: `channels` values.
    let values = unsafe { std::slice::from_raw_parts(volumes, channels as usize) };
    let values = values
        .iter()
        .map(|v| v.clamp(-XAUDIO2_MAX_VOLUME_LEVEL, XAUDIO2_MAX_VOLUME_LEVEL))
        .collect();
    voice.levels(|l| l.channel_volumes = values);
    S_OK
}

pub extern "win64" fn get_channel_volumes<V: Voice>(
    this: *mut V,
    channels: u32,
    volumes: *mut f32,
) {
    if volumes.is_null() {
        return;
    }
    voice(this).levels(|l| {
        for (i, &v) in l.channel_volumes.iter().take(channels as usize).enumerate() {
            // SAFETY: room for `channels` values.
            unsafe { volumes.add(i).write_unaligned(v) };
        }
    });
}

pub extern "win64" fn set_output_matrix<V: Voice>(
    this: *mut V,
    _destination: *mut c_void,
    source_channels: u32,
    destination_channels: u32,
    matrix: *const f32,
    _set: u32,
) -> HRESULT {
    let voice = voice(this);
    if V::MASTERING || matrix.is_null() {
        return XAUDIO2_E_INVALID_CALL;
    }
    let head = voice.head();
    if source_channels != head.input_channels
        || Some(destination_channels) != head.output_channels()
    {
        return XAUDIO2_E_INVALID_CALL;
    }
    let n = (source_channels * destination_channels) as usize;
    // SAFETY: `source_channels * destination_channels` values.
    let values = unsafe { std::slice::from_raw_parts(matrix, n) }.to_vec();
    voice.levels(|l| l.matrix = Some(values));
    S_OK
}

pub extern "win64" fn get_output_matrix<V: Voice>(
    this: *mut V,
    _destination: *mut c_void,
    source_channels: u32,
    destination_channels: u32,
    matrix: *mut f32,
) {
    if matrix.is_null() {
        return;
    }
    let n = (source_channels * destination_channels) as usize;
    let stored = voice(this).levels(|l| l.matrix.clone().filter(|m| m.len() == n));
    let values = stored.unwrap_or_else(|| default_matrix(source_channels, destination_channels));
    for (i, &v) in values.iter().enumerate() {
        // SAFETY: room for `n` values.
        unsafe { matrix.add(i).write_unaligned(v) };
    }
}

/// Refused inside a callback (as XAudio2 forbids it there); else returns
/// once the engine thread is past any pass that used the voice.
pub extern "win64" fn destroy_voice<V: Voice>(this: *mut V) {
    if IN_PASS.get() {
        warn_once(
            "DestroyVoice in callback",
            "XAudio2: DestroyVoice called from a callback, ignored",
        );
        return;
    }
    let engine = voice(this).head().engine.upgrade();
    let removed = V::detach(this);
    if let Some(inner) = engine {
        inner.wait_for_pass();
    }
    drop(removed);
}

// IXAudio2SourceVoice.

fn state(this: *mut Source) -> MutexGuard<'static, State> {
    // SAFETY: a voice the title has not destroyed; it lives while the
    // guard does, as the title does not destroy it during a call.
    let source: &'static Source = unsafe { &*this };
    lock(&source.state)
}

pub extern "win64" fn start(this: *mut Source, _flags: u32, _set: u32) -> HRESULT {
    state(this).started = true;
    S_OK
}

/// `XAUDIO2_PLAY_TAILS` is ignored: there are no effects to drain.
pub extern "win64" fn stop(this: *mut Source, _flags: u32, _set: u32) -> HRESULT {
    state(this).started = false;
    S_OK
}

pub extern "win64" fn submit_source_buffer(
    this: *mut Source,
    buffer: *const XAUDIO2_BUFFER,
    _wma: *const c_void,
) -> HRESULT {
    if buffer.is_null() {
        return XAUDIO2_E_INVALID_CALL;
    }
    // SAFETY: checked non-null.
    let buffer = unsafe { buffer.read_unaligned() };
    let mut state = state(this);
    if buffer.audio_bytes == 0 || buffer.audio_data.is_null() {
        return XAUDIO2_E_INVALID_CALL;
    }
    let frames = buffer.audio_bytes / u32::from(state.format.block_align);
    let play_end = if buffer.play_length == 0 {
        Some(frames)
    } else {
        buffer.play_begin.checked_add(buffer.play_length)
    };
    let Some(play_end) = play_end.filter(|&end| end <= frames && buffer.play_begin < end) else {
        return XAUDIO2_E_INVALID_CALL;
    };
    let loop_end = buffer.loop_begin.checked_add(buffer.loop_length);
    if loop_end.is_none_or(|end| end > frames) {
        return XAUDIO2_E_INVALID_CALL;
    }
    let loop_count = buffer.loop_count;
    if loop_count > XAUDIO2_MAX_LOOP_COUNT && loop_count != XAUDIO2_LOOP_INFINITE {
        return XAUDIO2_E_INVALID_CALL;
    }
    let (loop_begin, loop_end) = if loop_count == 0 || buffer.loop_length == 0 {
        (buffer.play_begin, play_end)
    } else {
        (buffer.loop_begin, buffer.loop_begin + buffer.loop_length)
    };
    if state.queue.len() >= XAUDIO2_MAX_QUEUED_BUFFERS {
        return XAUDIO2_E_INVALID_CALL;
    }
    state.queue.push_back(Queued {
        buffer,
        position: buffer.play_begin,
        loops_left: loop_count,
        started: false,
        play_end,
        loop_begin,
        loop_end,
    });
    S_OK
}

/// Removes every buffer but the playing one (all of them when stopped),
/// telling the callback each one's end.
pub extern "win64" fn flush_source_buffers(this: *mut Source) -> HRESULT {
    let (callback, removed) = {
        let mut state = state(this);
        let keep = usize::from(state.started && state.queue.front().is_some_and(|q| q.started));
        let keep = keep.min(state.queue.len());
        let removed: Vec<usize> = state
            .queue
            .drain(keep..)
            .map(|q| q.buffer.context as usize)
            .collect();
        (state.callback, removed)
    };
    if let Some(callback) = callback {
        for context in removed {
            notify(callback, Event::BufferEnd(context));
        }
    }
    S_OK
}

pub extern "win64" fn discontinuity(_this: *mut Source) -> HRESULT {
    S_OK
}

pub extern "win64" fn exit_loop(this: *mut Source, _set: u32) -> HRESULT {
    if let Some(front) = state(this).queue.front_mut() {
        front.loops_left = 0;
    }
    S_OK
}

pub extern "win64" fn get_state(this: *mut Source, out: *mut XAUDIO2_VOICE_STATE, flags: u32) {
    if out.is_null() {
        return;
    }
    let state = state(this);
    let context = state
        .queue
        .front()
        .map_or(std::ptr::null_mut(), |q| q.buffer.context);
    // SAFETY: checked non-null; each field written in place.
    unsafe {
        (*out).current_buffer_context = context;
        (*out).buffers_queued = state.queue.len() as u32;
        if flags & XAUDIO2_VOICE_NOSAMPLESPLAYED == 0 {
            (*out).samples_played = state.samples_played;
        }
    }
}

pub extern "win64" fn set_frequency_ratio(this: *mut Source, ratio: f32, _set: u32) -> HRESULT {
    let mut state = state(this);
    if !ratio.is_nan() {
        state.ratio = ratio.clamp(XAUDIO2_MIN_FREQ_RATIO, state.max_ratio);
    }
    S_OK
}

pub extern "win64" fn get_frequency_ratio(this: *mut Source, ratio: *mut f32) {
    if !ratio.is_null() {
        let value = state(this).ratio;
        // SAFETY: checked non-null.
        unsafe { ratio.write_unaligned(value) };
    }
}

pub extern "win64" fn set_source_sample_rate(this: *mut Source, rate: u32) -> HRESULT {
    let mut state = state(this);
    if !state.queue.is_empty()
        || !(XAUDIO2_MIN_SAMPLE_RATE..=XAUDIO2_MAX_SAMPLE_RATE).contains(&rate)
    {
        return XAUDIO2_E_INVALID_CALL;
    }
    state.format.rate = rate;
    state.accumulator = 0.0;
    S_OK
}

// IXAudio2MasteringVoice.

pub extern "win64" fn get_channel_mask(this: *mut Mastering, mask: *mut u32) -> HRESULT {
    if mask.is_null() {
        return E_INVALIDARG;
    }
    let value = match voice(this).head.input_channels {
        1 => 0x4,
        2 => 0x3,
        6 => 0x3F,
        8 => 0x63F,
        _ => 0,
    };
    // SAFETY: checked non-null.
    unsafe { mask.write_unaligned(value) };
    S_OK
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "xaudio2",
        dlls: &["xaudio2_9.dll"],
        exports: vec![
            HleExport {
                name: "#1",
                address: XAudio2Create as *const () as usize,
            },
            hle_export!(XAudio2Create),
            hle_export!(XAudio2CreateWithVersionInfo),
            hle_export!(CreateAudioVolumeMeter),
            hle_export!(CreateAudioReverb),
        ],
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use super::*;

    const NULL: *mut c_void = std::ptr::null_mut();

    // A sink that counts what it is given and says when it is dropped.

    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    static DROPS: AtomicU32 = AtomicU32::new(0);

    struct CountingSink;

    impl Sink for CountingSink {
        fn channels(&self) -> u32 {
            2
        }

        fn rate(&self) -> u32 {
            48_000
        }

        fn write(&mut self, interleaved: &[f32]) {
            SAMPLES.fetch_add(interleaved.len() as u64, Ordering::Relaxed);
        }
    }

    impl Drop for CountingSink {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Release);
        }
    }

    fn counting_sink() -> Box<dyn Sink> {
        Box::new(CountingSink)
    }

    /// The tests share the sink factory and its counters: one at a time.
    fn serial() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        let guard = lock(&SERIAL);
        set_sink_factory(counting_sink);
        guard
    }

    // A voice callback that records what it is told.

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ev {
        PassStart,
        PassEnd,
        StreamEnd,
        BufferStart,
        BufferEnd,
        LoopEnd,
        Error,
    }

    #[repr(C)]
    struct Recorder {
        vtable: &'static RecorderMethods,
        events: Mutex<Vec<(Ev, usize)>>,
    }

    #[repr(C)]
    struct RecorderMethods {
        pass_start: extern "win64" fn(*mut Recorder, u32),
        pass_end: extern "win64" fn(*mut Recorder),
        stream_end: extern "win64" fn(*mut Recorder),
        buffer_start: extern "win64" fn(*mut Recorder, *mut c_void),
        buffer_end: extern "win64" fn(*mut Recorder, *mut c_void),
        loop_end: extern "win64" fn(*mut Recorder, *mut c_void),
        voice_error: extern "win64" fn(*mut Recorder, *mut c_void, HRESULT),
    }

    fn record(this: *mut Recorder, event: Ev, context: *mut c_void) {
        // SAFETY: the tests' recorders outlive their voices.
        lock(&unsafe { &*this }.events).push((event, context as usize));
    }

    extern "win64" fn on_pass_start(this: *mut Recorder, _bytes: u32) {
        record(this, Ev::PassStart, NULL);
    }

    extern "win64" fn on_pass_end(this: *mut Recorder) {
        record(this, Ev::PassEnd, NULL);
    }

    extern "win64" fn on_stream_end(this: *mut Recorder) {
        record(this, Ev::StreamEnd, NULL);
    }

    extern "win64" fn on_buffer_start(this: *mut Recorder, context: *mut c_void) {
        record(this, Ev::BufferStart, context);
    }

    extern "win64" fn on_buffer_end(this: *mut Recorder, context: *mut c_void) {
        record(this, Ev::BufferEnd, context);
    }

    extern "win64" fn on_loop_end(this: *mut Recorder, context: *mut c_void) {
        record(this, Ev::LoopEnd, context);
    }

    extern "win64" fn on_voice_error(this: *mut Recorder, context: *mut c_void, _error: HRESULT) {
        record(this, Ev::Error, context);
    }

    static RECORDER_METHODS: RecorderMethods = RecorderMethods {
        pass_start: on_pass_start,
        pass_end: on_pass_end,
        stream_end: on_stream_end,
        buffer_start: on_buffer_start,
        buffer_end: on_buffer_end,
        loop_end: on_loop_end,
        voice_error: on_voice_error,
    };

    impl Recorder {
        fn new() -> Box<Recorder> {
            Box::new(Recorder {
                vtable: &RECORDER_METHODS,
                events: Mutex::new(Vec::new()),
            })
        }

        fn as_callback(&self) -> *mut c_void {
            (self as *const Recorder).cast_mut().cast()
        }

        fn events(&self) -> Vec<(Ev, usize)> {
            lock(&self.events).clone()
        }

        /// The buffer and stream events, without the pass events.
        fn buffer_events(&self) -> Vec<(Ev, usize)> {
            let pass = |e: &&(Ev, usize)| !matches!(e.0, Ev::PassStart | Ev::PassEnd);
            self.events().iter().filter(pass).copied().collect()
        }
    }

    // Driving the engine through its vtables, as a title does.

    fn create_engine() -> *mut Engine {
        let mut out = NULL;
        assert_eq!(XAudio2Create(&mut out, 0, 0), S_OK);
        out.cast()
    }

    fn methods(engine: *mut Engine) -> &'static EngineMethods {
        // SAFETY: a live engine.
        unsafe { (*engine).vtable }
    }

    fn mastering(engine: *mut Engine) -> HRESULT {
        let mut out = NULL;
        let (device, effects) = (std::ptr::null(), std::ptr::null());
        (methods(engine).create_mastering_voice)(engine, &mut out, 0, 0, 0, device, effects, 0)
    }

    fn release_engine(engine: *mut Engine) {
        assert_eq!((methods(engine).release)(engine), 0);
    }

    fn pcm16(channels: u16, rate: u32) -> WAVEFORMATEX {
        WAVEFORMATEX {
            format_tag: WAVE_FORMAT_PCM,
            channels,
            samples_per_sec: rate,
            avg_bytes_per_sec: rate * u32::from(channels) * 2,
            block_align: channels * 2,
            bits_per_sample: 16,
            cb_size: 0,
        }
    }

    fn create_source(
        engine: *mut Engine,
        format: &WAVEFORMATEX,
        max_ratio: f32,
        callback: *mut c_void,
    ) -> Result<*mut Source, HRESULT> {
        let mut out = NULL;
        let (null, sends) = (std::ptr::null(), std::ptr::null());
        let hr = (methods(engine).create_source_voice)(
            engine, &mut out, format, 0, max_ratio, callback, sends, null,
        );
        if hr == S_OK { Ok(out.cast()) } else { Err(hr) }
    }

    fn source_methods(source: *mut Source) -> &'static SourceMethods {
        // SAFETY: a live voice.
        unsafe { (*source).vtable }
    }

    /// A stereo 16-bit buffer of `frames` frames, kept alive by the caller.
    fn samples(frames: usize) -> Vec<i16> {
        (0..frames * 2).map(|i| (i % 1000) as i16).collect()
    }

    fn buffer(data: &[i16], flags: u32, loop_count: u32, context: usize) -> XAUDIO2_BUFFER {
        XAUDIO2_BUFFER {
            flags,
            audio_bytes: (data.len() * 2) as u32,
            audio_data: data.as_ptr().cast(),
            play_begin: 0,
            play_length: 0,
            loop_begin: 0,
            loop_length: 0,
            loop_count,
            context: context as *mut c_void,
        }
    }

    fn submit(source: *mut Source, buffer: &XAUDIO2_BUFFER) -> HRESULT {
        (source_methods(source).submit_source_buffer)(source, buffer, std::ptr::null())
    }

    fn voice_state(source: *mut Source) -> XAUDIO2_VOICE_STATE {
        let mut state = XAUDIO2_VOICE_STATE {
            current_buffer_context: NULL,
            buffers_queued: 99,
            samples_played: 99,
        };
        (source_methods(source).get_state)(source, &mut state, 0);
        state
    }

    fn start_voice(source: *mut Source) {
        assert_eq!((source_methods(source).start)(source, 0, 0), S_OK);
    }

    /// Waits up to `limit` for `done`.
    fn wait_until(limit: Duration, done: impl Fn() -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < limit {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        done()
    }

    #[test]
    fn the_last_release_ends_the_thread() {
        let _serial = serial();
        let engine = create_engine();
        assert_eq!(mastering(engine), S_OK);
        let mut unknown = NULL;
        assert_eq!(
            (methods(engine).query_interface)(engine, &IID_IUNKNOWN, &mut unknown),
            S_OK
        );
        assert_eq!(unknown, engine.cast());
        let mut other = NULL;
        let iid = Guid::new(1, 2, 3, [4; 8]);
        let hr = (methods(engine).query_interface)(engine, &iid, &mut other);
        assert_eq!((hr, other), (E_NOINTERFACE, NULL));
        let drops = DROPS.load(Ordering::Acquire);
        assert_eq!((methods(engine).release)(engine), 1);
        assert_eq!(DROPS.load(Ordering::Acquire), drops);
        assert_eq!((methods(engine).release)(engine), 0);
        assert_eq!(
            DROPS.load(Ordering::Acquire),
            drops + 1,
            "joined, the sink dropped"
        );
    }

    #[test]
    fn buffers_play_in_order() {
        let _serial = serial();
        let engine = create_engine();
        assert_eq!(mastering(engine), S_OK);
        let recorder = Recorder::new();
        let source = create_source(engine, &pcm16(2, 48_000), 0.0, recorder.as_callback()).unwrap();
        let (a, b) = (samples(480), samples(480));
        assert_eq!(submit(source, &buffer(&a, 0, 0, 0xA)), S_OK);
        assert_eq!(
            submit(source, &buffer(&b, XAUDIO2_END_OF_STREAM, 0, 0xB)),
            S_OK
        );
        start_voice(source);
        let ended = || recorder.buffer_events().contains(&(Ev::StreamEnd, 0));
        assert!(wait_until(Duration::from_millis(500), ended));
        use Ev::*;
        let expected = [
            (BufferStart, 0xA),
            (BufferEnd, 0xA),
            (BufferStart, 0xB),
            (BufferEnd, 0xB),
            (StreamEnd, 0),
        ];
        assert_eq!(recorder.buffer_events(), expected);
        let events = recorder.events();
        assert!(events.iter().any(|e| e.0 == PassStart));
        assert!(events.iter().any(|e| e.0 == PassEnd));
        let state = voice_state(source);
        assert_eq!(state.samples_played, 960);
        assert_eq!(state.buffers_queued, 0);
        assert_eq!(state.current_buffer_context, NULL);
        release_engine(engine);
    }

    #[test]
    fn loops_play_their_count() {
        let _serial = serial();
        let engine = create_engine();
        assert_eq!(mastering(engine), S_OK);
        let recorder = Recorder::new();
        let source = create_source(engine, &pcm16(2, 48_000), 0.0, recorder.as_callback()).unwrap();
        let data = samples(240);
        assert_eq!(submit(source, &buffer(&data, 0, 2, 7)), S_OK);
        start_voice(source);
        let ended = || recorder.buffer_events().contains(&(Ev::BufferEnd, 7));
        assert!(wait_until(Duration::from_millis(500), ended));
        use Ev::*;
        let expected = [(BufferStart, 7), (LoopEnd, 7), (LoopEnd, 7), (BufferEnd, 7)];
        assert_eq!(recorder.buffer_events(), expected);
        assert_eq!(voice_state(source).samples_played, 720);
        release_engine(engine);
    }

    #[test]
    fn stop_holds_and_flush_ends_every_buffer() {
        let _serial = serial();
        let engine = create_engine();
        assert_eq!(mastering(engine), S_OK);
        let recorder = Recorder::new();
        let source = create_source(engine, &pcm16(2, 48_000), 0.0, recorder.as_callback()).unwrap();
        let data = samples(48_000);
        for context in 1..=3 {
            assert_eq!(submit(source, &buffer(&data, 0, 0, context)), S_OK);
        }
        start_voice(source);
        assert!(wait_until(Duration::from_millis(500), || voice_state(
            source
        )
        .samples_played
            > 0));
        assert_eq!((source_methods(source).stop)(source, 0, 0), S_OK);
        let before = voice_state(source).samples_played;
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(voice_state(source).samples_played, before);
        assert_eq!(voice_state(source).buffers_queued, 3);
        assert_eq!((source_methods(source).flush_source_buffers)(source), S_OK);
        let ends: Vec<_> = recorder
            .buffer_events()
            .into_iter()
            .filter(|e| e.0 == Ev::BufferEnd)
            .collect();
        assert_eq!(
            ends,
            [(Ev::BufferEnd, 1), (Ev::BufferEnd, 2), (Ev::BufferEnd, 3)]
        );
        assert_eq!(voice_state(source).buffers_queued, 0);
        release_engine(engine);
    }

    #[test]
    fn the_frequency_ratio_sets_the_pace() {
        let _serial = serial();
        let engine = create_engine();
        assert_eq!(mastering(engine), S_OK);
        let format = pcm16(2, 48_000);

        let fast = Recorder::new();
        let source = create_source(engine, &format, 4.0, fast.as_callback()).unwrap();
        assert_eq!(
            (source_methods(source).set_frequency_ratio)(source, 2.0, 0),
            S_OK
        );
        let data = samples(9600);
        assert_eq!(submit(source, &buffer(&data, 0, 0, 1)), S_OK);
        start_voice(source);
        let ended = || fast.buffer_events().contains(&(Ev::BufferEnd, 1));
        assert!(wait_until(Duration::from_millis(500), ended));

        let slow = Recorder::new();
        let source = create_source(engine, &format, 4.0, slow.as_callback()).unwrap();
        assert_eq!(
            (source_methods(source).set_frequency_ratio)(source, 0.5, 0),
            S_OK
        );
        let mut ratio = 0.0;
        (source_methods(source).get_frequency_ratio)(source, &mut ratio);
        assert_eq!(ratio, 0.5);
        let data = samples(4800);
        assert_eq!(submit(source, &buffer(&data, 0, 0, 2)), S_OK);
        start_voice(source);
        std::thread::sleep(Duration::from_millis(60));
        assert!(!slow.buffer_events().contains(&(Ev::BufferEnd, 2)));
        release_engine(engine);
    }

    #[test]
    fn invalid_calls_are_refused() {
        let _serial = serial();
        let engine = create_engine();
        let format = pcm16(2, 48_000);
        assert_eq!(
            create_source(engine, &format, 0.0, NULL).err(),
            Some(XAUDIO2_E_INVALID_CALL)
        );
        assert_eq!(mastering(engine), S_OK);
        assert_eq!(mastering(engine), XAUDIO2_E_INVALID_CALL);

        let source = create_source(engine, &format, 0.0, NULL).unwrap();
        let data = samples(16);
        for _ in 0..XAUDIO2_MAX_QUEUED_BUFFERS {
            assert_eq!(submit(source, &buffer(&data, 0, 0, 0)), S_OK);
        }
        assert_eq!(
            submit(source, &buffer(&data, 0, 0, 0)),
            XAUDIO2_E_INVALID_CALL
        );
        assert_eq!(
            submit(source, &buffer(&data[..0], 0, 0, 0)),
            XAUDIO2_E_INVALID_CALL
        );

        let adpcm = WAVEFORMATEX {
            format_tag: 2,
            bits_per_sample: 4,
            block_align: 512,
            ..format
        };
        let refused = create_source(engine, &adpcm, 0.0, NULL).err();
        assert_eq!(refused, Some(XAUDIO2_E_INVALID_CALL));

        let set = source_methods(source).voice.set_channel_volumes;
        let volumes = [0.5f32; 3];
        assert_eq!(set(source, 3, volumes.as_ptr(), 0), XAUDIO2_E_INVALID_CALL);
        assert_eq!(set(source, 2, volumes.as_ptr(), 0), S_OK);
        let mut read = [0.0f32; 2];
        (source_methods(source).voice.get_channel_volumes)(source, 2, read.as_mut_ptr());
        assert_eq!(read, [0.5, 0.5]);
        release_engine(engine);
    }

    #[test]
    fn the_sink_gets_the_engine_rate() {
        let _serial = serial();
        let engine = create_engine();
        assert_eq!(mastering(engine), S_OK);
        let before = SAMPLES.load(Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(200));
        let got = (SAMPLES.load(Ordering::Relaxed) - before) as f64;
        let expected = 0.2 * 48_000.0 * 2.0;
        assert!(
            (0.5 * expected..=1.5 * expected).contains(&got),
            "{got} samples"
        );
        release_engine(engine);
    }

    #[repr(C)]
    struct EngineCallback {
        vtable: &'static [extern "win64" fn(*mut EngineCallback); 2],
        passes: AtomicU32,
    }

    extern "win64" fn on_processing_pass_start(this: *mut EngineCallback) {
        // SAFETY: the test's callback outlives its registration.
        unsafe { &*this }.passes.fetch_add(1, Ordering::Relaxed);
    }

    extern "win64" fn on_processing_pass_end(_this: *mut EngineCallback) {}

    static ENGINE_CALLBACK_METHODS: [extern "win64" fn(*mut EngineCallback); 2] =
        [on_processing_pass_start, on_processing_pass_end];

    #[test]
    fn engine_callbacks_come_until_unregistered() {
        let _serial = serial();
        let engine = create_engine();
        assert_eq!(mastering(engine), S_OK);
        let callback = EngineCallback {
            vtable: &ENGINE_CALLBACK_METHODS,
            passes: AtomicU32::new(0),
        };
        let pointer = (&callback as *const EngineCallback).cast_mut().cast();
        assert_eq!(
            (methods(engine).register_for_callbacks)(engine, pointer),
            S_OK
        );
        let seen = || callback.passes.load(Ordering::Relaxed) > 0;
        assert!(wait_until(Duration::from_millis(500), seen));
        (methods(engine).unregister_for_callbacks)(engine, pointer);
        let before = callback.passes.load(Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(callback.passes.load(Ordering::Relaxed), before);
        release_engine(engine);
    }

    #[test]
    fn ordinal_1_is_xaudio2_create() {
        let m = module();
        let by = |name: &str| m.exports.iter().find(|e| e.name == name).unwrap().address;
        assert_eq!(by("#1"), by("XAudio2Create"));
        let found = crate::registry::lookup("xaudio2_9.dll", "#1");
        assert_eq!(found, Some(XAudio2Create as *const () as usize));
    }
}
