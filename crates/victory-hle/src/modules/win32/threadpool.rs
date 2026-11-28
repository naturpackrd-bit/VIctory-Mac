//! Windows' thread pool (`api-ms-win-core-threadpool-*`, the legacy
//! `QueueUserWorkItem` and kernel32): pools of worker threads of ours; work,
//! timers and waits as the opaque objects the title holds; callback
//! instances and what they do when the callback returns.
//!
//! An object (`PTP_POOL`, `PTP_WORK`, `PTP_TIMER`, `PTP_WAIT`) is
//! `Arc::into_raw` of ours: the title's pointer holds one reference and
//! every queued or running callback another, so a `Close*` while callbacks
//! are pending frees the object when the last of them finishes.
//!
//! Limits:
//! - Workers start as work arrives, up to the pool's maximum, and never
//!   exit before their pool is closed: a pool's thread count only grows.
//! - Cleanup groups and `RaceDll` are not supported (a warning once; the
//!   rest of the environment is read); the I/O callbacks
//!   (`StartThreadpoolIo` and its family) are not written.
//! - A timer's window is accepted and ignored; one timer thread serves every
//!   pool. A wait registration is a host thread of its own, waiting with our
//!   `WaitForMultipleObjects` on the object and a cancel event.
//! - `WaitForThreadpool*Callbacks` from inside a callback of the same object
//!   does not wait for that invocation (Windows deadlocks; its documentation
//!   forbids the call).
#![allow(non_snake_case)]
// Title code calls these through its import table, passing pointers the real
// API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
// Windows' own type names, so that signatures read as its documentation.
#![allow(clippy::upper_case_acronyms)]

use std::cell::Cell;
use std::cmp::Ordering as Order;
use std::collections::{BinaryHeap, VecDeque};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, Once, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use victory_platform::Host;
use victory_platform::system::System;

use super::handles::{CloseHandle, ERROR_INVALID_PARAMETER, last_error, set_last_error};
use super::sync::{
    self, CreateEventW, INFINITE, LeaveCriticalSection, ReleaseMutex, ReleaseSemaphore, ResetEvent,
    RtlCriticalSection, SetEvent, WAIT_ABANDONED_0, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    WaitForMultipleObjects,
};
use super::threads;
use super::time::FILETIME;
use crate::{HleExport, hle_export};

type BOOL = i32;
type HANDLE = *mut c_void;

const TRUE: BOOL = 1;
const FALSE: BOOL = 0;

/// The callback priorities: a worker takes the highest queued first.
pub(crate) const TP_CALLBACK_PRIORITY_HIGH: u32 = 0;
pub(crate) const TP_CALLBACK_PRIORITY_NORMAL: u32 = 1;
pub(crate) const TP_CALLBACK_PRIORITY_LOW: u32 = 2;
/// The environment's `LongFunction` flag.
const ENVIRON_LONG_FUNCTION: u32 = 1;
/// `QueueUserWorkItem`'s flag for a long function.
const WT_EXECUTELONGFUNCTION: u32 = 0x10;
/// A new pool's maximum, as Windows'.
const POOL_MAXIMUM: usize = 500;

/// A work or timer callback: (instance, context, the object).
pub type WorkCallback = extern "win64" fn(*mut c_void, *mut c_void, *mut c_void);
/// A wait callback: (instance, context, the wait, the wait's result).
pub type WaitCallback = extern "win64" fn(*mut c_void, *mut c_void, *mut c_void, u32);
/// `TrySubmitThreadpoolCallback`'s callback: (instance, context).
pub type SimpleCallback = extern "win64" fn(*mut c_void, *mut c_void);
/// `QueueUserWorkItem`'s function, a thread start routine.
pub type ThreadStart = extern "win64" fn(*mut c_void) -> u32;

/// A lock, even if a thread panicked holding it: what our locks guard is
/// consistent between our operations.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Logs `message` the first time it is reached.
fn warn_once(once: &Once, message: &str) {
    once.call_once(|| tracing::warn!("win32: {message}"));
}

/// The object behind a title's pointer, one more reference to it; none for
/// null.
fn borrow<T>(pointer: *mut c_void) -> Option<Arc<T>> {
    if pointer.is_null() {
        return None;
    }
    let pointer = pointer.cast_const().cast::<T>();
    // SAFETY: a pointer `publish` gave the title, which still holds its
    // reference (it has not closed the object).
    unsafe {
        Arc::increment_strong_count(pointer);
        Some(Arc::from_raw(pointer))
    }
}

/// Drops the title's reference to an object (its `Close*`).
fn release<T>(pointer: *mut c_void) {
    if !pointer.is_null() {
        // SAFETY: as in `borrow`; the title gives its reference back.
        drop(unsafe { Arc::from_raw(pointer.cast_const().cast::<T>()) });
    }
}

/// The pointer the title holds for a new object.
fn publish<T>(object: Arc<T>) -> *mut c_void {
    Arc::into_raw(object).cast_mut().cast()
}

/// `TP_CALLBACK_ENVIRON_V3`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TP_CALLBACK_ENVIRON {
    pub version: u32,
    pub pool: *mut c_void,
    pub cleanup_group: *mut c_void,
    pub cleanup_group_cancel_callback: *mut c_void,
    pub race_dll: *mut c_void,
    pub activation_context: *mut c_void,
    pub finalization_callback: *mut c_void,
    /// Bit 0 `LongFunction`, bit 1 `Persistent`.
    pub flags: u32,
    /// Read only when `version` is 3 or more.
    pub callback_priority: u32,
    pub size: u32,
}

const _: () = assert!(std::mem::size_of::<TP_CALLBACK_ENVIRON>() == 0x48);

/// The callback counts of an object, which its `WaitForThreadpool*Callbacks`
/// waits on.
#[derive(Default)]
struct Counts {
    /// Submitted (or expired, or signaled), not yet started.
    pending: AtomicUsize,
    running: AtomicUsize,
    /// The title closed the object.
    closed: AtomicBool,
    /// Taken when a count drops, for the waiters on `changed`.
    done: Mutex<()>,
    changed: Condvar,
}

impl Counts {
    fn submitted(&self) {
        self.pending.fetch_add(1, Ordering::SeqCst);
    }

    /// The running count rises first: the two are never both 0 between.
    fn started(&self) {
        self.running.fetch_add(1, Ordering::SeqCst);
        self.pending.fetch_sub(1, Ordering::SeqCst);
    }

    fn cancelled(&self, count: usize) {
        let guard = lock(&self.done);
        self.pending.fetch_sub(count, Ordering::SeqCst);
        drop(guard);
        self.changed.notify_all();
    }

    fn finished(&self) {
        let guard = lock(&self.done);
        self.running.fetch_sub(1, Ordering::SeqCst);
        drop(guard);
        self.changed.notify_all();
    }

    /// Waits until nothing is pending and nothing runs but, with `own`, the
    /// caller's own invocation.
    fn wait_idle(&self, own: bool) {
        let mut guard = lock(&self.done);
        while self.pending.load(Ordering::SeqCst) != 0
            || self.running.load(Ordering::SeqCst) > usize::from(own)
        {
            guard = self
                .changed
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// What a job calls.
enum Target {
    Work(Arc<Work>),
    Timer(Arc<Timer>),
    /// A wait and the result its callback gets.
    Wait(Arc<Wait>, u32),
    /// `TrySubmitThreadpoolCallback`'s: callback, context.
    Simple(SimpleCallback, usize),
    /// `QueueUserWorkItem`'s: function, context.
    Legacy(ThreadStart, usize),
}

impl Target {
    fn counts(&self) -> Option<&Counts> {
        match self {
            Target::Work(work) => Some(&work.counts),
            Target::Timer(timer) => Some(&timer.counts),
            Target::Wait(wait, _) => Some(&wait.counts),
            Target::Simple(..) | Target::Legacy(..) => None,
        }
    }

    /// The object's address, as the title holds it; 0 for none.
    fn object(&self) -> usize {
        match self {
            Target::Work(work) => Arc::as_ptr(work) as usize,
            Target::Timer(timer) => Arc::as_ptr(timer) as usize,
            Target::Wait(wait, _) => Arc::as_ptr(wait) as usize,
            Target::Simple(..) | Target::Legacy(..) => 0,
        }
    }
}

/// One queued callback invocation.
struct Job {
    target: Target,
    long: bool,
}

/// A pool's queues, one per priority, and whether it was closed.
#[derive(Default)]
struct Queued {
    jobs: [VecDeque<Job>; 3],
    stopped: bool,
}

impl Queued {
    fn pop(&mut self) -> Option<Job> {
        self.jobs.iter_mut().find_map(VecDeque::pop_front)
    }

    fn len(&self) -> usize {
        self.jobs.iter().map(VecDeque::len).sum()
    }
}

/// A pool of worker threads. `workers` and `idle` change with `queue` held.
pub(crate) struct Pool {
    queue: Mutex<Queued>,
    more: Condvar,
    workers: AtomicUsize,
    idle: AtomicUsize,
    minimum: AtomicUsize,
    maximum: AtomicUsize,
}

/// The process's default pool: as many workers as processors (2 at least).
static DEFAULT: LazyLock<Arc<Pool>> = LazyLock::new(|| Pool::new(Host::logical_processors()));

impl Pool {
    fn new(maximum: usize) -> Arc<Pool> {
        Arc::new(Pool {
            queue: Mutex::new(Queued::default()),
            more: Condvar::new(),
            workers: AtomicUsize::new(0),
            idle: AtomicUsize::new(0),
            minimum: AtomicUsize::new(0),
            maximum: AtomicUsize::new(maximum.max(2)),
        })
    }

    /// Queues a job; starts a worker when more jobs wait than workers idle
    /// and the maximum allows.
    fn enqueue(self: &Arc<Self>, priority: u32, job: Job) {
        let mut queue = lock(&self.queue);
        let priority = priority.min(TP_CALLBACK_PRIORITY_LOW) as usize;
        queue.jobs[priority].push_back(job);
        if queue.len() > self.idle.load(Ordering::SeqCst) {
            self.spawn(&mut queue);
        }
        drop(queue);
        self.more.notify_one();
    }

    /// Starts one more worker if the maximum allows (with the queue held);
    /// whether it did.
    fn spawn(self: &Arc<Self>, _queue: &mut Queued) -> bool {
        let workers = self.workers.load(Ordering::SeqCst);
        if workers >= self.maximum.load(Ordering::SeqCst) {
            return false;
        }
        self.workers.store(workers + 1, Ordering::SeqCst);
        let pool = self.clone();
        let started = std::thread::Builder::new()
            .name("victory-threadpool".into())
            .stack_size(threads::default_stack_size())
            .spawn(move || pool.work());
        match started {
            Ok(_) => true,
            Err(e) => {
                self.workers.fetch_sub(1, Ordering::SeqCst);
                tracing::error!(%e, "win32: no thread-pool worker");
                false
            }
        }
    }

    /// A worker: runs jobs, highest priority first, until the pool is
    /// closed and its queue empty.
    fn work(self: Arc<Self>) {
        // Callbacks are title code, which wants its thread's TEB.
        victory_loader::teb::attach_current_thread();
        loop {
            let job = {
                let mut queue = lock(&self.queue);
                loop {
                    if let Some(job) = queue.pop() {
                        break job;
                    }
                    if queue.stopped {
                        self.workers.fetch_sub(1, Ordering::SeqCst);
                        return;
                    }
                    self.idle.fetch_add(1, Ordering::SeqCst);
                    queue = self
                        .more
                        .wait(queue)
                        .unwrap_or_else(PoisonError::into_inner);
                    self.idle.fetch_sub(1, Ordering::SeqCst);
                }
            };
            run(&self, job);
        }
    }

    /// Takes the object's queued jobs out (they will not run); how many.
    fn cancel(&self, object: usize) -> usize {
        let mut removed = Vec::new();
        {
            let mut queue = lock(&self.queue);
            for jobs in &mut queue.jobs {
                for job in std::mem::take(jobs) {
                    if job.target.object() == object {
                        removed.push(job);
                    } else {
                        jobs.push_back(job);
                    }
                }
            }
        }
        // Dropped with the queue released: a job holds a reference.
        removed.len()
    }
}

/// What a callback environment says: the pool, the priority, whether the
/// callbacks are long.
struct Settings {
    pool: Arc<Pool>,
    priority: u32,
    long: bool,
}

/// The settings of an environment (null: the default pool, `NORMAL`).
fn settings(environ: *const TP_CALLBACK_ENVIRON) -> Settings {
    if environ.is_null() {
        return Settings {
            pool: DEFAULT.clone(),
            priority: TP_CALLBACK_PRIORITY_NORMAL,
            long: false,
        };
    }
    // SAFETY: checked non-null; the title's environment.
    let environ = unsafe { environ.read_unaligned() };
    if !environ.cleanup_group.is_null() {
        static ONCE: Once = Once::new();
        warn_once(&ONCE, "thread pool: cleanup groups are not supported");
    }
    if !environ.race_dll.is_null() {
        static ONCE: Once = Once::new();
        warn_once(&ONCE, "thread pool: RaceDll is not supported");
    }
    let priority = match environ.callback_priority {
        p @ TP_CALLBACK_PRIORITY_HIGH..=TP_CALLBACK_PRIORITY_LOW if environ.version >= 3 => p,
        _ => TP_CALLBACK_PRIORITY_NORMAL,
    };
    Settings {
        pool: borrow::<Pool>(environ.pool).unwrap_or_else(|| DEFAULT.clone()),
        priority,
        long: environ.flags & ENVIRON_LONG_FUNCTION != 0,
    }
}

// Callback instances.

/// A `PTP_CALLBACK_INSTANCE`: one invocation, on the worker's stack while
/// its callback runs, with what to do when the callback returns.
struct Instance {
    pool: Arc<Pool>,
    /// The object's address (0 for none) and its counts (null for none).
    object: usize,
    counts: *const Counts,
    event_to_set: Cell<usize>,
    semaphore_to_release: Cell<(usize, i32)>,
    mutex_to_release: Cell<usize>,
    cs_to_leave: Cell<usize>,
    library_to_free: Cell<usize>,
    /// Counted as finished already (`DisassociateCurrentThreadFromCallback`).
    disassociated: Cell<bool>,
}

thread_local! {
    /// The instance whose callback runs on this thread; null outside one.
    static CURRENT: Cell<*const Instance> = const { Cell::new(std::ptr::null()) };
}

/// The instance behind a title's pointer; none for null.
fn instance<'a>(pointer: *mut c_void) -> Option<&'a Instance> {
    // SAFETY: an instance we passed to a callback that is still running
    // (the pointer is valid only during it).
    unsafe { pointer.cast_const().cast::<Instance>().as_ref() }
}

/// Marks the instance's invocation finished, once.
fn finish(instance: &Instance) {
    if !instance.disassociated.replace(true) {
        // SAFETY: null, or the counts of the object the running job holds.
        if let Some(counts) = unsafe { instance.counts.as_ref() } {
            counts.finished();
        }
    }
}

/// Runs one job and the actions its callback recorded, in Windows' order.
fn run(pool: &Arc<Pool>, job: Job) {
    let counts = job.target.counts();
    if let Some(counts) = counts {
        counts.started();
    }
    let instance = Instance {
        pool: pool.clone(),
        object: job.target.object(),
        counts: counts.map_or(std::ptr::null(), |c| c as *const Counts),
        event_to_set: Cell::new(0),
        semaphore_to_release: Cell::new((0, 0)),
        mutex_to_release: Cell::new(0),
        cs_to_leave: Cell::new(0),
        library_to_free: Cell::new(0),
        disassociated: Cell::new(false),
    };
    if job.long {
        may_run_long(pool);
    }
    let me = &raw const instance;
    let previous = CURRENT.with(|current| current.replace(me));
    let pointer = me.cast_mut().cast::<c_void>();
    match &job.target {
        Target::Work(work) => (work.callback)(
            pointer,
            work.context as *mut c_void,
            Arc::as_ptr(work).cast_mut().cast(),
        ),
        Target::Timer(timer) => (timer.callback)(
            pointer,
            timer.context as *mut c_void,
            Arc::as_ptr(timer).cast_mut().cast(),
        ),
        Target::Wait(wait, result) => (wait.callback)(
            pointer,
            wait.context as *mut c_void,
            Arc::as_ptr(wait).cast_mut().cast(),
            *result,
        ),
        Target::Simple(callback, context) => callback(pointer, *context as *mut c_void),
        Target::Legacy(function, context) => {
            function(*context as *mut c_void);
        }
    }
    CURRENT.with(|current| current.set(previous));
    let cs = instance.cs_to_leave.get();
    if cs != 0 {
        LeaveCriticalSection(cs as *mut RtlCriticalSection);
    }
    let mutex = instance.mutex_to_release.get();
    if mutex != 0 {
        ReleaseMutex(mutex as HANDLE);
    }
    let (semaphore, count) = instance.semaphore_to_release.get();
    if semaphore != 0 {
        ReleaseSemaphore(semaphore as HANDLE, count, std::ptr::null_mut());
    }
    let event = instance.event_to_set.get();
    if event != 0 {
        SetEvent(event as HANDLE);
    }
    let library = instance.library_to_free.get();
    if library != 0 {
        crate::modules::kernel::FreeLibrary(library as *mut c_void);
    }
    finish(&instance);
}

/// Whether the calling thread runs a callback of `object` that still counts
/// (a `WaitForThreadpool*Callbacks` then does not wait for it).
fn own_invocation(object: usize) -> bool {
    let current = CURRENT.with(Cell::get);
    // SAFETY: null, or the instance this thread's running callback has.
    let Some(instance) = (unsafe { current.as_ref() }) else {
        return false;
    };
    if instance.object != object || instance.disassociated.get() {
        return false;
    }
    static ONCE: Once = Once::new();
    warn_once(
        &ONCE,
        "thread pool: a callback waits for its own object's callbacks",
    );
    true
}

/// Starts another worker if none is idle and the maximum allows; whether a
/// thread is free for the pool's other callbacks.
fn may_run_long(pool: &Arc<Pool>) -> bool {
    let mut queue = lock(&pool.queue);
    pool.idle.load(Ordering::SeqCst) > 0 || pool.spawn(&mut queue)
}

/// Tells the pool the callback may run long: TRUE when another worker is
/// idle or was started, FALSE at the pool's maximum.
pub extern "win64" fn CallbackMayRunLong(instance: *mut c_void) -> BOOL {
    match self::instance(instance) {
        Some(instance) => BOOL::from(may_run_long(&instance.pool)),
        None => FALSE,
    }
}

/// The invocation counts as finished for its object's waits from now; the
/// actions on return still run.
pub extern "win64" fn DisassociateCurrentThreadFromCallback(instance: *mut c_void) {
    if let Some(instance) = self::instance(instance) {
        finish(instance);
    }
}

/// Sets `event` after the callback returns.
pub extern "win64" fn SetEventWhenCallbackReturns(instance: *mut c_void, event: HANDLE) {
    if let Some(instance) = self::instance(instance) {
        instance.event_to_set.set(event as usize);
    }
}

/// Releases `semaphore` by `count` after the callback returns.
pub extern "win64" fn ReleaseSemaphoreWhenCallbackReturns(
    instance: *mut c_void,
    semaphore: HANDLE,
    count: u32,
) {
    if let Some(instance) = self::instance(instance) {
        let count = i32::try_from(count).unwrap_or(i32::MAX);
        instance
            .semaphore_to_release
            .set((semaphore as usize, count));
    }
}

/// Releases `mutex` after the callback returns.
pub extern "win64" fn ReleaseMutexWhenCallbackReturns(instance: *mut c_void, mutex: HANDLE) {
    if let Some(instance) = self::instance(instance) {
        instance.mutex_to_release.set(mutex as usize);
    }
}

/// Leaves `cs` after the callback returns.
pub extern "win64" fn LeaveCriticalSectionWhenCallbackReturns(
    instance: *mut c_void,
    cs: *mut RtlCriticalSection,
) {
    if let Some(instance) = self::instance(instance) {
        instance.cs_to_leave.set(cs as usize);
    }
}

/// Frees `module` (our `FreeLibrary`) after the callback returns.
pub extern "win64" fn FreeLibraryWhenCallbackReturns(instance: *mut c_void, module: *mut c_void) {
    if let Some(instance) = self::instance(instance) {
        instance.library_to_free.set(module as usize);
    }
}

// Pools.

/// A new pool: up to 500 workers, none kept.
pub extern "win64" fn CreateThreadpool(_reserved: *mut c_void) -> *mut c_void {
    publish(Pool::new(POOL_MAXIMUM))
}

/// Closes the pool: its workers end once its queue is empty.
pub extern "win64" fn CloseThreadpool(pool: *mut c_void) {
    if let Some(pool) = borrow::<Pool>(pool) {
        lock(&pool.queue).stopped = true;
        pool.more.notify_all();
    }
    release::<Pool>(pool);
}

/// The most workers the pool starts (1 at least); a minimum above it comes
/// down to it.
pub extern "win64" fn SetThreadpoolThreadMaximum(pool: *mut c_void, maximum: u32) {
    if let Some(pool) = borrow::<Pool>(pool) {
        let maximum = (maximum as usize).max(1);
        let _queue = lock(&pool.queue);
        pool.maximum.store(maximum, Ordering::SeqCst);
        if pool.minimum.load(Ordering::SeqCst) > maximum {
            pool.minimum.store(maximum, Ordering::SeqCst);
        }
    }
}

/// The fewest workers the pool keeps: up to `minimum` start now (a maximum
/// below it goes up to it).
pub extern "win64" fn SetThreadpoolThreadMinimum(pool: *mut c_void, minimum: u32) -> BOOL {
    let Some(pool) = borrow::<Pool>(pool) else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    };
    let minimum = minimum as usize;
    let mut queue = lock(&pool.queue);
    pool.minimum.store(minimum, Ordering::SeqCst);
    if pool.maximum.load(Ordering::SeqCst) < minimum {
        pool.maximum.store(minimum, Ordering::SeqCst);
    }
    while pool.workers.load(Ordering::SeqCst) < minimum {
        if !pool.spawn(&mut queue) {
            break;
        }
    }
    TRUE
}

// Work.

/// A `PTP_WORK`.
pub(crate) struct Work {
    callback: WorkCallback,
    context: usize,
    pool: Arc<Pool>,
    priority: u32,
    long: bool,
    counts: Counts,
}

/// A new work object; null and `ERROR_INVALID_PARAMETER` for no callback.
pub extern "win64" fn CreateThreadpoolWork(
    callback: Option<WorkCallback>,
    context: *mut c_void,
    environ: *const TP_CALLBACK_ENVIRON,
) -> *mut c_void {
    let Some(callback) = callback else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return std::ptr::null_mut();
    };
    let settings = settings(environ);
    publish(Arc::new(Work {
        callback,
        context: context as usize,
        pool: settings.pool,
        priority: settings.priority,
        long: settings.long,
        counts: Counts::default(),
    }))
}

/// Queues one invocation of the work's callback (each submit is one).
pub extern "win64" fn SubmitThreadpoolWork(work: *mut c_void) {
    let Some(work) = borrow::<Work>(work) else {
        return;
    };
    work.counts.submitted();
    let job = Job {
        target: Target::Work(work.clone()),
        long: work.long,
    };
    work.pool.enqueue(work.priority, job);
}

/// Waits for the work's callbacks; with `cancel_pending`, those not started
/// are dropped first.
pub extern "win64" fn WaitForThreadpoolWorkCallbacks(work: *mut c_void, cancel_pending: BOOL) {
    let Some(work) = borrow::<Work>(work) else {
        return;
    };
    let object = Arc::as_ptr(&work) as usize;
    if cancel_pending != 0 {
        work.counts.cancelled(work.pool.cancel(object));
    }
    work.counts.wait_idle(own_invocation(object));
}

/// Gives the title's work object back; submitted callbacks still run, and
/// the object goes with the last of them.
pub extern "win64" fn CloseThreadpoolWork(work: *mut c_void) {
    if let Some(work) = borrow::<Work>(work) {
        work.counts.closed.store(true, Ordering::SeqCst);
    }
    release::<Work>(work);
}

/// Queues one call of `callback(instance, context)`, with no object.
pub extern "win64" fn TrySubmitThreadpoolCallback(
    callback: Option<SimpleCallback>,
    context: *mut c_void,
    environ: *const TP_CALLBACK_ENVIRON,
) -> BOOL {
    let Some(callback) = callback else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    };
    let settings = settings(environ);
    let job = Job {
        target: Target::Simple(callback, context as usize),
        long: settings.long,
    };
    settings.pool.enqueue(settings.priority, job);
    TRUE
}

/// Queues one call of `function(context)` on the default pool (its result
/// is dropped).
pub extern "win64" fn QueueUserWorkItem(
    function: Option<ThreadStart>,
    context: *mut c_void,
    flags: u32,
) -> BOOL {
    let Some(function) = function else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    };
    let job = Job {
        target: Target::Legacy(function, context as usize),
        long: flags & WT_EXECUTELONGFUNCTION != 0,
    };
    DEFAULT.enqueue(TP_CALLBACK_PRIORITY_NORMAL, job);
    TRUE
}

// Timers.

/// A `PTP_TIMER`.
pub(crate) struct Timer {
    callback: WorkCallback,
    context: usize,
    pool: Arc<Pool>,
    priority: u32,
    long: bool,
    /// When it next expires; none while it is not set.
    due: Mutex<Option<Instant>>,
    period_ms: AtomicU32,
    window_ms: AtomicU32,
    /// Raised by every set and unset: older expirations are dropped.
    generation: AtomicU64,
    counts: Counts,
}

/// One expiration in the timer thread's heap, the earliest on top.
struct Expiry {
    at: Instant,
    generation: u64,
    timer: Arc<Timer>,
}

impl PartialEq for Expiry {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Order::Equal
    }
}

impl Eq for Expiry {}

impl PartialOrd for Expiry {
    fn partial_cmp(&self, other: &Self) -> Option<Order> {
        Some(self.cmp(other))
    }
}

impl Ord for Expiry {
    /// Reversed: `BinaryHeap` keeps the largest on top.
    fn cmp(&self, other: &Self) -> Order {
        (other.at, other.generation).cmp(&(self.at, self.generation))
    }
}

/// Every pool's timer expirations. Taken before a timer's `due`, and before
/// a pool's queue.
static TIMERS: Mutex<BinaryHeap<Expiry>> = Mutex::new(BinaryHeap::new());

/// Notified when a timer is set, for the timer thread to look again.
static TIMERS_CHANGED: Condvar = Condvar::new();

/// The timer thread: at each expiry, queues one callback of a timer still
/// set at that generation, and sets a periodic one again for a period
/// after.
fn timer_thread() {
    victory_loader::teb::attach_current_thread();
    let mut heap = lock(&TIMERS);
    loop {
        let now = Instant::now();
        match heap.peek().map(|expiry| expiry.at) {
            Some(at) if at <= now => {
                let Some(expiry) = heap.pop() else {
                    continue;
                };
                let timer = expiry.timer;
                if timer.generation.load(Ordering::SeqCst) != expiry.generation {
                    continue;
                }
                let period = timer.period_ms.load(Ordering::SeqCst);
                {
                    let mut due = lock(&timer.due);
                    if period == 0 {
                        *due = None;
                    } else {
                        let next = expiry.at + Duration::from_millis(u64::from(period));
                        *due = Some(next);
                        heap.push(Expiry {
                            at: next,
                            generation: expiry.generation,
                            timer: timer.clone(),
                        });
                    }
                }
                timer.counts.submitted();
                let job = Job {
                    target: Target::Timer(timer.clone()),
                    long: timer.long,
                };
                timer.pool.enqueue(timer.priority, job);
            }
            Some(at) => {
                heap = TIMERS_CHANGED
                    .wait_timeout(heap, at - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            None => {
                heap = TIMERS_CHANGED
                    .wait(heap)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
    }
}

/// Starts the timer thread, the first time a timer is set.
fn start_timer_thread() {
    static STARTED: Once = Once::new();
    STARTED.call_once(|| {
        let started = std::thread::Builder::new()
            .name("victory-threadpool-timers".into())
            .spawn(timer_thread);
        if let Err(e) = started {
            tracing::error!(%e, "win32: no thread-pool timer thread");
        }
    });
}

/// A title's `FILETIME` due time as one signed value; none for null.
fn due_value(due: *const FILETIME) -> Option<i64> {
    // SAFETY: null or the title's FILETIME.
    let due = unsafe { due.as_ref() }?;
    Some((u64::from(due.high) << 32 | u64::from(due.low)) as i64)
}

/// How long from now a due time is (relative, absolute or now, as a
/// waitable timer's); none for a time too far to count.
fn delay_of(due: i64) -> Duration {
    let (ticks, _) = sync::due_ticks(due);
    Duration::from_nanos(ticks.saturating_mul(100))
}

/// Sets (`due`) or unsets (none) a timer; whether it was set before.
fn set_timer(timer: &Arc<Timer>, due: Option<i64>, period_ms: u32, window_ms: u32) -> bool {
    let mut heap = lock(&TIMERS);
    let generation = timer.generation.fetch_add(1, Ordering::SeqCst) + 1;
    heap.retain(|expiry| !Arc::ptr_eq(&expiry.timer, timer));
    let was_set = {
        let mut slot = lock(&timer.due);
        let was_set = slot.is_some();
        *slot = None;
        if let Some(due) = due {
            let now = Instant::now();
            // A time too far to count is 30 years away.
            let at = now
                .checked_add(delay_of(due))
                .unwrap_or_else(|| now + Duration::from_secs(30 * 365 * 86_400));
            timer.period_ms.store(period_ms, Ordering::SeqCst);
            timer.window_ms.store(window_ms, Ordering::SeqCst);
            *slot = Some(at);
            heap.push(Expiry {
                at,
                generation,
                timer: timer.clone(),
            });
        }
        was_set
    };
    drop(heap);
    if due.is_some() {
        start_timer_thread();
        TIMERS_CHANGED.notify_all();
    }
    was_set
}

/// A new timer, not set.
pub extern "win64" fn CreateThreadpoolTimer(
    callback: Option<WorkCallback>,
    context: *mut c_void,
    environ: *const TP_CALLBACK_ENVIRON,
) -> *mut c_void {
    let Some(callback) = callback else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return std::ptr::null_mut();
    };
    let settings = settings(environ);
    publish(Arc::new(Timer {
        callback,
        context: context as usize,
        pool: settings.pool,
        priority: settings.priority,
        long: settings.long,
        due: Mutex::new(None),
        period_ms: AtomicU32::new(0),
        window_ms: AtomicU32::new(0),
        generation: AtomicU64::new(0),
        counts: Counts::default(),
    }))
}

/// Sets the timer to expire at `*due_time` (negative: that many 100 ns from
/// now; positive: an absolute file time; 0: now), then every `period_ms`
/// if that is not 0; a null `due_time` unsets it (callbacks already queued
/// still run). The window is ignored.
pub extern "win64" fn SetThreadpoolTimer(
    timer: *mut c_void,
    due_time: *const FILETIME,
    period_ms: u32,
    window_ms: u32,
) {
    if let Some(timer) = borrow::<Timer>(timer) {
        set_timer(&timer, due_value(due_time), period_ms, window_ms);
    }
}

/// See [`SetThreadpoolTimer`]; whether the timer was set before.
pub extern "win64" fn SetThreadpoolTimerEx(
    timer: *mut c_void,
    due_time: *const FILETIME,
    period_ms: u32,
    window_ms: u32,
) -> BOOL {
    match borrow::<Timer>(timer) {
        Some(timer) => BOOL::from(set_timer(&timer, due_value(due_time), period_ms, window_ms)),
        None => FALSE,
    }
}

/// Whether the timer is set.
pub extern "win64" fn IsThreadpoolTimerSet(timer: *mut c_void) -> BOOL {
    borrow::<Timer>(timer).map_or(FALSE, |timer| BOOL::from(lock(&timer.due).is_some()))
}

/// Waits for the timer's callbacks; with `cancel_pending`, those queued and
/// not started are dropped first (the timer stays set).
pub extern "win64" fn WaitForThreadpoolTimerCallbacks(timer: *mut c_void, cancel_pending: BOOL) {
    let Some(timer) = borrow::<Timer>(timer) else {
        return;
    };
    let object = Arc::as_ptr(&timer) as usize;
    if cancel_pending != 0 {
        timer.counts.cancelled(timer.pool.cancel(object));
    }
    timer.counts.wait_idle(own_invocation(object));
}

/// Unsets the timer and gives the title's object back.
pub extern "win64" fn CloseThreadpoolTimer(timer: *mut c_void) {
    if let Some(object) = borrow::<Timer>(timer) {
        set_timer(&object, None, 0, 0);
        object.counts.closed.store(true, Ordering::SeqCst);
    }
    release::<Timer>(timer);
}

// Waits.

/// A `PTP_WAIT`.
pub(crate) struct Wait {
    callback: WaitCallback,
    context: usize,
    pool: Arc<Pool>,
    priority: u32,
    long: bool,
    /// A manual-reset event of ours that ends a registration's wait.
    cancel: usize,
    /// Raised by every cancel: an older registration delivers nothing.
    generation: AtomicU64,
    registration: Mutex<Registration>,
    counts: Counts,
}

/// The registration in progress: its waiter thread, and whether it has not
/// delivered yet.
#[derive(Default)]
struct Registration {
    waiter: Option<JoinHandle<()>>,
    armed: bool,
}

impl Drop for Wait {
    fn drop(&mut self) {
        CloseHandle(self.cancel as HANDLE);
    }
}

/// Ends the registration in progress, if any, and waits for its waiter
/// thread; whether it had not delivered yet.
fn cancel_registration(wait: &Wait) -> bool {
    let (waiter, armed) = {
        let mut registration = lock(&wait.registration);
        wait.generation.fetch_add(1, Ordering::SeqCst);
        let armed = std::mem::take(&mut registration.armed);
        (registration.waiter.take(), armed)
    };
    if let Some(waiter) = waiter {
        SetEvent(wait.cancel as HANDLE);
        let _ = waiter.join();
        ResetEvent(wait.cancel as HANDLE);
    }
    armed
}

/// A registration's waiter thread: waits for `handle` (or the cancel
/// event) for `ms`, then queues the callback if the registration is still
/// the current one.
fn waiter(wait: Arc<Wait>, handle: usize, ms: u32, generation: u64) {
    victory_loader::teb::attach_current_thread();
    let handles = [handle as HANDLE, wait.cancel as HANDLE];
    let outcome = WaitForMultipleObjects(2, handles.as_ptr(), FALSE, ms);
    let result = match outcome {
        WAIT_OBJECT_0 | WAIT_TIMEOUT | WAIT_ABANDONED_0 => Some(outcome),
        WAIT_FAILED => {
            tracing::warn!(
                handle,
                error = last_error(),
                "win32: a thread-pool wait failed: no callback"
            );
            None
        }
        // The cancel event.
        _ => return,
    };
    let mut registration = lock(&wait.registration);
    if wait.generation.load(Ordering::SeqCst) != generation {
        return;
    }
    registration.armed = false;
    if let Some(result) = result {
        wait.counts.submitted();
        let job = Job {
            target: Target::Wait(wait.clone(), result),
            long: wait.long,
        };
        wait.pool.enqueue(wait.priority, job);
    }
}

/// The milliseconds a wait's `FILETIME` timeout gives (null: `INFINITE`; a
/// time past: 0).
fn timeout_ms(timeout: *const FILETIME) -> u32 {
    let Some(due) = due_value(timeout) else {
        return INFINITE;
    };
    let ms = delay_of(due).as_nanos().div_ceil(1_000_000);
    u32::try_from(ms).unwrap_or(INFINITE - 1).min(INFINITE - 1)
}

/// Cancels the registration in progress, then registers a wait for
/// `handle` (none for null); whether a registration was pending.
fn set_wait(wait: &Arc<Wait>, handle: HANDLE, timeout: *const FILETIME) -> bool {
    let was_armed = cancel_registration(wait);
    if handle.is_null() {
        return was_armed;
    }
    let ms = timeout_ms(timeout);
    let mut registration = lock(&wait.registration);
    let generation = wait.generation.load(Ordering::SeqCst);
    let object = wait.clone();
    let handle = handle as usize;
    let started = std::thread::Builder::new()
        .name("victory-threadpool-wait".into())
        .spawn(move || waiter(object, handle, ms, generation));
    match started {
        Ok(thread) => {
            registration.waiter = Some(thread);
            registration.armed = true;
        }
        Err(e) => tracing::error!(%e, "win32: no thread-pool wait thread"),
    }
    was_armed
}

/// A new wait object, not registered.
pub extern "win64" fn CreateThreadpoolWait(
    callback: Option<WaitCallback>,
    context: *mut c_void,
    environ: *const TP_CALLBACK_ENVIRON,
) -> *mut c_void {
    let Some(callback) = callback else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return std::ptr::null_mut();
    };
    let cancel = CreateEventW(std::ptr::null(), TRUE, FALSE, std::ptr::null());
    if cancel.is_null() {
        return std::ptr::null_mut();
    }
    let settings = settings(environ);
    publish(Arc::new(Wait {
        callback,
        context: context as usize,
        pool: settings.pool,
        priority: settings.priority,
        long: settings.long,
        cancel: cancel as usize,
        generation: AtomicU64::new(0),
        registration: Mutex::new(Registration::default()),
        counts: Counts::default(),
    }))
}

/// Registers a wait for `handle` until `*timeout` (null: no limit; relative
/// or absolute as a timer's due time): one callback with `WAIT_OBJECT_0`,
/// `WAIT_TIMEOUT` or `WAIT_ABANDONED_0`. A registration in progress is
/// cancelled first; a null `handle` only cancels.
pub extern "win64" fn SetThreadpoolWait(
    wait: *mut c_void,
    handle: HANDLE,
    timeout: *const FILETIME,
) {
    if let Some(wait) = borrow::<Wait>(wait) {
        set_wait(&wait, handle, timeout);
    }
}

/// See [`SetThreadpoolWait`]; whether a registration was pending.
pub extern "win64" fn SetThreadpoolWaitEx(
    wait: *mut c_void,
    handle: HANDLE,
    timeout: *const FILETIME,
    _reserved: *mut c_void,
) -> BOOL {
    borrow::<Wait>(wait).map_or(FALSE, |wait| BOOL::from(set_wait(&wait, handle, timeout)))
}

/// Waits for the wait's callbacks; with `cancel_pending`, the registration
/// in progress and the callbacks not started are cancelled first.
pub extern "win64" fn WaitForThreadpoolWaitCallbacks(wait: *mut c_void, cancel_pending: BOOL) {
    let Some(wait) = borrow::<Wait>(wait) else {
        return;
    };
    let object = Arc::as_ptr(&wait) as usize;
    if cancel_pending != 0 {
        cancel_registration(&wait);
        wait.counts.cancelled(wait.pool.cancel(object));
    }
    wait.counts.wait_idle(own_invocation(object));
}

/// Cancels the registration and gives the title's object back; its cancel
/// event is closed when the object goes.
pub extern "win64" fn CloseThreadpoolWait(wait: *mut c_void) {
    if let Some(object) = borrow::<Wait>(wait) {
        cancel_registration(&object);
        object.counts.closed.store(true, Ordering::SeqCst);
    }
    release::<Wait>(wait);
}

pub(crate) fn exports() -> Vec<HleExport> {
    vec![
        hle_export!(CreateThreadpool),
        hle_export!(CloseThreadpool),
        hle_export!(SetThreadpoolThreadMaximum),
        hle_export!(SetThreadpoolThreadMinimum),
        hle_export!(CallbackMayRunLong),
        hle_export!(DisassociateCurrentThreadFromCallback),
        hle_export!(SetEventWhenCallbackReturns),
        hle_export!(ReleaseSemaphoreWhenCallbackReturns),
        hle_export!(ReleaseMutexWhenCallbackReturns),
        hle_export!(LeaveCriticalSectionWhenCallbackReturns),
        hle_export!(FreeLibraryWhenCallbackReturns),
        hle_export!(CreateThreadpoolWork),
        hle_export!(SubmitThreadpoolWork),
        hle_export!(WaitForThreadpoolWorkCallbacks),
        hle_export!(CloseThreadpoolWork),
        hle_export!(TrySubmitThreadpoolCallback),
        hle_export!(QueueUserWorkItem),
        hle_export!(CreateThreadpoolTimer),
        hle_export!(SetThreadpoolTimer),
        hle_export!(SetThreadpoolTimerEx),
        hle_export!(IsThreadpoolTimerSet),
        hle_export!(WaitForThreadpoolTimerCallbacks),
        hle_export!(CloseThreadpoolTimer),
        hle_export!(CreateThreadpoolWait),
        hle_export!(SetThreadpoolWait),
        hle_export!(SetThreadpoolWaitEx),
        hle_export!(WaitForThreadpoolWaitCallbacks),
        hle_export!(CloseThreadpoolWait),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::win32::sync::{CreateEventW, WaitForSingleObject};

    fn null() -> *const TP_CALLBACK_ENVIRON {
        std::ptr::null()
    }

    /// An environment naming `pool` and `priority`.
    fn environ(pool: *mut c_void, priority: u32) -> TP_CALLBACK_ENVIRON {
        TP_CALLBACK_ENVIRON {
            version: 3,
            pool,
            cleanup_group: std::ptr::null_mut(),
            cleanup_group_cancel_callback: std::ptr::null_mut(),
            race_dll: std::ptr::null_mut(),
            activation_context: std::ptr::null_mut(),
            finalization_callback: std::ptr::null_mut(),
            flags: 0,
            callback_priority: priority,
            size: 0x48,
        }
    }

    /// A pool of one worker.
    fn pool_of_one() -> *mut c_void {
        let pool = CreateThreadpool(std::ptr::null_mut());
        SetThreadpoolThreadMaximum(pool, 1);
        pool
    }

    fn event(manual: bool) -> HANDLE {
        CreateEventW(
            std::ptr::null(),
            BOOL::from(manual),
            FALSE,
            std::ptr::null(),
        )
    }

    fn context<T>(value: &T) -> *mut c_void {
        (value as *const T).cast_mut().cast()
    }

    /// The `T` a callback's context points at.
    fn of<'a, T>(context: *mut c_void) -> &'a T {
        // SAFETY: the tests pass a `T` that outlives the callbacks.
        unsafe { &*context.cast_const().cast::<T>() }
    }

    /// Polls `done` for up to 5 s.
    fn eventually(done: impl Fn() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        done()
    }

    /// A relative `FILETIME` of `ms` milliseconds.
    fn after(ms: i64) -> FILETIME {
        let value = (-ms * 10_000) as u64;
        FILETIME {
            low: value as u32,
            high: (value >> 32) as u32,
        }
    }

    extern "win64" fn count(_instance: *mut c_void, context: *mut c_void, _work: *mut c_void) {
        of::<AtomicUsize>(context).fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn each_submit_is_one_callback() {
        victory_loader::teb::attach_current_thread();
        let counter = AtomicUsize::new(0);
        let work = CreateThreadpoolWork(Some(count), context(&counter), null());
        assert!(!work.is_null());
        for _ in 0..3 {
            SubmitThreadpoolWork(work);
        }
        WaitForThreadpoolWorkCallbacks(work, FALSE);
        assert_eq!(counter.load(Ordering::SeqCst), 3);
        CloseThreadpoolWork(work);
        assert!(CreateThreadpoolWork(None, std::ptr::null_mut(), null()).is_null());
        assert_eq!(last_error(), ERROR_INVALID_PARAMETER);
    }

    extern "win64" fn count_slowly(_: *mut c_void, context: *mut c_void, _: *mut c_void) {
        std::thread::sleep(Duration::from_millis(5));
        of::<AtomicUsize>(context).fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn a_cancel_drops_the_callbacks_not_started() {
        victory_loader::teb::attach_current_thread();
        let pool = pool_of_one();
        let environ = environ(pool, TP_CALLBACK_PRIORITY_NORMAL);
        let counter = AtomicUsize::new(0);
        let work = CreateThreadpoolWork(Some(count_slowly), context(&counter), &environ);
        for _ in 0..50 {
            SubmitThreadpoolWork(work);
        }
        WaitForThreadpoolWorkCallbacks(work, TRUE);
        let ran = counter.load(Ordering::SeqCst);
        assert!(ran < 50, "{ran}");
        let object = borrow::<Work>(work).unwrap();
        assert_eq!(object.counts.pending.load(Ordering::SeqCst), 0);
        assert_eq!(object.counts.running.load(Ordering::SeqCst), 0);
        drop(object);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(counter.load(Ordering::SeqCst), ran);
        CloseThreadpoolWork(work);
        CloseThreadpool(pool);
    }

    static ORDER: Mutex<Vec<char>> = Mutex::new(Vec::new());

    extern "win64" fn gate(_: *mut c_void, context: *mut c_void, _: *mut c_void) {
        WaitForSingleObject(context, 5000);
    }

    extern "win64" fn low(_: *mut c_void, _: *mut c_void, _: *mut c_void) {
        lock(&ORDER).push('L');
    }

    extern "win64" fn high(_: *mut c_void, _: *mut c_void, _: *mut c_void) {
        lock(&ORDER).push('H');
    }

    #[test]
    fn high_priority_callbacks_run_first() {
        victory_loader::teb::attach_current_thread();
        let pool = pool_of_one();
        let normal = environ(pool, TP_CALLBACK_PRIORITY_NORMAL);
        let low_environ = environ(pool, TP_CALLBACK_PRIORITY_LOW);
        let high_environ = environ(pool, TP_CALLBACK_PRIORITY_HIGH);
        let open = event(true);
        let blocker = CreateThreadpoolWork(Some(gate), open, &normal);
        let lows = CreateThreadpoolWork(Some(low), std::ptr::null_mut(), &low_environ);
        let highs = CreateThreadpoolWork(Some(high), std::ptr::null_mut(), &high_environ);
        SubmitThreadpoolWork(blocker);
        let blocked = borrow::<Work>(blocker).unwrap();
        assert!(eventually(
            || blocked.counts.running.load(Ordering::SeqCst) == 1
        ));
        for _ in 0..3 {
            SubmitThreadpoolWork(lows);
        }
        for _ in 0..3 {
            SubmitThreadpoolWork(highs);
        }
        SetEvent(open);
        for work in [blocker, lows, highs] {
            WaitForThreadpoolWorkCallbacks(work, FALSE);
            CloseThreadpoolWork(work);
        }
        assert_eq!(*lock(&ORDER), ['H', 'H', 'H', 'L', 'L', 'L']);
        CloseThreadpool(pool);
        CloseHandle(open);
    }

    #[test]
    fn a_periodic_timer_fires_until_unset() {
        victory_loader::teb::attach_current_thread();
        let counter = AtomicUsize::new(0);
        let timer = CreateThreadpoolTimer(Some(count), context(&counter), null());
        assert_eq!(IsThreadpoolTimerSet(timer), FALSE);
        let set = Instant::now();
        SetThreadpoolTimer(timer, &after(20), 10, 0);
        assert_eq!(IsThreadpoolTimerSet(timer), TRUE);
        while counter.load(Ordering::SeqCst) < 3 && set.elapsed() < Duration::from_millis(200) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(counter.load(Ordering::SeqCst) >= 3);
        assert_eq!(SetThreadpoolTimerEx(timer, std::ptr::null(), 0, 0), TRUE);
        assert_eq!(IsThreadpoolTimerSet(timer), FALSE);
        WaitForThreadpoolTimerCallbacks(timer, FALSE);
        let fired = counter.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(counter.load(Ordering::SeqCst), fired);
        CloseThreadpoolTimer(timer);
    }

    extern "win64" fn record_result(_: *mut c_void, context: *mut c_void, _: *mut c_void, r: u32) {
        lock(of::<Mutex<Vec<u32>>>(context)).push(r);
    }

    #[test]
    fn waits_report_the_signal_or_the_timeout() {
        victory_loader::teb::attach_current_thread();
        let results = Mutex::new(Vec::<u32>::new());
        let wait = CreateThreadpoolWait(Some(record_result), context(&results), null());
        assert!(!wait.is_null());

        let signaled = event(false);
        SetThreadpoolWait(wait, signaled, std::ptr::null());
        SetEvent(signaled);
        assert!(eventually(|| *lock(&results) == [WAIT_OBJECT_0]));

        let never = event(false);
        SetThreadpoolWait(wait, never, &after(20));
        assert!(eventually(|| lock(&results).len() == 2));
        assert_eq!(lock(&results)[1], WAIT_TIMEOUT);

        let cancelled = event(false);
        assert_eq!(
            SetThreadpoolWaitEx(wait, cancelled, std::ptr::null(), std::ptr::null_mut()),
            FALSE
        );
        assert_eq!(
            SetThreadpoolWaitEx(
                wait,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut()
            ),
            TRUE
        );
        SetEvent(cancelled);
        std::thread::sleep(Duration::from_millis(50));
        WaitForThreadpoolWaitCallbacks(wait, FALSE);
        assert_eq!(lock(&results).len(), 2);
        CloseThreadpoolWait(wait);
        for handle in [signaled, never, cancelled] {
            CloseHandle(handle);
        }
    }

    /// An event and whether it was still unset inside the callback.
    struct SetsOnReturn {
        event: usize,
        unset_inside: AtomicBool,
    }

    extern "win64" fn set_on_return(instance: *mut c_void, context: *mut c_void, _: *mut c_void) {
        let data = of::<SetsOnReturn>(context);
        SetEventWhenCallbackReturns(instance, data.event as HANDLE);
        std::thread::sleep(Duration::from_millis(10));
        let unset = WaitForSingleObject(data.event as HANDLE, 0) == WAIT_TIMEOUT;
        data.unset_inside.store(unset, Ordering::SeqCst);
    }

    #[test]
    fn the_event_is_set_after_the_callback() {
        victory_loader::teb::attach_current_thread();
        let data = SetsOnReturn {
            event: event(true) as usize,
            unset_inside: AtomicBool::new(false),
        };
        let work = CreateThreadpoolWork(Some(set_on_return), context(&data), null());
        SubmitThreadpoolWork(work);
        assert_eq!(
            WaitForSingleObject(data.event as HANDLE, 5000),
            WAIT_OBJECT_0
        );
        WaitForThreadpoolWorkCallbacks(work, FALSE);
        assert!(data.unset_inside.load(Ordering::SeqCst));
        CloseThreadpoolWork(work);
        CloseHandle(data.event as HANDLE);
    }

    /// Events to say the callback disassociated and to let it go on, and
    /// whether it ended.
    struct Detached {
        started: usize,
        go: usize,
        ended: AtomicBool,
    }

    extern "win64" fn detach(instance: *mut c_void, context: *mut c_void, _: *mut c_void) {
        let data = of::<Detached>(context);
        DisassociateCurrentThreadFromCallback(instance);
        SetEvent(data.started as HANDLE);
        WaitForSingleObject(data.go as HANDLE, 5000);
        data.ended.store(true, Ordering::SeqCst);
    }

    #[test]
    fn a_disassociated_callback_is_not_waited_for() {
        victory_loader::teb::attach_current_thread();
        let data = Detached {
            started: event(true) as usize,
            go: event(true) as usize,
            ended: AtomicBool::new(false),
        };
        let work = CreateThreadpoolWork(Some(detach), context(&data), null());
        SubmitThreadpoolWork(work);
        assert_eq!(
            WaitForSingleObject(data.started as HANDLE, 5000),
            WAIT_OBJECT_0
        );
        WaitForThreadpoolWorkCallbacks(work, FALSE);
        assert!(!data.ended.load(Ordering::SeqCst));
        SetEvent(data.go as HANDLE);
        assert!(eventually(|| data.ended.load(Ordering::SeqCst)));
        CloseThreadpoolWork(work);
        // The callback's last steps are done before the work is gone.
        std::thread::sleep(Duration::from_millis(20));
        CloseHandle(data.started as HANDLE);
        CloseHandle(data.go as HANDLE);
    }

    /// A counter and the event the callback sets.
    struct Counted {
        count: AtomicUsize,
        event: usize,
    }

    extern "win64" fn legacy(context: *mut c_void) -> u32 {
        let data = of::<Counted>(context);
        data.count.fetch_add(1, Ordering::SeqCst);
        SetEvent(data.event as HANDLE);
        7
    }

    #[test]
    fn queue_user_work_item_runs_once() {
        victory_loader::teb::attach_current_thread();
        let data = Counted {
            count: AtomicUsize::new(0),
            event: event(true) as usize,
        };
        assert_eq!(
            QueueUserWorkItem(Some(legacy), context(&data), WT_EXECUTELONGFUNCTION),
            TRUE
        );
        assert_eq!(
            WaitForSingleObject(data.event as HANDLE, 5000),
            WAIT_OBJECT_0
        );
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(data.count.load(Ordering::SeqCst), 1);
        CloseHandle(data.event as HANDLE);
    }

    extern "win64" fn count_and_set(_: *mut c_void, context: *mut c_void, _: *mut c_void) {
        legacy(context);
    }

    #[test]
    fn a_closed_work_still_runs_what_was_submitted() {
        victory_loader::teb::attach_current_thread();
        let pool = pool_of_one();
        let environ = environ(pool, TP_CALLBACK_PRIORITY_NORMAL);
        let data = Counted {
            count: AtomicUsize::new(0),
            event: event(true) as usize,
        };
        let open = event(true);
        let blocker = CreateThreadpoolWork(Some(gate), open, &environ);
        SubmitThreadpoolWork(blocker);
        let work = CreateThreadpoolWork(Some(count_and_set), context(&data), &environ);
        SubmitThreadpoolWork(work);
        CloseThreadpoolWork(work);
        SetEvent(open);
        assert_eq!(
            WaitForSingleObject(data.event as HANDLE, 5000),
            WAIT_OBJECT_0
        );
        assert_eq!(data.count.load(Ordering::SeqCst), 1);
        WaitForThreadpoolWorkCallbacks(blocker, FALSE);
        CloseThreadpoolWork(blocker);
        CloseThreadpool(pool);
        CloseHandle(open);
        CloseHandle(data.event as HANDLE);
    }

    #[test]
    fn every_export_is_listed() {
        assert_eq!(exports().len(), 28);
    }
}
