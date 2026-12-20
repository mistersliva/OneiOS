// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/threads.h, kernel/threads.cpp (G5). Guest threads: pthreads (bsdthread_create/terminate) and the workqueue
//! (workq_kernreturn), each a host thread running guest code natively.
//!
//! OneiOS addition (owner decision 2026-12-12), not in threads.cpp: [`realtime_request`] and [`realtime_demote`], the
//! bounded realtime band for the threads iOS itself marks realtime (see the section at the end).

use core::cell::Cell;
use core::ffi::{c_int, c_long, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use crate::darwin;
use crate::features::{self, Feature};
use crate::global::Global;
use crate::ipc;
use crate::kevent;
use crate::lock::{futex_call, Hold, Lock};
use crate::qos;
use crate::signals::{
    create_host_thread, current_thread, end_if_terminating, guest_signals_set_mask, log_stragglers, set_pthread_made,
    stop_exec_siblings, thread_prepare, thread_retire, threads_retired_reset, ThreadHost,
};
use crate::sys::{FUTEX_WAIT_PRIVATE, FUTEX_WAKE_PRIVATE};
use crate::trap::{Ctx, Sys};
use crate::vm;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct GuestRegs {
    pub x: [u64; 8],
    pub sp: u64,
    pub pc: u64,
    pub x18: u64,
}

/// Values from bsdthread_register.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Registration {
    pub thread_start: u64,
    pub wqthread: u64,
    pub pthread_size: u64,
    pub tsd_offset: u32,
    pub mach_thread_self_offset: u32, // the kernel stores the thread port in this TSD slot
}
pub static g_reg: Global<Registration> = Global::new(Registration {
    thread_start: 0,
    wqthread: 0,
    pthread_size: 0,
    tsd_offset: 0,
    mach_thread_self_offset: 0,
});

fn reg() -> Registration {
    // SAFETY: set by bsdthread_register before any thread is created (the C++ global's rule).
    unsafe { *g_reg.get() }
}

fn futex(addr: &AtomicI32, op: c_int, val: c_int) -> c_long {
    futex_call(addr.as_ptr().cast(), op, val, ptr::null())
}

/// XNU writes the thread's port into its TSD slot along with the TSD base.
///
/// # Safety
/// `x18` is the guest TSD base of a live pthread_t.
unsafe fn set_port_slot(x18: u64, port: u32) {
    // SAFETY: the caller's.
    unsafe { ((x18 + reg().mach_thread_self_offset as u64) as *mut u32).write_unaligned(port) }
}

// ---- per-thread CFS nice mapping (QoS -> nice, strictly SCHED_OTHER, within RLIMIT_NICE) ----
//
// xnuhost drops CAP_SYS_NICE from the ikernel tree by design (so RLIMIT_RTPRIO bounds iOS's
// realtime band below the return guard) and sets RLIMIT_NICE = 28 (lowest nice = -8).
// Without per-thread QoS nice adjustment, every background/utility/maintenance workqueue thread
// spawned by SpringBoard/backboardd or a launching app inherits the main thread's nice (-8 or -4)
// and gets mirrored into xnuhost's UiClamp 768/512 tier (hundreds of threads competing on the 6
// Big/Prime cores). Mapping Darwin QoS classes to Linux nice values here keeps compositor/shell
// UI/render/completion threads at nice -8 while demoting background/utility/maintenance work so
// it cannot preempt Lock->Home or app launch animations.

/// Process scheduling tier, matching `proc.rs::UiSchedTier`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessSchedTier {
    /// `backboardd` and `SpringBoard`: interactive/UI/completion threads run at nice -8.
    CompositorOrShell,
    /// Keep legacy QoS at the UI baseline on hosts without utilization clamps.
    UiFloor,
    /// Foreground apps (`/Applications/*`, `/var/containers/Bundle/Application/*`, excluding `.appex/`).
    ForegroundApp,
    /// Heavy wallpaper/poster extensions (`*PosterExtension*`, `PosterBoard`): capped at nice >= +4.
    BackgroundPoster,
    /// All other daemons and `.appex` extensions (`WidgetRenderer_`, `iconservicesagent`, etc.).
    Default,
}

impl ProcessSchedTier {
    /// Baseline nice for the process's main thread and unspecified plain `pthread_create` threads.
    pub fn baseline_nice(self) -> c_int {
        match self {
            ProcessSchedTier::CompositorOrShell | ProcessSchedTier::UiFloor => -8,
            ProcessSchedTier::ForegroundApp => -4,
            ProcessSchedTier::BackgroundPoster => 4,
            ProcessSchedTier::Default => 0,
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Classifies a guest executable path into its scheduling tier (identical rules to `proc.rs`).
pub fn classify_process_sched_tier(path: &[u8]) -> ProcessSchedTier {
    let base = match path.iter().rposition(|&b| b == b'/') {
        Some(slash) => &path[slash + 1..],
        None => path,
    };
    if base == b"backboardd" || base == b"SpringBoard" {
        return ProcessSchedTier::CompositorOrShell;
    }
    if contains_bytes(base, b"PosterExtension") || base == b"PosterBoard" {
        return ProcessSchedTier::BackgroundPoster;
    }
    let is_app_bundle = path.starts_with(b"/Applications/")
        || path.starts_with(b"/var/containers/Bundle/Application/")
        || path.starts_with(b"/private/var/containers/Bundle/Application/");
    let is_webkit_fg = base.starts_with(b"com.apple.WebKit.GPU") || base.starts_with(b"com.apple.WebKit.WebContent");
    if (is_app_bundle && !contains_bytes(path, b".appex/")) || is_webkit_fg {
        return ProcessSchedTier::ForegroundApp;
    }
    ProcessSchedTier::Default
}

static UI_FLOOR: AtomicBool = AtomicBool::new(false);
static PROCESS_TIER: AtomicI32 = AtomicI32::new(ProcessSchedTier::Default as i32);

pub fn set_ui_nice_floor(enabled: bool) {
    UI_FLOOR.store(enabled, Ordering::Relaxed);
}

// Fork inherits the parent's tier. Recompute only at image replacement,
// instead of scanning the executable path on every workqueue dispatch.
pub fn select_process_tier(path: &[u8]) {
    let mut tier = classify_process_sched_tier(path);
    if tier == ProcessSchedTier::CompositorOrShell && UI_FLOOR.load(Ordering::Relaxed) {
        tier = ProcessSchedTier::UiFloor;
    }
    PROCESS_TIER.store(tier as i32, Ordering::Relaxed);
}

fn current_process_sched_tier() -> ProcessSchedTier {
    use ProcessSchedTier::*;
    match PROCESS_TIER.load(Ordering::Relaxed) {
        v if v == CompositorOrShell as i32 => CompositorOrShell,
        v if v == UiFloor as i32 => UiFloor,
        v if v == ForegroundApp as i32 => ForegroundApp,
        v if v == BackgroundPoster as i32 => BackgroundPoster,
        _ => Default,
    }
}

/// Lowest nice allowed in the ikernel tree under `RLIMIT_NICE = 28` (no `CAP_SYS_NICE`).
pub const kNiceFloor: c_int = -8;
pub const kNiceCeiling: c_int = 19;

// Darwin THREAD_QOS_* class numbers (osfmk/mach/thread_policy.h).
const kQosMaintenance: u32 = 1;
const kQosBackground: u32 = 2;
const kQosUtility: u32 = 3;
const kQosLegacy: u32 = 4; // QOS_CLASS_DEFAULT
const kQosUserInitiated: u32 = 5;
const kQosUserInteractive: u32 = 6;

// bsdthread_create flags (bsd/pthread/kern_support.c).
const kPthreadStartSetSched: u32 = 0x02000000;
const kPthreadStartQosClass: u32 = 0x08000000;
const kBasePriDefault: i32 = 31;

/// Maps `(process_tier, darwin_qos_class, is_event_manager)` to a Linux `SCHED_OTHER` nice value
/// strictly within `kNiceFloor..=kNiceCeiling` (`-8..=19`, never realtime).
pub fn nice_for_qos(tier: ProcessSchedTier, qos: u32, is_manager: bool) -> c_int {
    let eff_qos = if is_manager { kQosUserInteractive } else { qos };
    let n = match tier {
        ProcessSchedTier::CompositorOrShell | ProcessSchedTier::UiFloor => match eff_qos {
            kQosUserInteractive | kQosUserInitiated => -8,
            kQosLegacy | 0 if tier == ProcessSchedTier::UiFloor => -8,
            kQosLegacy | 0 => -6,
            kQosUtility => 0,
            kQosBackground => 6,
            kQosMaintenance => 10,
            _ => -6,
        },
        ProcessSchedTier::ForegroundApp => match eff_qos {
            kQosUserInteractive => -4,
            kQosUserInitiated => -2,
            kQosLegacy | 0 => 0,
            kQosUtility => 4,
            kQosBackground => 10,
            kQosMaintenance => 14,
            _ => 0,
        },
        ProcessSchedTier::BackgroundPoster => match eff_qos {
            kQosUserInteractive | kQosUserInitiated | kQosLegacy | 0 => 4,
            kQosUtility => 8,
            kQosBackground => 12,
            kQosMaintenance => 16,
            _ => 4,
        },
        ProcessSchedTier::Default => match eff_qos {
            kQosUserInteractive => -2,
            kQosUserInitiated | kQosLegacy | 0 => 0,
            kQosUtility => 5,
            kQosBackground => 10,
            kQosMaintenance => 15,
            _ => 0,
        },
    };
    n.clamp(kNiceFloor, kNiceCeiling)
}

/// Extracts the Darwin QoS class (`1..=6`, or `4` default) from a `pthread_priority_t` bitfield.
pub fn qos_from_pthread_priority(pp: u64) -> u32 {
    let qos_bits = ((pp >> 8) & 0x3fff) as u32;
    if qos_bits != 0 {
        qos_bits.trailing_zeros() + 1
    } else {
        kQosLegacy
    }
}

/// Maps a Darwin `pthread_priority_t` (used by `workq_kernreturn` and `bsdthread_ctl`) to Linux nice.
pub fn nice_for_pthread_priority(tier: ProcessSchedTier, pp: u64) -> c_int {
    let is_manager = (pp & 0x02000000) != 0; // _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG
    nice_for_qos(tier, qos_from_pthread_priority(pp), is_manager)
}

/// Maps workqueue `upcall_flags` (lower 12 bits = QoS when `PRIO_QOS` set, or `kFlagManager`) to Linux nice.
fn nice_for_upcall_flags(tier: ProcessSchedTier, flags: u32) -> c_int {
    let is_manager = (flags & kFlagManager) != 0;
    let qos = if (flags & 0x00004000/*PRIO_QOS*/) != 0 { flags & 0xfff } else { kQosLegacy };
    nice_for_qos(tier, qos, is_manager)
}

/// Maps `bsdthread_create` `flags` to the new host thread's Linux nice value.
/// Plain `pthread_create` threads with no QoS/sched flags inherit the process's baseline tier
/// (not a demoted background creator's nice) so `backboardd`'s Metal/render/completion pthreads
/// always run at nice -8.
pub fn nice_for_bsdthread_create(tier: ProcessSchedTier, flags: u32) -> c_int {
    if (flags & kPthreadStartQosClass) != 0 {
        let qos_bits = (flags >> 8) & 0x3fff;
        let qos = if qos_bits != 0 { qos_bits.trailing_zeros() + 1 } else { kQosLegacy };
        return nice_for_qos(tier, qos, false);
    }
    if (flags & kPthreadStartSetSched) != 0 {
        let importance = (flags & 0xffff) as i32;
        if importance >= 45 {
            return nice_for_qos(tier, kQosUserInteractive, false);
        } else if importance >= 37 {
            return nice_for_qos(tier, kQosUserInitiated, false);
        } else if importance >= kBasePriDefault {
            return tier.baseline_nice();
        } else if importance >= 20 {
            return nice_for_qos(tier, kQosUtility, false);
        } else {
            return nice_for_qos(tier, kQosBackground, false);
        }
    }
    tier.baseline_nice()
}

/// Applies a Linux `SCHED_OTHER` nice value to host thread `tid` (`0` = calling thread).
/// Best-effort: never switches scheduling policy and stays within `RLIMIT_NICE`.
fn set_thread_nice(tid: c_int, nice: c_int) {
    let clamped = nice.clamp(kNiceFloor, kNiceCeiling);
    // SAFETY: setpriority(PRIO_PROCESS, tid, nice) adjusts only the target thread's CFS nice.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, tid as libc::id_t, clamped);
    }
}

/// Applies the QoS-mapped Linux nice for `pthread_priority_t` `pp` to the calling thread.
/// Intended for `bsdthread_ctl` QoS updates without requiring `CAP_SYS_NICE`.
pub fn apply_qos_nice_for_priority(pp: u64) {
    let nice = nice_for_pthread_priority(current_process_sched_tier(), pp);
    set_thread_nice(0, nice);
}

/// The nice of a thread that set its own QoS or had a Mach policy set on it (iDroid #3177): background first, then
/// realtime, then its QoS, else what it started with. Realtime is ahead of every QoS of an app or a daemon, level
/// with the compositor's own, and leaves a poster extension behind what is on the screen.
pub fn nice_for_state(tier: ProcessSchedTier, state: u32, base: c_int) -> c_int {
    if qos::background(state) {
        nice_for_qos(tier, kQosBackground, false)
    } else if qos::realtime(state) {
        let best = nice_for_qos(tier, kQosUserInteractive, false);
        if tier == ProcessSchedTier::BackgroundPoster {
            best
        } else {
            best.min(-6)
        }
    } else if qos::qos(state) != 0 {
        nice_for_qos(tier, qos::qos(state), false)
    } else {
        base
    }
}

fn change_state(th: &ThreadHost, change: qos::Change) {
    let mut was = th.sched_state.load(Ordering::SeqCst);
    while let Err(now) =
        th.sched_state.compare_exchange(was, qos::apply(was, change), Ordering::SeqCst, Ordering::SeqCst)
    {
        was = now;
    }
    loop {
        // Again if another change came meanwhile: the last nice set is the last state's.
        let state = th.sched_state.load(Ordering::SeqCst);
        let nice = nice_for_state(current_process_sched_tier(), state, th.base_nice.load(Ordering::SeqCst));
        set_thread_nice(th.host_tid, nice);
        if th.sched_state.load(Ordering::SeqCst) == state {
            return;
        }
    }
}

/// The calling thread asks for `change`.
pub fn change_own_state(change: qos::Change) {
    // SAFETY: the calling thread's own block, or none.
    if let Some(th) = unsafe { current_thread().as_ref() } {
        change_state(th, change);
    }
}

/// thread_policy_set on the thread `port` names, in this process. Another process's thread is left alone.
pub fn change_thread_state(port: u32, change: qos::Change) -> bool {
    crate::signals::with_thread(port, |th| change_state(th, change))
}

/// The calling thread starts over with QoS `qos` (0: none) above `base`: a new thread, a worker at its next request,
/// a process after fork.
fn start_state(qos: u32, base: c_int) {
    // SAFETY: the calling thread's own block, or none.
    if let Some(th) = unsafe { current_thread().as_ref() } {
        th.base_nice.store(base, Ordering::SeqCst);
        th.sched_state.store(qos::state_of(qos), Ordering::SeqCst);
    }
}

/// exec and fork: the process's one thread runs at the program's own nice, whatever the thread it comes from asked for.
pub fn reset_own_state() {
    let base = current_process_sched_tier().baseline_nice();
    set_thread_nice(0, base);
    start_state(0, base);
}

struct Start {
    regs: GuestRegs,
    port: ipc::ThreadPort,
    kevent_flags: u32, // workqueue start: registers are built on the new thread
    worker: *mut Worker,
    sigmask: u32, // creator's Darwin signal mask (0 for workqueue threads)
    initial_nice: c_int,
    pthread_made: bool, // XNU's thread_terminate refuses it
}

/// Threads started and not in the live table yet: exec waits for them too (stop_exec_siblings cannot see them).
static g_starting: AtomicI32 = AtomicI32::new(0);

/// Starts the host thread of `s`. On failure `s` is freed.
fn start_thread(s: Start) -> c_int {
    let s = Box::into_raw(Box::new(s));
    g_starting.fetch_add(1, Ordering::SeqCst);
    let e = detached_attr(|attr| {
        let mut t: libc::pthread_t = 0;
        create_host_thread(&mut t, attr, host_thread_main, s.cast())
    });
    if e != 0 {
        g_starting.fetch_sub(1, Ordering::SeqCst);
        // SAFETY: thread creation failed so host_thread_main never took ownership of s.
        unsafe { drop(Box::from_raw(s)) };
    }
    e
}

thread_local! {
    /// A worker belongs to its host thread. A recycled Mach name cannot select another worker.
    static CURRENT_WORKER: Cell<*mut Worker> = const { Cell::new(ptr::null_mut()) };
}

extern "C" fn host_thread_main(arg: *mut c_void) -> *mut c_void {
    // SAFETY: arg is the Box<Start> spawn/start_worker leaked for this thread.
    let mut s = unsafe { *Box::from_raw(arg.cast::<Start>()) };
    let th = thread_prepare();
    g_starting.fetch_sub(1, Ordering::SeqCst);
    if s.pthread_made {
        set_pthread_made(th);
    }
    guest_signals_set_mask(th, s.sigmask);
    let port = s.port.restore();
    if s.worker.is_null() {
        // Explicit initial nice so plain pthreads spawned from a demoted background worker still get their
        // process/QoS tier, and background pthreads do not inherit nice -8 / -4. Before the port is published: from
        // then on another thread can find this one and set a policy on it.
        set_thread_nice(0, s.initial_nice);
        start_state(0, s.initial_nice);
    }
    // SAFETY: thread_prepare returns this thread's live block.
    let host_tid = unsafe {
        (*th).set_thread_port(port);
        ilog!(kTrap, "  thread port %#x is host tid %d", port.name, (*th).host_tid);
        (*th).host_tid
    };
    if !s.worker.is_null() {
        CURRENT_WORKER.with(|c| c.set(s.worker));
        // SAFETY: s.worker is this thread's live Worker (never freed).
        unsafe {
            (*s.worker).port = port;
            (*s.worker).host_tid.store(host_tid, Ordering::Release);
        }
        // A new workqueue thread: build its upcall here, where waiting is allowed.
        while !wq_start_regs(s.worker, s.kevent_flags, &mut s.regs) {
            park_until_request(s.worker);
            sync_worker_port(th, s.worker);
            s.kevent_flags = 0;
        }
    } else if s.regs.x[1] == s.port.name as u64 {
        s.regs.x[1] = port.name as u64;
    }
    // SAFETY: th is this thread's block; x18 is the new thread's TSD base.
    unsafe {
        (*th).tsd = s.regs.x18;
        set_port_slot(s.regs.x18, (*th).thread_port().name);
    }
    enter_guest(&s.regs)
}

#[cfg(target_arch = "aarch64")]
fn enter_guest(r: &GuestRegs) -> ! {
    // SAFETY: entry.S's entry with x0..x7, sp, pc, x18 laid out as GuestRegs.
    unsafe { crate::signals::idroid_enter_guest_regs(r.x.as_ptr()) }
}

#[cfg(not(target_arch = "aarch64"))]
fn enter_guest(r: &GuestRegs) -> ! {
    let _ = r;
    panic!("guest code runs on aarch64 only")
}

// ---- workqueue ------------------------------------------------------------------

const kWqStackSize: u64 = 512 * 1024;
const kPthreadTOffset: u64 = 12 * 1024;

#[derive(Clone, Copy, Default)]
struct Request {
    upcall_flags: u32, // priority and overcommit bits; KEVENT for event delivery
    wl_id: u64,        // WORKLOOP: the workloop to serve
    sched_qos: u32,    // the QoS it is scheduled at: its own, or the override's it carries (0: its own)
}
const kFlagWorkloop: u32 = 0x00400000; // WQ_FLAG_THREAD_WORKLOOP
const kFlagKevent: u32 = 0x00080000;
const kFlagManager: u32 = 0x00100000; // WQ_FLAG_THREAD_EVENT_MANAGER
const kKeventListLen: u64 = 16;
const kKevSize: u64 = 72;
const kKeventDataSize: u64 = 32 * 1024;
static g_kevent_requested: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)]; // [0] normal, [1] manager
static g_manager_busy: AtomicBool = AtomicBool::new(false); // one event manager thread at a time

const kNiceUnset: c_int = i32::MIN;

struct Worker {
    stack_base: u64, // guard page at stack_base
    port: ipc::ThreadPort,
    host_tid: AtomicI32,  // Linux tid of this worker thread (0 until host_thread_main starts)
    last_nice: AtomicI32, // last applied Linux nice (kNiceUnset before first apply)
    wake: AtomicI32,
    req: Request,
    next_idle: *mut Worker,
    serving_wl: u64,
    constrained: bool, // counted in g_constrained while it runs its request
}

/// A Global so reset_after_fork can construct it again (`new (&g_wq_lock) Lock()`).
static g_wq_lock: Global<Lock> = Global::new(Lock::new());
fn wq_lock() -> &'static Lock {
    // SAFETY: only replaced in a forked child, where no other thread runs.
    unsafe { &*g_wq_lock.get() }
}

/// What g_wq_lock guards.
struct Wq {
    idle: *mut Worker,
    nworkers: c_int,
    spawning: c_int, // workers currently allocating stacks/ports outside g_wq_lock
    constrained: c_int,
    pending: [Request; kMaxPending],
    npending: c_int,
    /// exec: from kill_others until the new image registers its thread functions, no request starts or wakes a worker.
    draining: bool,
}

// XNU's admission: constrained requests (neither overcommit nor event delivery) run on
// at most wq_max_constrained_threads (WORKQUEUE_MAXTHREADS / 8) threads, blocked ones
// included; the rest wait until one of those threads returns. Without the bound a work
// item that keeps re-queueing itself while others block starts a thread each time.
const kMaxConstrained: c_int = 64;
const kMaxThreads: c_int = 512; // WORKQUEUE_MAXTHREADS
const kMaxPending: usize = 1024;

static g_wq: Global<Wq> = Global::new(Wq {
    idle: ptr::null_mut(),
    nworkers: 0,
    spawning: 0,
    constrained: 0,
    pending: [Request { upcall_flags: 0, wl_id: 0, sched_qos: 0 }; kMaxPending],
    npending: 0,
    draining: false,
});

/// # Safety
/// g_wq_lock is held (or the process is single-threaded).
unsafe fn wq() -> &'static mut Wq {
    // SAFETY: the caller's.
    unsafe { &mut *g_wq.get() }
}

fn is_constrained(rq: &Request) -> bool {
    (rq.upcall_flags & (0x00010000 /*OVERCOMMIT*/ | kFlagKevent | kFlagWorkloop | kFlagManager)) == 0
}

/// Priority rank for selecting the next waiting workqueue request when workers are saturated:
/// event manager > workloop/kevent (by QoS) > overcommit (by QoS) > constrained (by QoS).
fn request_rank(rq: &Request) -> u32 {
    let f = rq.upcall_flags;
    let qos = if (f & 0x00004000/*PRIO_QOS*/) != 0 { (f & 0xfff).min(kQosUserInteractive) } else { kQosLegacy };
    if (f & kFlagManager) != 0 {
        100
    } else if (f & (kFlagWorkloop | kFlagKevent)) != 0 {
        50 + qos
    } else if (f & 0x00010000/*OVERCOMMIT*/) != 0 {
        20 + qos
    } else {
        qos
    }
}

/// Enqueues `rq` into `pending[..*npending]`. When full, evicts the oldest lower-priority item
/// so interactive/event work is never dropped behind a flood of background/maintenance items.
fn enqueue_pending(pending: &mut [Request], npending: &mut c_int, rq: Request) -> bool {
    let n = *npending as usize;
    if n < pending.len() {
        pending[n] = rq;
        *npending += 1;
        return true;
    }
    let incoming = request_rank(&rq);
    let mut worst_idx = None;
    let mut worst_rank = incoming;
    for (i, item) in pending.iter().enumerate() {
        let r = request_rank(item);
        if r < worst_rank {
            worst_rank = r;
            worst_idx = Some(i);
        }
    }
    if let Some(i) = worst_idx {
        pending.copy_within(i + 1..n, i);
        pending[n - 1] = rq;
        return true;
    }
    false
}

/// Selects and removes the highest-priority eligible request from `pending[..*npending]`
/// (preserving FIFO order among equal ranks).
fn dequeue_best_pending(pending: &mut [Request], npending: &mut c_int, constrained_full: bool) -> Option<Request> {
    let n = *npending as usize;
    let mut best_idx: Option<usize> = None;
    let mut best_rank: u32 = 0;
    for (i, item) in pending[..n].iter().enumerate() {
        if constrained_full && is_constrained(item) {
            continue;
        }
        let r = request_rank(item);
        if best_idx.is_none() || r > best_rank {
            best_rank = r;
            best_idx = Some(i);
        }
    }
    let i = best_idx?;
    let rq = pending[i];
    pending.copy_within(i + 1..n, i);
    *npending -= 1;
    Some(rq)
}

/// The QoS a request is scheduled at, its override included (0: the one of its flags).
fn requested_qos(pp: u32) -> u32 {
    if features::on(Feature::QosPolicy) {
        qos::request_qos(pp)
    } else {
        0
    }
}

/// A request's flags as its nice is chosen: the override's QoS in place of its own, which stays what libdispatch reads.
fn scheduled_flags(flags: u32, sched_qos: u32) -> u32 {
    if sched_qos != 0 && flags & 0x00004000 /*PRIO_QOS*/ != 0 {
        (flags & !0xfff) | sched_qos
    } else {
        flags
    }
}

fn upcall_from_priority(pp: u64) -> u32 {
    let qos_bits = ((pp >> 8) & 0x3fff) as u32;
    let qos = if qos_bits != 0 { qos_bits.trailing_zeros() + 1 } else { 4 }; // default
    let mut f = 0x00040000 /*NEWSPI*/ | 0x00004000 /*PRIO_QOS*/ | (qos & 0xfff);
    if pp & 0x80000000 != 0 {
        f |= 0x00010000; // OVERCOMMIT
    }
    // The cooperative pool (Swift concurrency): the worker must come up marked as such,
    // or libdispatch drains the ordinary root queue of that QoS and the tasks never run.
    if pp & 0x08000000 != 0 {
        f |= 0x01000000; // _PTHREAD_PRIORITY_COOPERATIVE_FLAG -> WQ_FLAG_THREAD_COOPERATIVE
    }
    f
}

// Registers for entering _pthread_wqthread on a worker's stack. For a KEVENT upcall the
// events go below the pthread_t, their message data below them (xnu's layout), and
// `changes` (from THREAD_KEVENT_RETURN) are applied first. Returns false when a KEVENT
// upcall finds nothing to deliver.
fn wq_regs(w: *mut Worker, flags: u32, reuse: bool, out: &mut GuestRegs, changes: u64, nchanges: c_int) -> bool {
    // SAFETY: w is a live worker (never freed), touched by its own thread here.
    let w = unsafe { &mut *w };
    let g = reg();
    let self_ = w.stack_base + kWqStackSize + vm::kPage + kPthreadTOffset;
    let mut r = GuestRegs { pc: g.wqthread, ..Default::default() };
    r.x[0] = self_;
    r.x[1] = w.port.name as u64;
    r.x[2] = w.stack_base + vm::kPage; // stack bottom (above the guard)
    r.x[3] = 0;
    r.x[5] = 0;
    r.sp = self_ & !15u64;
    if flags & kFlagWorkloop != 0 {
        let list = self_ - kKeventListLen * kKevSize;
        let data = list - kKeventDataSize - 16;
        let mut left = 0u64;
        let id = if w.serving_wl != 0 { w.serving_wl } else { w.req.wl_id };
        let n = kevent::workloop_collect(
            id,
            changes,
            nchanges,
            list,
            data,
            kKeventDataSize,
            &mut left,
            reuse && w.serving_wl == id,
            w.port.name,
        );
        if n <= 0 {
            w.serving_wl = 0;
            return false;
        }
        w.serving_wl = id;
        r.x[3] = list;
        r.x[5] = n as u64;
        r.sp = (data + left) & !15u64;
    } else if flags & kFlagKevent != 0 {
        let manager = flags & kFlagManager != 0;
        let list = self_ - kKeventListLen * kKevSize;
        let data = list - kKeventDataSize;
        let mut left = 0u64;
        let n;
        if manager {
            // The event manager is exclusive: the thread that holds it (serving_wl == ~0)
            // keeps it until a collection finds nothing; others deliver nothing.
            if w.serving_wl != !0u64
                && g_manager_busy.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err()
            {
                // The busy manager rescans when it finishes; this request is spent (left set,
                // it would swallow every later manager request).
                g_kevent_requested[1].store(false, Ordering::SeqCst);
                return false;
            }
            w.serving_wl = !0u64; // marks the manager thread
            g_kevent_requested[1].store(false, Ordering::SeqCst);
            n = kevent::workq_collect(changes, nchanges, list, data, kKeventDataSize, &mut left, true);
            if n <= 0 {
                w.serving_wl = 0;
                g_manager_busy.store(false, Ordering::SeqCst);
                if kevent::workq_pending(true) {
                    kevent_request(true);
                }
                return false;
            }
        } else {
            g_kevent_requested[0].store(false, Ordering::SeqCst);
            n = kevent::workq_collect(changes, nchanges, list, data, kKeventDataSize, &mut left, false);
            if kevent::workq_pending(false) {
                kevent_request(false);
            }
            if n <= 0 {
                return false;
            }
        }
        r.x[3] = list;
        r.x[5] = n as u64;
        r.sp = (data + left) & !15u64;
    } else if nchanges != 0 {
        kevent::workq_apply(changes, nchanges);
    }
    r.x[4] = (flags | 0x00200000 /*TSD_BASE_SET*/ | if reuse { 0x00020000 /*REUSE*/ } else { 0 }) as u64;
    r.x18 = self_ + g.tsd_offset as u64;
    // Update this worker thread's Linux CFS nice lazily when entering/restarting guest work
    // (skip flags == 0, which is a workq_apply-only cleanup call right before parking).
    if flags != 0 {
        let tier = current_process_sched_tier();
        let want_nice = nice_for_upcall_flags(tier, scheduled_flags(flags, w.req.sched_qos));
        // What the last request's work set on this thread ends with it.
        // SAFETY: the worker's own thread runs this, with its live block (a host test has none).
        let touched = unsafe { current_thread().as_ref() }
            .is_some_and(|th| th.sched_state.load(Ordering::SeqCst) & qos::kTouched != 0);
        if touched {
            start_state(0, want_nice);
        } else if let Some(th) = unsafe { current_thread().as_ref() } {
            th.base_nice.store(want_nice, Ordering::SeqCst);
        }
        if touched || w.last_nice.load(Ordering::Relaxed) != want_nice {
            set_thread_nice(0, want_nice);
            w.last_nice.store(want_nice, Ordering::Release);
        }
    }
    *out = r;
    true
}

/// Allocates a worker's guest stack, guard page, and thread port OUTSIDE `g_wq_lock` so
/// mmap/mprotect/ipc locks never stall concurrent workqueue wakeups or event delivery.
fn allocate_worker() -> *mut Worker {
    let size = kWqStackSize + vm::kPage + kPthreadTOffset + reg().pthread_size;
    let mut base = 0x170000000u64;
    if vm::map_anon(&mut base, size, 0, 1 /*ANYWHERE*/, 3) != 0 {
        return ptr::null_mut();
    }
    vm::protect(base, vm::kPage, 0); // guard
    Box::into_raw(Box::new(Worker {
        stack_base: base,
        port: ipc::ThreadPort::create(),
        host_tid: AtomicI32::new(0),
        last_nice: AtomicI32::new(kNiceUnset),
        wake: AtomicI32::new(0),
        req: Request::default(),
        next_idle: ptr::null_mut(),
        serving_wl: 0,
        constrained: false,
    }))
}

fn detached_attr(f: impl FnOnce(*const libc::pthread_attr_t) -> c_int) -> c_int {
    // SAFETY: a pthread_attr_t initialised, used and destroyed here.
    unsafe {
        let mut attr: libc::pthread_attr_t = core::mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        libc::pthread_attr_setstacksize(&mut attr, 64 * 1024);
        let e = f(&attr);
        libc::pthread_attr_destroy(&mut attr);
        e
    }
}

/// Hands `rq` to an idle worker or spawns a new one. All heavy operations (stack mmap/mprotect,
/// IPC port creation, pthread_create, setpriority, futex_wake) run outside `g_wq_lock`.
fn dispatch_worker_request(rq: &Request) {
    let constrained = is_constrained(rq);
    let want_nice = nice_for_upcall_flags(current_process_sched_tier(), scheduled_flags(rq.upcall_flags, rq.sched_qos));

    enum Action {
        Done,
        Wake(*mut Worker),
        Spawn,
    }

    let action = {
        let _h = Hold::new(wq_lock());
        // SAFETY: under g_wq_lock.
        let q = unsafe { wq() };
        if q.draining {
            Action::Done
        } else if constrained && q.constrained >= kMaxConstrained {
            if !enqueue_pending(&mut q.pending, &mut q.npending, *rq) {
                logf!("ikernel: workqueue: constrained request dropped (queue full)");
            }
            Action::Done
        } else if !q.idle.is_null() {
            if constrained {
                q.constrained += 1;
            }
            let w = q.idle;
            // SAFETY: an idle worker parked in park_until_request; its fields are ours until we
            // store wake = 1 below (outside g_wq_lock).
            unsafe {
                q.idle = (*w).next_idle;
                (*w).constrained = constrained;
                (*w).req = *rq;
            }
            Action::Wake(w)
        } else if q.nworkers + q.spawning >= kMaxThreads {
            let _ = enqueue_pending(&mut q.pending, &mut q.npending, *rq);
            Action::Done
        } else {
            if constrained {
                q.constrained += 1;
            }
            q.spawning += 1;
            Action::Spawn
        }
    };

    match action {
        Action::Done => {}
        Action::Wake(w) => {
            // SAFETY: w was popped off q.idle and still sleeps on wake == 0, so this thread has
            // exclusive ownership of w until wake.store(1, Release) below. Boost a previously
            // demoted worker's nice BEFORE releasing wake = 1 and calling futex_wake so CFS
            // schedules it immediately at the new priority with zero race against reuse.
            unsafe {
                let prev = (*w).last_nice.load(Ordering::Acquire);
                let tid = (*w).host_tid.load(Ordering::Acquire);
                if tid > 0 && prev != kNiceUnset && want_nice < prev {
                    set_thread_nice(tid, want_nice);
                    (*w).last_nice.store(want_nice, Ordering::Release);
                }
                (*w).wake.store(1, Ordering::Release);
                futex(&(*w).wake, FUTEX_WAKE_PRIVATE, 1);
            }
        }
        Action::Spawn => {
            let w = allocate_worker();
            if w.is_null() {
                let _h = Hold::new(wq_lock());
                // SAFETY: under g_wq_lock.
                let q = unsafe { wq() };
                q.spawning -= 1;
                if constrained {
                    q.constrained -= 1;
                }
                logf!("ikernel: workqueue: no worker available");
                return;
            }
            // SAFETY: w is newly allocated and not running yet.
            let port = unsafe {
                (*w).constrained = constrained;
                (*w).req = *rq;
                (*w).port
            };
            {
                // Counted as starting before `spawning` goes down: exec sees the worker in one of the two.
                g_starting.fetch_add(1, Ordering::SeqCst);
                let _h = Hold::new(wq_lock());
                // SAFETY: under g_wq_lock.
                let q = unsafe { wq() };
                q.spawning -= 1;
                q.nworkers += 1;
            }
            let _counted = StartingGuard;
            let e = start_thread(Start {
                regs: GuestRegs::default(),
                port,
                kevent_flags: rq.upcall_flags,
                worker: w,
                sigmask: 0,
                initial_nice: want_nice,
                pthread_made: true,
            });
            if e != 0 {
                // SAFETY: the failed start never published the worker.
                let worker = unsafe { Box::from_raw(w) };
                port.terminate(port.name);
                vm::deallocate(worker.stack_base, kWqStackSize + vm::kPage + kPthreadTOffset + reg().pthread_size);
                {
                    let _h = Hold::new(wq_lock());
                    // SAFETY: under g_wq_lock.
                    let q = unsafe { wq() };
                    q.nworkers -= 1;
                    if constrained {
                        q.constrained -= 1;
                    }
                }
                logf!("ikernel: workqueue: thread failed");
                return;
            }
            ilog!(kTrap, "  workq: new worker port %#x flags %#x", port.name, rq.upcall_flags);
        }
    }
}

fn sync_worker_port(th: *mut ThreadHost, worker: *mut Worker) {
    // SAFETY: both objects belong to the current host thread. No workqueue or
    // kevent lock is held during the IPC lookup.
    let (th, worker) = unsafe { (&*th, &mut *worker) };
    let current = th.thread_port();
    let live = current.restore();
    if current != live {
        th.set_thread_port(live);
    }
    if worker.port != live {
        kevent::workloop_rebind_thread(worker.serving_wl, worker.port.name, live.name);
        worker.port = live;
    }
}

// Blocks until dispatch_worker_request hands this worker a request (w->req).
fn park_until_request(w: *mut Worker) {
    {
        let _h = Hold::new(wq_lock());
        // SAFETY: under g_wq_lock; w is this thread's worker.
        let (q, w) = unsafe { (wq(), &mut *w) };
        if w.constrained {
            q.constrained -= 1;
            w.constrained = false;
        }
        // Take the highest-priority eligible waiting request instead of parking (FIFO within equal rank).
        if let Some(rq) = dequeue_best_pending(&mut q.pending, &mut q.npending, q.constrained >= kMaxConstrained) {
            let c = is_constrained(&rq);
            w.req = rq;
            if c {
                q.constrained += 1;
            }
            w.constrained = c;
            return;
        }
        w.wake.store(0, Ordering::SeqCst);
        w.next_idle = q.idle;
        q.idle = w;
    }
    // SAFETY: workers are never freed; wake is atomic.
    let wake = unsafe { &(*w).wake };
    while wake.load(Ordering::Acquire) == 0 {
        end_if_terminating();
        futex(wake, FUTEX_WAIT_PRIVATE, 0);
    }
}

fn wq_start_regs(w: *mut Worker, mut flags: u32, r: &mut GuestRegs) -> bool {
    if flags == 0 {
        // SAFETY: w is this thread's worker.
        flags = unsafe { (*w).req.upcall_flags };
    }
    wq_regs(w, flags, false, r, 0, 0)
}

fn restart(c: &mut Ctx, r: &GuestRegs) {
    // SAFETY: c.uc and c.th are the live frame and block of this call.
    unsafe {
        let m = &mut (*c.uc).uc_mcontext;
        m.regs = [0; 31];
        m.regs[..8].copy_from_slice(&r.x);
        m.regs[18] = r.x18;
        m.sp = r.sp;
        m.pc = r.pc;
        (*c.th).tsd = r.x18;
        set_port_slot(r.x18, (*c.th).thread_port().name);
    }
}

// WQOPS_THREAD_RETURN / THREAD_KEVENT_RETURN: apply returned changes, deliver more
// events at once if there are some, else park until a request arrives and restart
// _pthread_wqthread with REUSE by rewriting the saved context.
fn park_worker(c: &mut Ctx, changes: u64, nchanges: c_int, kevent_thread: bool, workloop: bool) -> bool {
    let w = CURRENT_WORKER.with(Cell::get);
    if w.is_null() || c.th.is_null() {
        return false;
    }
    sync_worker_port(c.th, w);
    let mut r = GuestRegs::default();
    // SAFETY: w is this thread's worker (only it reads req outside the lock while running).
    let flags = |w: *mut Worker| unsafe { (*w).req.upcall_flags };
    if workloop {
        // Same workloop again if it still has work (its changes applied first).
        if wq_regs(w, flags(w) | kFlagWorkloop | kFlagKevent, true, &mut r, changes, nchanges) {
            restart(c, &r);
            return true;
        }
        // SAFETY: as above.
        unsafe { (*w).serving_wl = 0 };
        loop {
            park_until_request(w);
            sync_worker_port(c.th, w);
            if wq_regs(w, flags(w), true, &mut r, 0, 0) {
                break;
            }
        }
        restart(c, &r);
        return true;
    }
    if kevent_thread && wq_regs(w, flags(w) | kFlagKevent, true, &mut r, changes, nchanges) {
        // more events of the same kind: deliver at once
        restart(c, &r);
        return true;
    }
    if !kevent_thread && nchanges != 0 {
        let mut ignored = GuestRegs::default();
        wq_regs(w, 0, true, &mut ignored, changes, nchanges);
    }
    loop {
        park_until_request(w);
        sync_worker_port(c.th, w);
        if wq_regs(w, flags(w), true, &mut r, 0, 0) {
            break;
        }
    }
    restart(c, &r);
    true
}

/// A workloop has events or a thread request: make sure a thread will serve it.
pub fn workloop_request(id: u64, qos: i32) {
    // Called with the kevent lock held; one request per idle workloop (it is marked as
    // being served when a thread collects it).
    let mut q = 4u32;
    let qos_bits = ((qos as u32) >> 8) & 0x3fff;
    if qos_bits != 0 {
        q = qos_bits.trailing_zeros() + 1;
    }
    ilog!(kTrap, "  workq: workloop %#llx request qos %u", id as libc::c_ulonglong, q);
    let rq = Request {
        upcall_flags: 0x00040000 | 0x00004000 | q | kFlagKevent | kFlagWorkloop,
        wl_id: id,
        sched_qos: requested_qos(qos as u32),
    };
    dispatch_worker_request(&rq);
}

/// In a new process (fork) or after exec: forget the workqueue and workers of
/// the old image (their host threads are gone).
pub fn reset_after_fork() {
    // SAFETY: a forked child runs one thread: nothing holds or reads the lock.
    unsafe {
        ptr::write(g_wq_lock.get(), Lock::new());
        wq().draining = false;
        g_execing.store(false, Ordering::SeqCst);
        reset_workers(wq());
    }
    threads_retired_reset();
}

/// Forgets the old image's workers. Called with g_wq_lock held, or in a process with one thread.
fn reset_workers(q: &mut Wq) {
    CURRENT_WORKER.with(|c| c.set(ptr::null_mut()));
    g_starting.store(0, Ordering::SeqCst);
    q.idle = ptr::null_mut();
    q.nworkers = 0;
    q.spawning = 0;
    q.constrained = 0;
    q.npending = 0;
    g_kevent_requested[0].store(false, Ordering::SeqCst);
    g_kevent_requested[1].store(false, Ordering::SeqCst);
    g_manager_busy.store(false, Ordering::SeqCst);
}

/// The image registered its thread functions (bsdthread_register): workers may start.
pub fn registered() {
    let _h = Hold::new(wq_lock());
    // SAFETY: under g_wq_lock.
    unsafe { wq() }.draining = false;
}

/// exec: the other guest threads of the process end, before anything of the old image goes. The host's own helper
/// threads (kevent, timers) stay: until the new image registers, what they request starts no worker.
pub fn kill_others() {
    if g_execing.swap(true, Ordering::SeqCst) {
        // Another thread is replacing the image, and ends this one.
        loop {
            end_if_terminating();
            // SAFETY: plain pause; the request's signal, sent again until it is taken, ends it.
            unsafe { libc::pause() };
        }
    }
    {
        let _h = Hold::new(wq_lock());
        // SAFETY: under g_wq_lock.
        unsafe { wq() }.draining = true;
    }
    let alone = || {
        let spawning = {
            let _h = Hold::new(wq_lock());
            // SAFETY: under g_wq_lock.
            unsafe { wq() }.spawning
        };
        // In this order: a thread leaves each count only after it is in the next.
        spawning <= 0 && g_starting.load(Ordering::SeqCst) <= 0
    };
    let tick = libc::timespec { tv_sec: 0, tv_nsec: 2 * 1000 * 1000 };
    let mut ended = false;
    for _ in 0..kExecDrainTries {
        if stop_exec_siblings() && alone() && stop_exec_siblings() {
            ended = true;
            break;
        }
        // SAFETY: plain nanosleep.
        unsafe { libc::nanosleep(&tick, ptr::null_mut()) };
    }
    if !ended {
        // Each still has its request, so it ends before it runs guest code again.
        log_stragglers();
    }
    let _h = Hold::new(wq_lock());
    // SAFETY: under g_wq_lock.
    reset_workers(unsafe { wq() });
    g_execing.store(false, Ordering::SeqCst);
}

static g_execing: AtomicBool = AtomicBool::new(false); // one thread replaces the image

/// 2 ms each: a thread in a long host call (a file read) gets 4 s to return from it.
const kExecDrainTries: c_int = 2000;

/// The second count of a thread being started, dropped once start_thread has made its own.
struct StartingGuard;
impl Drop for StartingGuard {
    fn drop(&mut self) {
        g_starting.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The workqueue kqueue has deliverable events: make sure a worker will collect them.
pub fn kevent_request(manager: bool) {
    if manager && g_manager_busy.load(Ordering::SeqCst) {
        return; // the busy manager collects on return
    }

    if g_kevent_requested[manager as usize].compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return;
    }
    {
        let _h = Hold::new(wq_lock());
        // SAFETY: under g_wq_lock.
        if unsafe { wq() }.draining {
            // No worker would come to clear the reservation.
            g_kevent_requested[manager as usize].store(false, Ordering::SeqCst);
            return;
        }
    }
    ilog!(kTrap, "  workq: kevent request%s", if manager { c" (manager)" } else { c"" }.as_ptr());
    // The manager thread carries no QoS; a kevent thread runs at default QoS (4).
    let rq = Request {
        upcall_flags: if manager {
            0x00040000 | kFlagKevent | kFlagManager
        } else {
            0x00040000 | 0x00004000 | 4 | kFlagKevent
        },
        wl_id: 0,
        sched_qos: 0,
    };
    dispatch_worker_request(&rq);
}

fn spawn_with_nice(r: &GuestRegs, thread_port: ipc::ThreadPort, initial_nice: c_int, pthread_made: bool) {
    let cur = current_thread();
    let sigmask = if !cur.is_null() {
        // SAFETY: cur is the calling thread's live ThreadHost block.
        unsafe { (*cur).guest_sigmask }
    } else {
        0
    };
    start_thread(Start {
        regs: *r,
        port: thread_port,
        kevent_flags: 0,
        worker: ptr::null_mut(),
        sigmask,
        initial_nice,
        pthread_made,
    });
}

/// Starts a host thread that enters guest code with these registers.
pub fn spawn(r: &GuestRegs, thread_port: u32) {
    spawn_with_nice(r, ipc::ThreadPort::from_name(thread_port), current_process_sched_tier().baseline_nice(), false);
}

/// bsdthread_create(func, func_arg, stack, pthread, flags)
pub fn bsdthread_create(c: &mut Ctx, a: &[u64]) -> Sys {
    let _ = c;
    let raw_flags = a[4] as u32;
    let mut flags = raw_flags;
    if flags & 0x01000000 == 0 {
        return Sys::fail(darwin::EINVAL_); // PTHREAD_START_CUSTOM
    }
    flags &= !0x20000000u32; // SUSPENDED
    flags |= 0x10000000; // TSD_BASE_SET
    let port = ipc::ThreadPort::create();
    let mut r = GuestRegs { pc: reg().thread_start, ..Default::default() };
    r.x[0] = a[3]; // pthread_t
    r.x[1] = port.name as u64;
    r.x[2] = a[0]; // func
    r.x[3] = a[1]; // arg
    r.x[4] = a[2]; // stack
    r.x[5] = flags as u64;
    r.sp = a[2];
    r.x18 = a[3] + reg().tsd_offset as u64;
    // The port is in the new thread's TSD before the call returns: pthread_join reads it
    // to tell a running thread from an exited one.
    // SAFETY: a[3] is the guest's pthread_t, mapped by libpthread before the call.
    unsafe { set_port_slot(r.x18, port.name) };
    let initial_nice = nice_for_bsdthread_create(current_process_sched_tier(), raw_flags);
    spawn_with_nice(&r, port, initial_nice, true);
    // SAFETY: as above.
    let sig = unsafe { (a[3] as *const u64).read_unaligned() };
    ilog!(
        kTrap,
        "  bsdthread_create: port %#x pthread %#llx sig %#llx flags %#x",
        port.name,
        a[3] as libc::c_ulonglong,
        sig as libc::c_ulonglong,
        flags
    );
    Sys::ok(a[3])
}

/// bsdthread_terminate(stackaddr, size, kthport, sem)
pub fn bsdthread_terminate(c: &mut Ctx, a: &[u64]) -> Sys {
    if a[0] != 0 && a[1] != 0 {
        vm::deallocate(a[0], a[1]);
    }
    if a[3] != 0 {
        ipc::semaphore_signal(a[3] as u32, false);
    }
    // The thread is gone: so is its port, and the right libpthread kept for it (a[2]) is
    // released, as XNU does here.
    if !c.th.is_null() {
        // SAFETY: the current thread block remains live until thread_retire.
        unsafe { (*c.th).thread_port() }.terminate(a[2] as u32);
    }
    // SAFETY: plain system calls.
    unsafe {
        if libc::gettid() == libc::getpid() {
            // The main thread (dispatch_main): a host leader that exits turns the process into
            // a zombie in /proc while its threads run on. Park it instead.
            loop {
                end_if_terminating();
                libc::pause();
            }
        }
        thread_retire();
        libc::pthread_exit(ptr::null_mut())
    }
}

/// workq_kernreturn(options, item, affinity, prio)
pub fn workq_kernreturn(c: &mut Ctx, a: &[u64]) -> Sys {
    let op = a[0] as u32;
    let x01 = |c: &Ctx| {
        // SAFETY: the live frame of this call.
        unsafe { Sys::ok2(*c.x(), *c.x().add(1)) } // keeps the new x0/x1
    };
    match op {
        0x020 | 0x030 => {
            // WQOPS_QUEUE_REQTHREADS(n = a[2], priority = a[3])
            let n = a[2] as c_int;
            let rq =
                Request { upcall_flags: upcall_from_priority(a[3]), wl_id: 0, sched_qos: requested_qos(a[3] as u32) };
            for _ in 0..n {
                dispatch_worker_request(&rq);
            }
            Sys::ok(0)
        }
        0x004 | 0x100 | 0x040 => {
            // WQOPS_THREAD_{,WORKLOOP_,KEVENT_}RETURN. Plain return carries no changes.
            let (changes, n) = if op == 0x004 { (0, 0) } else { (a[1], a[2] as c_int) };
            if !park_worker(c, changes, n, op == 0x040, op == 0x100) {
                return Sys::fail(darwin::EINVAL_);
            }
            x01(c)
        }
        // QUEUE_NEWSPISUPP, SET_EVENT_MANAGER_PRIORITY, SETUP_DISPATCH
        0x010 | 0x080 | 0x400 => Sys::ok(0),
        0x200 => Sys::ok(0), // SHOULD_NARROW
        _ => {
            ilog!(kMissing, "workq_kernreturn op %#x", op);
            Sys::fail(darwin::ENOTSUP_)
        }
    }
}

// ---- realtime (OneiOS, owner decision 2026-12-12) ------------------------------------------------------------------
//
// Not in threads.cpp: iDroid keeps every thread timeshare (mig.cpp's thread_policy_set is a hint). In OneiOS, threads iOS
// itself marks realtime get SCHED_FIFO within 1..40: Mach THREAD_TIME_CONSTRAINT_POLICY (CoreAudio IO, Core Animation's
// render and display-link threads) and the realtime form of QoS USER_INTERACTIVE (HID event threads). xnuhost bounds
// it (runtime/xnuhost/src/ikernel_host/realtime.rs, the same mapping): RLIMIT_RTPRIO 40 (0 with ikernel-realtime=0),
// RLIMIT_RTTIME (SIGXCPU at the soft limit: realtime_demote), no CAP_SYS_NICE, kernel RT throttling kept on. A request
// the limits refuse just leaves the thread CFS. Callers: mig.rs (thread_policy_set, G3), bsd.rs (bsdthread_ctl QoS
// override, G1), signals.rs (SIGXCPU, G7).

pub const kRealtimeBandMin: c_int = 1;
pub const kRealtimeBandMax: c_int = 40;

/// What a thread of iOS asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealtimeRequest {
    /// THREAD_TIME_CONSTRAINT_POLICY (flavor 2) or _WITH_PRIORITY (10), in nanoseconds.
    TimeConstraint { period_ns: u64, computation_ns: u64, constraint_ns: u64 },
    /// QoS USER_INTERACTIVE with the realtime flag.
    UserInteractiveRealtime,
    /// Anything else: timeshare.
    Other,
}

/// The SCHED_FIFO priority for a request, None for CFS: 40 for a constraint of at most 5 ms (audio IO), 30 for any
/// other time constraint (render server, display link), 20 for realtime USER_INTERACTIVE; a malformed constraint (no
/// computation, or more computation than constraint) stays CFS.
pub fn realtime_priority(r: RealtimeRequest) -> Option<c_int> {
    let p = match r {
        RealtimeRequest::TimeConstraint { period_ns: _, computation_ns, constraint_ns } => {
            if computation_ns == 0 || constraint_ns == 0 || computation_ns > constraint_ns {
                return None;
            }
            if constraint_ns <= 5_000_000 {
                40
            } else {
                30
            }
        }
        RealtimeRequest::UserInteractiveRealtime => 20,
        RealtimeRequest::Other => return None,
    };
    Some(p.clamp(kRealtimeBandMin, kRealtimeBandMax))
}

static g_realtime_refused: AtomicBool = AtomicBool::new(false);

/// Applies a request to host thread `host_tid` (0: the calling thread). SCHED_RESET_ON_FORK so a forked child starts
/// timeshare. Returns whether the thread is realtime now; a refusal (limits, ikernel-realtime=0) is logged once and the
/// thread is (or stays) timeshare.
pub fn realtime_request(host_tid: c_int, r: RealtimeRequest) -> bool {
    const SCHED_RESET_ON_FORK: c_int = 0x40000000;
    let (policy, prio) = match realtime_priority(r) {
        Some(p) => (libc::SCHED_FIFO, p),
        None => (crate::sys::SCHED_OTHER, 0),
    };
    let param = libc::sched_param { sched_priority: prio };
    // SAFETY: plain system call (the raw one: bionic's sched_setscheduler takes a pid, the kernel's takes any tid).
    let rc = unsafe { libc::syscall(libc::SYS_sched_setscheduler, host_tid, policy | SCHED_RESET_ON_FORK, &param) };
    if rc != 0 {
        let e = crate::sys::errno();
        if policy == libc::SCHED_FIFO && !g_realtime_refused.swap(true, Ordering::Relaxed) {
            logf!("ikernel: realtime: fifo %d refused for tid %d: errno %d (staying timeshare)", prio, host_tid, e);
        }
        return false;
    }
    ilog!(kTrap, "  realtime: tid %d %s %d", host_tid, if prio != 0 { c"fifo" } else { c"other" }.as_ptr(), prio);
    policy == libc::SCHED_FIFO
}

/// SIGXCPU (RLIMIT_RTTIME's soft limit): the calling thread ran realtime too long without blocking; it goes back to
/// timeshare for good.
pub fn realtime_demote() {
    // SAFETY: gettid has no precondition.
    let tid = unsafe { libc::gettid() };
    logf!("ikernel: realtime: tid %d over RLIMIT_RTTIME, back to timeshare", tid);
    realtime_request(0, RealtimeRequest::Other);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_moves_a_thread_within_its_programs_tier() {
        use ProcessSchedTier::*;
        let nice = |tier, change| nice_for_state(tier, qos::apply(0, change), 0);
        for tier in [CompositorOrShell, ForegroundApp, BackgroundPoster, Default] {
            let rt = nice(tier, qos::Change::Realtime);
            assert!(rt <= nice_for_qos(tier, kQosUserInteractive, false) && rt >= kNiceFloor);
            assert_eq!(nice(tier, qos::Change::Background(true)), nice_for_qos(tier, kQosBackground, false));
            assert_eq!(nice(tier, qos::Change::Qos(3)), nice_for_qos(tier, 3, false));
            let both = qos::apply(qos::apply(0, qos::Change::Realtime), qos::Change::Background(true));
            assert_eq!(nice_for_state(tier, both, 0), nice_for_qos(tier, kQosBackground, false));
            assert_eq!(nice_for_state(tier, qos::apply(both, qos::Change::Background(false)), 0), rt);
            assert_eq!(nice_for_state(tier, 0, -3), -3, "nothing asked for: as it started");
        }
        assert_eq!(nice(CompositorOrShell, qos::Change::Realtime), -8);
        assert_eq!(nice(Default, qos::Change::Realtime), -6);
        assert_eq!(nice(BackgroundPoster, qos::Change::Realtime), 4);
    }

    #[test]
    fn a_policy_reaches_the_thread_its_port_names() {
        use std::sync::mpsc::channel;
        let (port_tx, port_rx) = channel();
        let (go, wait) = channel::<()>();
        let t = std::thread::spawn(move || {
            let th = thread_prepare();
            start_state(0, 0);
            let port = ipc::ThreadPort::create();
            // SAFETY: this thread's live block.
            let tid = unsafe {
                (*th).set_thread_port(port);
                (*th).host_tid
            };
            port_tx.send((port.name, tid)).unwrap();
            wait.recv().unwrap();
            port.terminate(port.name);
            thread_retire();
        });
        let (port, tid) = port_rx.recv().unwrap();
        // SAFETY: plain query of a live thread.
        let nice = || unsafe { libc::getpriority(libc::PRIO_PROCESS, tid as libc::id_t) };
        assert!(change_thread_state(port, qos::Change::Background(true)));
        assert_eq!(nice(), 10);
        // SAFETY: plain query of this process.
        let may_raise = unsafe {
            let mut rl: libc::rlimit = core::mem::zeroed();
            libc::getrlimit(libc::RLIMIT_NICE, &mut rl);
            rl.rlim_cur >= 20 || libc::geteuid() == 0
        };
        if may_raise {
            assert!(change_thread_state(port, qos::Change::Background(false)));
            assert_eq!(nice(), 0);
        }
        go.send(()).unwrap();
        t.join().unwrap();
        assert!(!change_thread_state(port, qos::Change::Realtime), "the thread is gone");
    }

    #[test]
    fn a_request_keeps_its_own_qos_for_libdispatch() {
        let flags = 0x00044000 | kQosBackground | kFlagKevent;
        assert_eq!(scheduled_flags(flags, 6), 0x00044000 | 6 | kFlagKevent);
        assert_eq!(scheduled_flags(flags, 0), flags);
        let manager = 0x00040000 | kFlagKevent | kFlagManager;
        assert_eq!(scheduled_flags(manager, 6), manager);
    }

    #[test]
    fn upcall_flags_from_priority() {
        // QoS class bit 3 (USER_INITIATED, 1 << (8 + 3)) -> qos 4; overcommit; cooperative.
        assert_eq!(upcall_from_priority(0x800), 0x00040000 | 0x00004000 | 4);
        assert_eq!(upcall_from_priority(0), 0x00040000 | 0x00004000 | 4);
        assert_eq!(upcall_from_priority(0x100 | 0x80000000), 0x00040000 | 0x00004000 | 1 | 0x00010000);
        assert_eq!(upcall_from_priority(0x2000 | 0x08000000), 0x00040000 | 0x00004000 | 6 | 0x01000000);
    }

    #[test]
    fn constrained_requests() {
        assert!(is_constrained(&Request { upcall_flags: 0x00044004, wl_id: 0, ..Default::default() }));
        assert!(!is_constrained(&Request { upcall_flags: 0x00010000, wl_id: 0, ..Default::default() }));
        assert!(!is_constrained(&Request { upcall_flags: kFlagKevent, wl_id: 0, ..Default::default() }));
        assert!(!is_constrained(&Request { upcall_flags: kFlagWorkloop, wl_id: 0, ..Default::default() }));
    }

    /// What a test's guest thread waits in. Each must end once the thread is asked to.
    fn blocked_in(which: usize) {
        static WORD: [u64; 2] = [0; 2];
        let mut c = Ctx { uc: ptr::null_mut(), th: ptr::null_mut() };
        let word = WORD.as_ptr() as u64;
        let r = match which {
            0 => crate::bsd::bsd(&mut c, 301, &[word, 0, 0, 0, 0, 0, 0, 0]).err,
            1 | 2 => crate::bsd::bsd(&mut c, 305 + which as c_int, &[word, 0x100, 0, 0, 0, 0, 0, 0]).err,
            3 => {
                let mut size = 0;
                let mut buf = [0u8; 256];
                ipc::receive(ipc::port_allocate(1), 2, buf.as_mut_ptr(), 256, -1, &mut size) as c_int
            }
            _ => {
                let mut ends = [0; 2];
                ipc::eventlink_create(&mut ends);
                assert_eq!(ipc::eventlink_associate(ends[0], 1), 0);
                ipc::eventlink_wait(ends[0], &mut 0, false, None) as c_int
            }
        };
        let want = [darwin::EINTR_, darwin::EINTR_, darwin::EINTR_, ipc::MACH_RCV_INTERRUPTED as c_int, 37];
        assert_eq!(r, want[which.min(4)], "wait {which}");
        ENDED.fetch_add(1, Ordering::SeqCst);
        end_if_terminating();
    }
    static ENDED: AtomicI32 = AtomicI32::new(0);
    static READY: AtomicI32 = AtomicI32::new(0); // the thread port of the last one started

    extern "C" fn blocked_main(which: *mut c_void) -> *mut c_void {
        let th = thread_prepare();
        let port = ipc::ThreadPort::create();
        // SAFETY: this thread's live block.
        unsafe { (*th).set_thread_port(port) };
        let which = which as usize;
        if which >= 100 {
            set_pthread_made(th);
        }
        READY.store(port.name as c_int, Ordering::SeqCst);
        futex(&READY, FUTEX_WAKE_PRIVATE, 1);
        blocked_in(which % 100);
        panic!("thread {which} went on after it was asked to end");
    }

    extern "C" fn no_op(_: c_int) {}

    #[test]
    fn exec_and_thread_terminate_end_threads_in_their_waits() {
        if !crate::kevent::tests::isolated_kevent_test() {
            return;
        }
        crate::shm::init();
        ipc::init(1);
        crate::proc::init_first(1);
        // SAFETY: the kernel's own handler is not installed in a host test; this one only interrupts.
        unsafe {
            let mut sa: libc::sigaction = core::mem::zeroed();
            sa.sa_sigaction = no_op as *const () as usize;
            libc::sigaction(crate::signals::kTerminateSignal, &sa, ptr::null_mut());
        }
        let start = |which: usize| {
            READY.store(0, Ordering::SeqCst);
            let mut t: libc::pthread_t = 0;
            assert_eq!(create_host_thread(&mut t, ptr::null(), blocked_main, which as *mut c_void), 0);
            while READY.load(Ordering::SeqCst) == 0 {
                futex(&READY, FUTEX_WAIT_PRIVATE, 0);
            }
            READY.load(Ordering::SeqCst) as u32
        };
        let first = start(0);
        assert_eq!(crate::signals::thread_terminate_port(first), 0);
        assert_eq!(ENDED.load(Ordering::SeqCst), 1);
        assert_eq!(crate::signals::thread_terminate_port(first), 4);
        let pthread = start(100);
        assert_eq!(crate::signals::thread_terminate_port(pthread), 53);
        for which in 1..5 {
            start(which);
        }
        kill_others();
        assert_eq!(ENDED.load(Ordering::SeqCst), 6);
        assert!(stop_exec_siblings());
        // Until the new image registers, an event starts no worker and reserves none.
        kevent_request(false);
        assert!(!g_kevent_requested[0].load(Ordering::SeqCst));
        // SAFETY: one thread.
        assert!(unsafe { wq() }.draining);
        registered();
        assert!(!unsafe { wq() }.draining);
        // An image that never registered can be replaced too.
        kill_others();
        kill_others();
    }

    #[test]
    fn realtime_band() {
        let tc = |c, k| RealtimeRequest::TimeConstraint { period_ns: 0, computation_ns: c, constraint_ns: k };
        assert_eq!(realtime_priority(tc(1_000_000, 2_900_000)), Some(40));
        assert_eq!(realtime_priority(tc(4_000_000, 8_333_333)), Some(30));
        assert_eq!(realtime_priority(tc(0, 8_333_333)), None);
        assert_eq!(realtime_priority(tc(9_000_000, 8_333_333)), None);
        assert_eq!(realtime_priority(RealtimeRequest::UserInteractiveRealtime), Some(20));
        assert_eq!(realtime_priority(RealtimeRequest::Other), None);
    }

    #[test]
    fn process_tier_classification_matches_proc_tiers() {
        assert_eq!(classify_process_sched_tier(b"/usr/libexec/backboardd"), ProcessSchedTier::CompositorOrShell);
        assert_eq!(
            classify_process_sched_tier(b"/System/Library/CoreServices/SpringBoard.app/SpringBoard"),
            ProcessSchedTier::CompositorOrShell
        );
        assert_eq!(
            classify_process_sched_tier(b"/Applications/Preferences.app/Preferences"),
            ProcessSchedTier::ForegroundApp
        );
        assert_eq!(
            classify_process_sched_tier(b"/var/containers/Bundle/Application/UUID/App.app/App"),
            ProcessSchedTier::ForegroundApp
        );
        assert_eq!(
            classify_process_sched_tier(
                b"/Applications/Weather.app/PlugIns/WeatherWidget.appex/WidgetRenderer_Extension"
            ),
            ProcessSchedTier::Default
        );
        assert_eq!(
            classify_process_sched_tier(b"/System/Library/Extensions/MercuryPosterExtension"),
            ProcessSchedTier::BackgroundPoster
        );
        assert_eq!(
            classify_process_sched_tier(b"/Applications/PosterBoard.app/PosterBoard"),
            ProcessSchedTier::BackgroundPoster
        );
        assert_eq!(classify_process_sched_tier(b"/usr/libexec/iconservicesagent"), ProcessSchedTier::Default);
    }

    #[test]
    fn qos_nice_protects_compositor_and_demotes_background_launch_work() {
        // Every mapped nice value must stay within RLIMIT_NICE = 28 (-8..=19).
        for tier in [
            ProcessSchedTier::CompositorOrShell,
            ProcessSchedTier::ForegroundApp,
            ProcessSchedTier::BackgroundPoster,
            ProcessSchedTier::Default,
        ] {
            for qos in 0..=6 {
                for mgr in [false, true] {
                    let n = nice_for_qos(tier, qos, mgr);
                    assert!((kNiceFloor..=kNiceCeiling).contains(&n));
                }
            }
        }
        // Compositor/SpringBoard UI + interactive threads hold best allowed nice -8,
        // while their own utility/background/maintenance workers yield cleanly.
        assert_eq!(nice_for_qos(ProcessSchedTier::CompositorOrShell, kQosUserInteractive, false), -8);
        assert_eq!(nice_for_qos(ProcessSchedTier::CompositorOrShell, kQosUserInitiated, false), -8);
        assert_eq!(nice_for_qos(ProcessSchedTier::CompositorOrShell, 0, true), -8);
        assert_eq!(nice_for_qos(ProcessSchedTier::CompositorOrShell, kQosLegacy, false), -6);
        assert_eq!(nice_for_qos(ProcessSchedTier::UiFloor, kQosLegacy, false), -8);
        assert_eq!(nice_for_qos(ProcessSchedTier::UiFloor, kQosUtility, false), 0);
        assert_eq!(nice_for_qos(ProcessSchedTier::UiFloor, kQosBackground, false), 6);
        assert!(nice_for_qos(ProcessSchedTier::CompositorOrShell, kQosUtility, false) >= 0);
        assert!(nice_for_qos(ProcessSchedTier::CompositorOrShell, kQosBackground, false) >= 6);
        assert!(nice_for_qos(ProcessSchedTier::CompositorOrShell, kQosMaintenance, false) >= 10);

        // Newly launching app's interactive UI stays below backboardd/SpringBoard (-4 > -8),
        // and its default/utility/background/maintenance threads stay >= 0 (outside UiClamp 512).
        assert_eq!(nice_for_qos(ProcessSchedTier::ForegroundApp, kQosUserInteractive, false), -4);
        assert_eq!(nice_for_qos(ProcessSchedTier::ForegroundApp, kQosUserInitiated, false), -2);
        assert_eq!(nice_for_qos(ProcessSchedTier::ForegroundApp, kQosLegacy, false), 0);
        assert_eq!(nice_for_qos(ProcessSchedTier::ForegroundApp, kQosUtility, false), 4);
        assert_eq!(nice_for_qos(ProcessSchedTier::ForegroundApp, kQosBackground, false), 10);
        assert_eq!(nice_for_qos(ProcessSchedTier::ForegroundApp, kQosMaintenance, false), 14);

        // Background posters (MercuryPosterExtension) never rise above +4.
        assert_eq!(nice_for_qos(ProcessSchedTier::BackgroundPoster, kQosUserInteractive, false), 4);
        assert!(nice_for_qos(ProcessSchedTier::BackgroundPoster, kQosBackground, false) >= 12);

        // Daemons/appex (WidgetRenderer_, iconservicesagent) stay strictly below apps and compositor.
        assert_eq!(nice_for_qos(ProcessSchedTier::Default, kQosUserInteractive, false), -2);
        assert_eq!(nice_for_qos(ProcessSchedTier::Default, kQosUtility, false), 5);
        assert_eq!(nice_for_qos(ProcessSchedTier::Default, kQosBackground, false), 10);

        // Plain pthread_create in backboardd (e.g. Metal completion thread) stays at nice -8.
        assert_eq!(nice_for_bsdthread_create(ProcessSchedTier::CompositorOrShell, 0x01000000), -8);
        // Explicit BACKGROUND QoS pthread in a launching app starts at nice +10.
        assert_eq!(
            nice_for_bsdthread_create(ProcessSchedTier::ForegroundApp, 0x01000000 | kPthreadStartQosClass | 0x0200),
            10
        );
        // High-importance SETSCHED pthread in backboardd gets nice -8; low-importance gets demoted.
        assert_eq!(
            nice_for_bsdthread_create(ProcessSchedTier::CompositorOrShell, 0x01000000 | kPthreadStartSetSched | 47),
            -8
        );
        assert_eq!(
            nice_for_bsdthread_create(ProcessSchedTier::ForegroundApp, 0x01000000 | kPthreadStartSetSched | 15),
            10
        );
    }

    #[test]
    fn pending_queue_prioritizes_interactive_and_event_work_over_background() {
        let mut pending = [Request::default(); 4];
        let mut n: c_int = 0;
        let bg = Request { upcall_flags: 0x00044000 | kQosBackground, wl_id: 1, ..Default::default() };
        let util = Request { upcall_flags: 0x00044000 | kQosUtility, wl_id: 2, ..Default::default() };
        let ui = Request { upcall_flags: 0x00044000 | kQosUserInteractive, wl_id: 3, ..Default::default() };
        let wl = Request {
            upcall_flags: 0x00044000 | kQosUserInteractive | kFlagKevent | kFlagWorkloop,
            wl_id: 4,
            ..Default::default()
        };
        let mgr = Request { upcall_flags: 0x00040000 | kFlagKevent | kFlagManager, wl_id: 5, ..Default::default() };

        assert!(enqueue_pending(&mut pending, &mut n, bg));
        assert!(enqueue_pending(&mut pending, &mut n, util));
        assert!(enqueue_pending(&mut pending, &mut n, ui));
        assert!(enqueue_pending(&mut pending, &mut n, wl));
        // Queue is full; incoming event manager must evict the lowest-ranked (bg), not drop itself.
        assert!(enqueue_pending(&mut pending, &mut n, mgr));
        assert_eq!(n, 4);

        // When constrained slots are full, only non-constrained work (mgr, then wl) is eligible first.
        assert_eq!(dequeue_best_pending(&mut pending, &mut n, true).unwrap().wl_id, 5);
        assert_eq!(dequeue_best_pending(&mut pending, &mut n, true).unwrap().wl_id, 4);
        assert!(dequeue_best_pending(&mut pending, &mut n, true).is_none());
        // Once constrained slots open, UI beats utility.
        assert_eq!(dequeue_best_pending(&mut pending, &mut n, false).unwrap().wl_id, 3);
        assert_eq!(dequeue_best_pending(&mut pending, &mut n, false).unwrap().wl_id, 2);
        assert_eq!(n, 0);
    }

    #[test]
    fn set_thread_nice_demotes_without_cap_sys_nice() {
        // Raising nice (lowering priority, e.g. +10 for BACKGROUND work) must work on an
        // unprivileged thread without CAP_SYS_NICE, and stays SCHED_OTHER.
        let handle = std::thread::spawn(|| {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) as c_int };
            set_thread_nice(tid, 10);
            let got = unsafe { libc::getpriority(libc::PRIO_PROCESS, tid as libc::id_t) };
            let pol = unsafe { libc::sched_getscheduler(tid) };
            (got, pol)
        });
        let (got, pol) = handle.join().unwrap();
        assert_eq!(got, 10);
        assert_eq!(pol, crate::sys::SCHED_OTHER);
    }
}
