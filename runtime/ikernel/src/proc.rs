// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/proc.h, kernel/proc.cpp (G4). Guest processes: one host process each. The process table lives in the shared
//! arena; guest pids are this kernel's own (launchd is 1), mapped to host pids.

use core::cell::{Cell, RefCell, UnsafeCell};
use core::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr};
use core::ptr::{self, addr_of, addr_of_mut, null, null_mut};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::darwin as d;
use crate::exec_target::{self, Target};
use crate::global::{cbuf, copy_cstr, find, Global};
use crate::log::{kLogFd, log_on, log_program, Log};
use crate::signals::{
    current_thread, guest_sigchld_autoreap, guest_signal_has_pending, guest_signal_is_caught, guest_signals_on_exec,
    guest_signals_on_fork, guest_signals_reset_default, guest_signals_set_mask, probes_enable, thread_ending,
    thread_prepare, DarwinSigInfo,
};
use crate::sys::{errno, set_errno};
use crate::trap::{Ctx, Sys};
use std::ffi::CString;
use std::sync::OnceLock;

use crate::{
    battery, commpage, gpu, hostlink, identity, iokit, iosurface, ipc, kevent, loader, mig, path, shm, threads, torch,
    trap, vm,
};

const kMaxProcs: usize = 512;

/// --guest-env KEY=VALUE: added to the environment of every program spawned or exec'd
/// (debugging: OS_ACTIVITY_DT_MODE=1 sends os_log to stderr, which the trap log shows).
pub static g_guest_env: Global<[*const c_char; 16]> = Global::new([null(); 16]);
pub static g_guest_env_all: Global<[bool; 16]> = Global::new([false; 16]);
pub static g_nguest_env: AtomicI32 = AtomicI32::new(0);
/// --refresh HZ, as the variable Core Animation reads its display's beat from (null: none):
/// added to the environment of every program.
pub static g_panel_env: AtomicPtr<c_char> = AtomicPtr::new(null_mut());

/// Default process group for launchd (pid 1).
pub const kProcessGroup: i32 = 1;

/// This process's credentials (XNU keeps them per process, across fork and exec).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cred {
    pub ruid: u32,
    pub euid: u32,
    pub svuid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub svgid: u32,
    /// issetugid(): a call that changed the credential since the last exec (XNU's P_SUGID).
    pub sugid: bool,
    /// The groups setgroups and initgroups gave besides egid, the first `ngroups` of them. Read and written under
    /// the process lock: take a copy with `cred_copy` before looking.
    pub ngroups: u32,
    pub groups: [u32; kMaxGroups],
}

/// NGROUPS: the most groups a credential holds, its egid among them.
pub const kMaxGroups: usize = 16;

impl Default for Cred {
    fn default() -> Self {
        Self::of(0, 0)
    }
}

impl Cred {
    /// `uid` and `gid` as the real, effective and saved ids, in no other group.
    const fn of(uid: u32, gid: u32) -> Self {
        Cred {
            ruid: uid,
            euid: uid,
            svuid: uid,
            rgid: gid,
            egid: gid,
            svgid: gid,
            sugid: false,
            ngroups: 0,
            groups: [0; kMaxGroups],
        }
    }

    /// The groups getgroups answers and membership counts, as XNU's credential holds them: egid first, then the
    /// groups set that differ from it, at most kMaxGroups in all. Returns how many.
    pub fn group_list(&self, out: &mut [u32; kMaxGroups]) -> usize {
        out[0] = self.egid;
        let mut n = 1;
        for &gid in &self.groups[..(self.ngroups as usize).min(kMaxGroups)] {
            if n < kMaxGroups && !out[..n].contains(&gid) {
                out[n] = gid;
                n += 1;
            }
        }
        n
    }

    pub fn in_group(&self, gid: u32) -> bool {
        let mut list = [0; kMaxGroups];
        let n = self.group_list(&mut list);
        list[..n].contains(&gid)
    }
}

pub const kAuthIdNone: u32 = u32::MAX - 100; // Darwin KAUTH_UID_NONE / KAUTH_GID_NONE

/// The persona a process runs in (kNoPersona: none, or no such process): the one it was
/// spawned into, or its parent's. A process no spawn put into one is in none on the phone's
/// root, as this kernel has always answered there, and in the system persona on any other
/// (the watch's): its containermanagerd refuses a client that is in no persona. The one answer
/// for every caller, persona(2) and the task's bank voucher alike.
pub const kNoPersona: u32 = 0xffffffff;
pub const kSystemPersona: u32 = 99; // PERSONA_SYSTEM_UID

/// Process metadata for KERN_PROC_PID and proc_info, read in one table lookup.
/// An exited one stays in the table until its parent reaps it.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Info {
    pub pid: i32,
    pub started_us: u64, // UTC since the Unix epoch, unchanged by exec
    pub comm: [u8; 17],  // the executable's name (p_comm)
    pub uuid: [u8; 16],  // main executable, shared by fork until the next exec
    pub ppid: i32,
    pub pgid: i32,
    pub cred: Cred,
    pub exited: bool,
}

// TODO(base): move to sys.rs (siginfo_t _sigchld fields not exported as struct fields on Android libc).
const CLD_EXITED: c_int = 1;

/// # Safety
/// `si` points to a siginfo_t filled by waitid(2) for SIGCHLD.
#[inline]
unsafe fn si_pid(si: *const libc::siginfo_t) -> libc::pid_t {
    // SAFETY: 64-bit Linux/Android <asm-generic/siginfo.h>: _sifields._sigchld._pid is at offset 16.
    unsafe { si.cast::<u8>().add(16).cast::<libc::pid_t>().read() }
}

/// # Safety
/// `si` points to a siginfo_t filled by waitid(2) for SIGCHLD.
#[inline]
unsafe fn si_status(si: *const libc::siginfo_t) -> c_int {
    // SAFETY: 64-bit Linux/Android <asm-generic/siginfo.h>: _sifields._sigchld._status is at offset 24.
    unsafe { si.cast::<u8>().add(24).cast::<c_int>().read() }
}

#[cfg(target_arch = "aarch64")]
fn enter_guest(r: &threads::GuestRegs) -> ! {
    // SAFETY: entry.S's entry with x0..x7, sp, pc, x18 laid out as GuestRegs.
    unsafe { crate::signals::idroid_enter_guest_regs(r.x.as_ptr()) }
}

#[cfg(not(target_arch = "aarch64"))]
fn enter_guest(r: &threads::GuestRegs) -> ! {
    let _ = r;
    panic!("guest code runs on aarch64 only")
}

// Process-local, unlike the shared task table. Only the first exiting thread
// dismantles this task. Other threads must not re-enter libdispatch after a
// blocked Mach wait wakes up on a semaphore destroyed by the exit itself.
static EXIT_OWNER: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn stay_if_ending() {
    let owner = EXIT_OWNER.load(Ordering::Acquire);
    // SAFETY: gettid has no precondition. Avoid it on the normal guest trap path.
    if owner != 0 && owner != unsafe { libc::gettid() } as u32 {
        shm::park_for_exit();
    }
}

/// A thread of this process is ending it. For code that holds a shared lock, where stay_if_ending must not park.
pub fn ending() -> bool {
    EXIT_OWNER.load(Ordering::Acquire) != 0
}

pub fn owns_exit(tid: u32) -> bool {
    EXIT_OWNER.load(Ordering::Acquire) == tid
}

fn fork_guest() -> libc::pid_t {
    // AIO submission can check a descriptor under the torch lock. Acquire
    // the queue first here too, before taking the per-driver fork locks.
    let aio = crate::bsd_aio::before_fork();
    let pipes = crate::bsd::exec_pipes::lock();
    let grants = crate::bsd::sandbox::lock();
    battery::before_fork();
    crate::baseband::before_fork();
    crate::brightness::before_fork();
    hostlink::battery_before_fork();
    hostlink::volume_before_fork();
    torch::before_fork();
    hostlink::torch_before_fork();
    trap::necp_before_fork();
    let gpu_pool = gpu::before_fork();
    let placement = crate::home_cores::before_fork();
    let gnss = crate::gnss::before_fork();
    let (child, saved_errno) = aio.fork();
    gnss.after_fork(child == 0);
    drop(grants);
    drop(placement);
    gpu::after_fork(gpu_pool, child == 0);
    if child == 0 {
        // A sibling may have started exit between fork preparation and the
        // host fork. Reset before any helper can take a shared lock.
        EXIT_OWNER.store(0, Ordering::Relaxed);
        shm::reset_after_fork();
    }
    trap::necp_after_fork();
    hostlink::torch_after_fork(child == 0);
    torch::after_fork(child == 0);
    hostlink::volume_after_fork(child == 0);
    hostlink::battery_after_fork(child == 0);
    crate::brightness::after_fork(child == 0);
    crate::baseband::after_fork(child == 0);
    battery::after_fork(child == 0);
    crate::bsd::exec_pipes::after_fork(pipes, child == 0);
    set_errno(saved_errno);
    child
}

// The guest can inspect whole initial arguments through KERN_PROCARGS2.
// Keep only a bounded prefix and never publish the environment.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecArgs {
    pub argc: u32,
    len: u16,
    bytes: [u8; 1024],
}

impl ExecArgs {
    fn capture<'a>(argv: impl IntoIterator<Item = &'a CStr>) -> Self {
        let mut saved = Self { argc: 0, len: 0, bytes: [0; 1024] };
        for s in argv {
            let arg = s.to_bytes_with_nul();
            let at = saved.len as usize;
            if arg.len() > saved.bytes.len() - at {
                break;
            }
            saved.bytes[at..at + arg.len()].copy_from_slice(arg);
            saved.len += arg.len() as u16;
            saved.argc += 1;
        }
        saved
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

// Capture once per new process so BSD and sysctl agree even across a clock change.
fn start_time_us() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros() as u64
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct TaskSuppressionPolicy {
    pub active: i32,
    pub lowpri_cpu: i32,
    pub timer_throttle: i32,
    pub disk_throttle: i32,
    pub throughput_qos: i32,
    pub suppressed_cpu: i32,
    pub background_sockets: i32,
}

/// Shared disk and network I/O counters across guest processes (macOS Activity Monitor / IOKit).
#[repr(C)]
pub struct Transfers {
    pub reads: AtomicU64,
    pub writes: AtomicU64,
    pub read_bytes: AtomicU64,
    pub written_bytes: AtomicU64,
    pub en0_rx_bytes: AtomicU64,
    pub en0_tx_bytes: AtomicU64,
    pub en0_rx_packets: AtomicU64,
    pub en0_tx_packets: AtomicU64,
    pub lo0_rx_bytes: AtomicU64,
    pub lo0_tx_bytes: AtomicU64,
    pub lo0_rx_packets: AtomicU64,
    pub lo0_tx_packets: AtomicU64,
}

impl Transfers {
    const fn new() -> Self {
        Self {
            reads: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            read_bytes: AtomicU64::new(0),
            written_bytes: AtomicU64::new(0),
            en0_rx_bytes: AtomicU64::new(0),
            en0_tx_bytes: AtomicU64::new(0),
            en0_rx_packets: AtomicU64::new(0),
            en0_tx_packets: AtomicU64::new(0),
            lo0_rx_bytes: AtomicU64::new(0),
            lo0_tx_bytes: AtomicU64::new(0),
            lo0_rx_packets: AtomicU64::new(0),
            lo0_tx_packets: AtomicU64::new(0),
        }
    }
}

#[repr(C)]
struct Proc {
    used: bool,
    exited: bool,
    pid: i32,
    ppid: i32,
    pgid: i32,
    sid: i32,
    host_pid: i32,
    host_pgid: i32,
    task: i32,
    status: i32,
    kill_request: KillRequest, // pending until waitid confirms SIGKILL, cleared with the slot
    suspend_count: AtomicI32,  // > 0: held before entering guest code
    suspend_seq: AtomicU32,
    execs: u32, // EVFILT_PROC: images entered (NOTE_EXEC)
    forks: u32, // children created (NOTE_FORK)
    // Its process watcher sleeps on this word, but for slot 0's, which sleeps on the table's: see Wakes.
    wake_seq: AtomicU32,
    // The slots of the processes with an EVFILT_PROC knote on this one (watch_proc). A bit may outlive its knote or
    // its process, until the slot is taken again: that costs a spurious wakeup, never a lost one.
    watchers: Slots,
    started_us: u64,
    path: [u8; 512],
    args: ExecArgs,
    uuid: [u8; 16],
    comm: [u8; 17],        // the executable's name (p_comm, MAXCOMLEN), from its full path
    cred: Cred,            // inherited by spawned children
    persona: u32,          // kNoPersona, or the persona it was spawned into (inherited)
    asid: i32,             // audit session id (default 100000, inherited)
    task_gone: bool,       // its task (port space) has been destroyed
    sandboxed: AtomicBool, // sandbox profile applied (inherited, also read by directory clients)
    sandbox_bypass: AtomicBool,
    child_exited: AtomicU32, // nonzero when a child exited (for lock-free SIGCHLD autoreap)
    container: [u8; crate::bsd_fs::K_DARWIN_PATH_MAX],
    pending_container: [u8; crate::bsd_fs::K_DARWIN_PATH_MAX], // targeted, never inherited
    coalition_id: [u64; 2],                                    // resource (0) and jetsam (1) coalition ids (inherited)
    task_role: i32,                          // task_role_t, TASK_UNSPECIFIED (0) until set; kept over exec
    task_suppression: TaskSuppressionPolicy, // TASK_SUPPRESSION_POLICY (macOS); reset on exec
    tcp_rx_bytes: AtomicU64,
    tcp_tx_bytes: AtomicU64,
    tcp_rx_packets: AtomicU64,
    tcp_tx_packets: AtomicU64,
    udp_rx_bytes: AtomicU64,
    udp_tx_bytes: AtomicU64,
    udp_rx_packets: AtomicU64,
    udp_tx_packets: AtomicU64,
    jetsam_band: i16,
    jetsam_assigned: bool,
    memorystatus_entitled: bool,
    // RUSAGE_CHILDREN: the guest children its wait calls collected (kept across exec, as XNU's p_cru; a new process
    // starts with none).
    children_ru: libc::rusage,
}

impl Proc {
    /// Under the table's lock.
    fn info(&self) -> Info {
        Info {
            pid: self.pid,
            started_us: self.started_us,
            comm: self.comm,
            uuid: self.uuid,
            ppid: self.ppid,
            pgid: if self.pgid != 0 { self.pgid } else { kProcessGroup }, // as pgid_of
            cred: self.cred,
            exited: self.exited,
        }
    }
}

#[repr(C)]
struct Table {
    lock: shm::Lock,
    display_starts: [DisplayStart; DISPLAY_CLIENTS.len()],
    backboard_input: AtomicU32,     // 1 once backboardd opened a HID service
    backboard_swaps: AtomicU32,     // 1 once backboardd's swap worker published readiness
    backboard_restarted: AtomicU32, // 1 once startup hang recovery has claimed its single restart
    stack_logs: AtomicU32,          // bumped when a thread asked for its stack has logged it
    events: AtomicU32,              // bumped on every process event; slot 0's process watcher sleeps on it
    slots: [*mut c_void; 8],        // shared kernel objects other modules keep (by name below)
    pty_owners: [AtomicU32; 1024],  // guest real uid + 1, zero until TIOCPTYGRANT
    next_pid: i32,
    pressure_note: AtomicU32,
    mem_level: AtomicI32, // host memory pressure for every guest process (in the arena,
    // so forks and other processes read pid 1's live value)
    sched_setattr_logged: AtomicU32, // 1 once sched_setattr failure errno has been logged
    sched_readback_logged: AtomicU32, // 1 once UI sched nice/uclamp readback has been logged
    transfers: Transfers,            // shared disk/network I/O counters
    procs: [Proc; kMaxProcs],        // a slot stays taken until the process is reaped
}

static g: AtomicPtr<Table> = AtomicPtr::new(null_mut());
static g_self: AtomicI32 = AtomicI32::new(0); // slot (== task) of this process
static g_fallback_events: AtomicU32 = AtomicU32::new(0);
static g_fallback_transfers: Transfers = Transfers::new();
static g_fallback_sched_setattr_logged: AtomicU32 = AtomicU32::new(0);
static g_fallback_sched_readback_logged: AtomicU32 = AtomicU32::new(0);

/// Shared atomic disk/network I/O counters across guest processes.
pub fn transfers() -> &'static Transfers {
    let t = table_ptr();
    if t.is_null() {
        &g_fallback_transfers
    } else {
        // SAFETY: table lives in shm for the session's lifetime.
        unsafe { &(*t).transfers }
    }
}

/// Records an IPv4/IPv6 socket transfer for Activity Monitor and IOKit network statistics.
pub fn record_net(is_tcp: bool, write: bool, is_lo: bool, bytes: u64, packets: u64) {
    let tr = transfers();
    match (is_lo, write) {
        (true, true) => {
            tr.lo0_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
            tr.lo0_tx_packets.fetch_add(packets, Ordering::Relaxed);
        }
        (true, false) => {
            tr.lo0_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
            tr.lo0_rx_packets.fetch_add(packets, Ordering::Relaxed);
        }
        (false, true) => {
            tr.en0_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
            tr.en0_tx_packets.fetch_add(packets, Ordering::Relaxed);
        }
        (false, false) => {
            tr.en0_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
            tr.en0_rx_packets.fetch_add(packets, Ordering::Relaxed);
        }
    }
    let t = table_ptr();
    if !t.is_null() {
        // SAFETY: self_ptr() is this process's live Proc slot.
        let s = unsafe { &*self_ptr() };
        match (is_tcp, write) {
            (true, true) => {
                s.tcp_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
                s.tcp_tx_packets.fetch_add(packets, Ordering::Relaxed);
            }
            (true, false) => {
                s.tcp_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
                s.tcp_rx_packets.fetch_add(packets, Ordering::Relaxed);
            }
            (false, true) => {
                s.udp_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
                s.udp_tx_packets.fetch_add(packets, Ordering::Relaxed);
            }
            (false, false) => {
                s.udp_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
                s.udp_rx_packets.fetch_add(packets, Ordering::Relaxed);
            }
        }
    }
}

#[inline]
fn table_ptr() -> *mut Table {
    g.load(Ordering::Relaxed)
}

#[inline]
unsafe fn self_ptr() -> *mut Proc {
    let t = table_ptr();
    let idx = g_self.load(Ordering::Relaxed) as usize;
    // SAFETY: init_first initialized g and g_self < kMaxProcs.
    unsafe { addr_of_mut!((*t).procs[idx]) }
}

/// One bit for each process slot.
type Slots = [u64; kMaxProcs / 64];

/// The wakeups of one process event (exec, fork, exit, a pressure change). Only the processes it concerns are woken:
/// those that follow the process it happens to, and its parent where that has to look at it. They used to share one
/// word, so every exec woke every process of the system to scan its knotes.
///
/// Made and bumped under the table's lock after the change it announces, so a slot cannot change hands meanwhile, and
/// sent by drop after the lock is released. A watcher loads its word before it reads the table under the lock: it sees
/// the new state or does not sleep. An exit cannot park this thread between the two (DeferredExit).
#[must_use]
struct Wakes {
    slots: Slots,
    _exit: shm::DeferredExit,
}

impl Wakes {
    /// SAFETY: the caller holds the table's lock; `process` is a slot of it, and `also` is one or null.
    unsafe fn of(process: *const Proc, also: *const Proc) -> Wakes {
        // SAFETY: as above.
        unsafe {
            let mut slots = (*process).watchers;
            if !also.is_null() {
                let slot = slot_of(also);
                slots[slot / 64] |= 1 << (slot % 64);
            }
            Self::bump(slots)
        }
    }

    /// SAFETY: the caller holds the table's lock.
    unsafe fn bump(slots: Slots) -> Wakes {
        let t = table_ptr();
        // SAFETY: the live shared table, and slots of it.
        unsafe {
            (*t).events.fetch_add(1, Ordering::Release);
            for slot in set_slots(&slots) {
                (*addr_of!((*t).procs[slot].wake_seq)).fetch_add(1, Ordering::Release);
            }
        }
        Wakes { slots, _exit: shm::defer_exit() }
    }
}

impl Drop for Wakes {
    fn drop(&mut self) {
        let t = table_ptr();
        // SAFETY: the words live in the shared arena. A slot taken again meanwhile gets a spurious wakeup.
        unsafe {
            shm::futex_wake_all(&*addr_of!((*t).events));
            for slot in set_slots(&self.slots) {
                shm::futex_wake_all(&*addr_of!((*t).procs[slot].wake_seq));
            }
        }
    }
}

fn set_slots(slots: &Slots) -> impl Iterator<Item = usize> + '_ {
    (0..kMaxProcs).filter(|slot| slots[slot / 64] >> (slot % 64) & 1 != 0)
}

fn slot_of(p: *const Proc) -> usize {
    // SAFETY: p points into the live table's procs.
    unsafe { p.offset_from(addr_of!((*table_ptr()).procs).cast()) as usize }
}

/// `slot` is taken by a new process: what its previous occupant followed does not wake it.
/// SAFETY: the caller holds the table's lock.
unsafe fn reset_watch_slot(t: *mut Table, slot: usize) {
    for k in 0..kMaxProcs {
        // SAFETY: a slot of the live table.
        unsafe { (*t).procs[k].watchers[slot / 64] &= !(1 << (slot % 64)) };
    }
}

/// Under the process lock, claim the task once. The IPC slot and the process
/// table entry have independent lifetimes. Destroy the task after unlocking.
unsafe fn take_task(p: *mut Proc) -> c_int {
    // SAFETY: caller holds g->lock and p is a valid Proc slot.
    unsafe {
        crate::sysv_sem::release((*p).pid); // SEM_UNDO of a process that was killed
        if (*p).task_gone {
            return -1;
        }
        (*p).task_gone = true;
        (*p).task
    }
}

/// A failed fork (host == 0), or a child reaped after a failed spawn. A watcher
/// or a concurrent wait4 may already have retired the task or the process.
fn discard_child(pslot: usize, slot: c_int, pid: i32, host: libc::pid_t) {
    let t = table_ptr();
    let (task, _wakes) = {
        // SAFETY: t is the live shared process table; lock guards procs[pslot].
        unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            let p = addr_of_mut!((*t).procs[pslot]);
            if !(*p).used || (*p).pid != pid || (*p).host_pid != host || (*p).task != slot {
                return;
            }
            (*p).exited = true;
            (*p).used = false;
            (take_task(p), Wakes::of(p, null())) // who followed it finds it gone
        }
    };
    if task >= 0 {
        ipc::task_destroy(task, pid);
    }
}

/// p_comm as XNU sets it at exec: the last component of the full path, before `path` may
/// cut it off.
unsafe fn set_comm(p: *mut Proc, full_path: &CStr) {
    let bytes = full_path.to_bytes();
    let base = match bytes.iter().rposition(|&b| b == b'/') {
        Some(i) => &bytes[i + 1..],
        None => bytes,
    };
    // SAFETY: p is a valid Proc slot; copy_cstr matches snprintf(p.comm, 17, "%s", base).
    unsafe { copy_cstr(&mut (*p).comm, base) };
}

#[cfg(test)]
fn publish_image(path: &CStr, uuid: [u8; 16], replacing: bool) {
    publish_exec(path, uuid, ExecArgs::capture([]), replacing);
}

/// Publish path, arguments and UUID together before waking NOTE_EXEC observers.
/// First images (including posix_spawn) have no previous image to replace.
fn publish_exec(path: &CStr, uuid: [u8; 16], args: ExecArgs, replacing: bool) {
    // Read once per image, outside the shared process lock. RunningBoard can
    // update many bands when the lock-screen scene changes.
    let entitled = trap::entitlement(path, c"com.apple.private.memorystatus", &mut [0; 16]);
    let t = table_ptr();
    // SAFETY: t is the live shared process table.
    unsafe {
        let _wakes = {
            let _h = shm::Hold::new(&(*t).lock);
            let s = self_ptr();
            copy_cstr(&mut (*s).path, path.to_bytes());
            (*s).args = args;
            set_comm(s, path);
            (*s).uuid = uuid;
            (*s).memorystatus_entitled = entitled;
            // XNU's exec_handle_sugid: every exec clears the taint. No image here is run set-ID, so none sets it again.
            (*s).cred.sugid = false;
            if !replacing {
                return;
            }
            // XNU resets requested suppression policy on exec while keeping task_role inherited.
            (*s).task_suppression = TaskSuppressionPolicy::default();
            (*s).execs = (*s).execs.wrapping_add(1);
            Wakes::of(s, null())
        };
    }
}

unsafe fn by_pid(t: *mut Table, pid: i32) -> *mut Proc {
    for k in 0..kMaxProcs {
        // SAFETY: k < kMaxProcs and caller holds g->lock (or reads fixed table).
        let p = unsafe { addr_of_mut!((*t).procs[k]) };
        // SAFETY: p is in bounds of procs.
        if unsafe { (*p).used && (*p).pid == pid } {
            return p;
        }
    }
    null_mut()
}

/// posix_spawn's persona attributes (_posix_spawn_persona_info: id, flags, uid, gid): the
/// process enters the persona, with the ids the flags name (POSIX_SPAWN_PERSONA_UID/GID).
unsafe fn adopt_persona(p: *mut Proc, info: &[u32; 4]) {
    // SAFETY: p is a valid Proc slot, guarded by g->lock.
    unsafe {
        (*p).persona = info[0];
        if (info[1] & 0x10000) != 0 {
            (*p).cred.ruid = info[2];
            (*p).cred.euid = info[2];
            (*p).cred.svuid = info[2];
        }
        if (info[1] & 0x20000) != 0 {
            (*p).cred.rgid = info[3];
            (*p).cred.egid = info[3];
            (*p).cred.svgid = info[3];
        }
    }
}

unsafe fn by_host_pid(t: *mut Table, hp: i32) -> *mut Proc {
    for k in 0..kMaxProcs {
        // SAFETY: k < kMaxProcs and caller holds g->lock.
        let p = unsafe { addr_of_mut!((*t).procs[k]) };
        // SAFETY: p is in bounds of procs.
        if unsafe { (*p).used && (*p).host_pid == hp } {
            return p;
        }
    }
    null_mut()
}

fn program_base(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or_default()
}

/// --only, --p-cores and --e-cores all take exact, comma-separated executable basenames.
pub(crate) fn program_matches(path: &[u8], names: &[u8]) -> bool {
    let base = program_base(path);
    !base.is_empty() && names.split(|&b| b == b',').any(|name| name == base)
}

/// True when --only names this program (or is not given).
fn only_matches(gpath: &CStr) -> bool {
    // SAFETY: g_log_only is set once at start-up before any guest code runs.
    let only_buf = unsafe { &*crate::log::g_log_only.get() };
    only_buf[0] == 0 || program_matches(gpath.to_bytes(), cbuf(only_buf).to_bytes())
}

const kGuestEnvCap: usize = 24;

fn is_program_base(path: &[u8], target: &[u8]) -> bool {
    program_base(path) == target
}

fn env_has_key(entries: &[*const c_char], key_eq: &[u8]) -> bool {
    entries.iter().any(|&p| {
        if p.is_null() {
            return false;
        }
        // SAFETY: callers pass valid NUL-terminated C strings.
        unsafe { CStr::from_ptr(p).to_bytes().starts_with(key_eq) }
    })
}

/// The strings added to a program's environment, into `out` (room for `kGuestEnvCap`): the --guest-env
/// ones, or none of them when --only names other programs (some daemons do not survive a
/// changed environment), the panel's, which every program gets, bluetoothd's HCI transport,
/// and 24B156 QuartzCore's fixed-rate APT disable for compositor/UI processes.
fn guest_env(gpath: &CStr, out: &mut [*const c_char; kGuestEnvCap]) -> usize {
    let mut n = 0usize;
    let traced = only_matches(gpath);
    let ng = g_nguest_env.load(Ordering::Relaxed).clamp(0, 16) as usize;
    // SAFETY: g_guest_env[0..ng] and g_guest_env_all[0..ng] are set once at start-up.
    unsafe {
        let env = &*g_guest_env.get();
        let all = &*g_guest_env_all.get();
        for i in 0..ng {
            if !all[i] && !traced {
                continue;
            }
            // A later --guest-env/--system-env of the same name replaces this one.
            let ei = env[i];
            let eq = libc::strchr(ei, b'=' as c_int);
            let len = if !eq.is_null() { eq.offset_from(ei) as usize + 1 } else { libc::strlen(ei) + 1 };
            let mut replaced = false;
            let mut j = i + 1;
            while j < ng && !replaced {
                replaced = (all[j] || traced) && libc::strncmp(ei, env[j], len) == 0;
                j += 1;
            }
            if !replaced {
                out[n] = ei;
                n += 1;
            }
        }
    }
    let panel = g_panel_env.load(Ordering::Relaxed);
    if !panel.is_null() && n < out.len() {
        out[n] = panel as *const c_char;
        n += 1;
    }
    // The JDK's ZGC puts its heap at 4 TiB and up, where guest memory never is, so an app's JVM asked for it cannot
    // start. The JVM reads _JAVA_OPTIONS after the app's options and takes G1 instead; one that does not know ZGC is
    // told to ignore that. An app's own _JAVA_OPTIONS comes first and is the one used.
    const _: () = assert!(vm::kGuestHi < 1 << 43);
    if find(gpath.to_bytes(), b".app/").is_some() && n < out.len() {
        out[n] = c"_JAVA_OPTIONS=-XX:+IgnoreUnrecognizedVMOptions -XX:-UseZGC".as_ptr();
        n += 1;
    }
    if crate::bt::is_bluetoothd(gpath) && crate::bt::is_available() && n < out.len() {
        out[n] = crate::bt::kBtEnv.as_ptr();
        n += 1;
    }
    if wants_ca_disable_apt(gpath.to_bytes(), crate::iokit::vsync_on())
        && !env_has_key(&out[..n], b"CA_DISABLE_APT=")
        && n < out.len()
    {
        out[n] = kCaDisableAptEnv.as_ptr();
        n += 1;
        if is_program_base(gpath.to_bytes(), b"backboardd") && !g_ca_disable_apt_logged.swap(true, Ordering::Relaxed) {
            let hz = hostlink::g_refresh_hz.load(Ordering::Relaxed);
            logf!(
                "ikernel: display vsync: backboardd starts with CA_DISABLE_APT=1 (%d Hz fixed CADisplayTimer pacing; disables 24B156 APT 2x/4x quantum cap; IKERNEL_VSYNC=0: off)",
                hz
            );
        }
    }
    if wants_store_download_env(
        gpath.to_bytes(),
        NATIVE_SAPD.load(Ordering::Relaxed),
        APPLEID_COMPAT.load(Ordering::Relaxed),
        STORE_DOWNLOAD.load(Ordering::Relaxed),
    ) && !env_has_key(&out[..n], b"ONEIOS_STORE_DOWNLOAD=")
        && n < out.len()
    {
        out[n] = kStoreDownloadEnv.as_ptr();
        n += 1;
    }
    n
}

// 24B156 QuartzCore removed CA_FORCE_TIMER and always paces IOMFBServer via CADisplayTimer
// (IOMFBServer::add_vsync_source -> refresh_timer_interval). On iPhone18,2, CADeviceSupportsAPT
// defaults to 1 (also enabling CAFrameRateArbitrationEnabled and CADevicePrefers60HzAPT), which
// sets AppleDisplay flags bits 4 and 8 so hardware_minimum_frame_duration() returns 2 and
// preferred_frame_duration() returns 4 (expecting a 240 Hz sub-frame quantum). With
// CA_HEARTBEAT_RATE=120 that halved backboardd to a 60 FPS cap (30 FPS idle). Setting
// CA_DISABLE_APT=1 disables APT + arbitration so minimum/preferred_frame_duration == 1 and
// CADisplayTimer ticks at the exact panel refresh rate (120 Hz = 8.333 ms). IKERNEL_VSYNC=0 turns
// it off as a rollback switch.
const kCaDisableAptEnv: &CStr = c"CA_DISABLE_APT=1";
static g_ca_disable_apt_logged: AtomicBool = AtomicBool::new(false);

fn wants_ca_disable_apt(path: &[u8], vsync_on: bool) -> bool {
    if !vsync_on {
        return false;
    }
    is_program_base(path, b"backboardd")
        || is_program_base(path, b"SpringBoard")
        || (find(path, b".app/").is_some() && find(path, b".appex/").is_none())
}

// Release iOS launchd strips DYLD_INSERT_LIBRARIES from launchd.plist EnvironmentVariables
// ("Disallowing environment variable: DYLD_INSERT_LIBRARIES"), preventing SpringBoard from loading
// /usr/local/lib/liboneios-ultra-island.dylib. Inject it cleanly at spawn/exec time whenever the
// dylib is present in the guest root (ikernel's AMFI policy already allows library insertion).
const kUltraIslandDylibPath: &CStr = c"/usr/local/lib/liboneios-ultra-island.dylib";
// Managed Camera.app zoom shim; only supported-model preparation installs this file.
const kCameraZoomDylibPath: &CStr = c"/usr/local/lib/liboneios-camera-zoom.dylib";
const kDyldInsertPrefix: &[u8] = b"DYLD_INSERT_LIBRARIES=";
static g_ultra_island_logged: AtomicBool = AtomicBool::new(false);

// xnuhost publishes this only with both session mounts in place. Resolve it once before fork.
// Keep the catalog client separate from account authentication, provisioning and protected media.
static NATIVE_SAPD: AtomicBool = AtomicBool::new(false);
static APPLEID_COMPAT: AtomicBool = AtomicBool::new(true);
static STORE_DOWNLOAD: AtomicBool = AtomicBool::new(false);

const kMescalDylibPath: &CStr = c"/private/var/oneios/native-sapd/lib/libhakios-mescal.dylib";
const kAppleIdDylibPath: &CStr = c"/private/var/oneios/native-sapd/lib/liboneios-appleid.dylib";
const kActivationDylibPath: &CStr = c"/private/var/oneios/native-sapd/lib/liboneios-activation.dylib";
const kLocationDylibPath: &CStr = c"/private/var/oneios/native-sapd/lib/liboneios-location.dylib";
const kFairPlayDylibPath: &CStr = c"/private/var/oneios/native-sapd/lib/liboneios-fairplay.dylib";
const kStoreDownloadEnv: &CStr = c"ONEIOS_STORE_DOWNLOAD=1";

fn strip_cryptex_prefix(path: &[u8]) -> &[u8] {
    path.strip_prefix(b"/private/preboot/Cryptexes/OS")
        .or_else(|| path.strip_prefix(b"/System/Cryptexes/OS"))
        .unwrap_or(path)
}

fn is_system_guest_binary(path: &[u8]) -> bool {
    let p = strip_cryptex_prefix(path);
    p.starts_with(b"/System/") || p.starts_with(b"/Applications/") || p.starts_with(b"/usr/")
}

fn mescal_client(path: &[u8], enabled: bool) -> bool {
    if !enabled {
        return false;
    }
    let path = strip_cryptex_prefix(path);
    matches!(path,
        b"/Applications/AppStore.app/AppStore"
        // 24B156 StocksKit signs quote requests inside Stocks itself.
        | b"/Applications/Stocks.app/Stocks"
        | b"/Applications/Weather.app/Weather"
        | b"/Applications/Weather.app/PlugIns/WeatherWidget.appex/WeatherWidget"
        | b"/Applications/Weather.app/Extensions/WeatherWidget.appex/WeatherWidget"
        | b"/Applications/Weather.app/Extensions/WeatherFace.appex/WeatherFace"
        | b"/Applications/Music.app/Music"
        | b"/System/Library/Frameworks/Accounts.framework/Support/accountsd"
        | b"/System/Library/Frameworks/Accounts.framework/accountsd"
        | b"/System/Library/PrivateFrameworks/AppStoreDaemon.framework/Support/appstored"
        | b"/System/Library/PrivateFrameworks/AppleMediaServices.framework/amsaccountsd"
        | b"/System/Library/PrivateFrameworks/iTunesStore.framework/Support/itunesstored"
        | b"/System/Library/PrivateFrameworks/iTunesCloud.framework/Support/itunescloudd"
        | b"/System/Library/Frameworks/StoreKit.framework/Support/storekitd"
        | b"/System/Library/PrivateFrameworks/WeatherDaemon.framework/weatherd"
        | b"/System/Library/Frameworks/WeatherKit.framework/XPCServices/com.apple.weatherkit.authservice.xpc/com.apple.weatherkit.authservice"
    )
}

fn wants_store_download_env(path: &[u8], sapd_on: bool, compat_on: bool, download_on: bool) -> bool {
    if !sapd_on || !compat_on || !download_on || !is_system_guest_binary(path) {
        return false;
    }
    matches!(program_base(path), b"accountsd" | b"appstored" | b"itunesstored" | b"amsaccountsd" | b"AppStore")
}

#[derive(Clone, Copy, Default)]
struct CompatAvail {
    mescal: bool,
    appleid: bool,
    activation: bool,
    location: bool,
    fairplay: bool,
    camera_zoom: bool,
    ultra_island: bool,
}

fn guest_regular_file_exists(cpath: &CStr) -> bool {
    let mut hp = [0u8; path::kMax];
    if path::resolve(cpath, true, &mut hp, None, None) != 0 {
        return false;
    }
    // SAFETY: hp is NUL-terminated by path::resolve.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    unsafe {
        libc::stat(hp.as_ptr().cast(), &mut st) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && libc::access(hp.as_ptr().cast(), libc::R_OK) == 0
    }
}

fn classify_service_dylibs(
    path: &[u8],
    sapd_on: bool,
    compat_on: bool,
    avail: CompatAvail,
    out: &mut [&'static [u8]; 2],
) -> usize {
    let mut n = 0usize;
    if sapd_on && is_system_guest_binary(path) {
        let leaf = program_base(path);
        if leaf == b"fairplayd.H2" && avail.fairplay {
            out[0] = kFairPlayDylibPath.to_bytes();
            return 1;
        }
        if mescal_client(path, true) && avail.mescal {
            out[n] = kMescalDylibPath.to_bytes();
            n += 1;
        }
        if compat_on {
            if matches!(
                leaf,
                b"akd" | b"adid" | b"accountsd" | b"appstored" | b"itunesstored" | b"amsaccountsd" | b"AppStore"
            ) && avail.appleid
            {
                out[n] = kAppleIdDylibPath.to_bytes();
                n += 1;
            } else if leaf == b"mobileactivationd" && avail.activation {
                out[n] = kActivationDylibPath.to_bytes();
                n += 1;
            } else if leaf == b"locationd" && avail.location {
                out[n] = kLocationDylibPath.to_bytes();
                n += 1;
            }
        }
        if n != 0 {
            return n;
        }
    }
    if let Some(cam) = wants_camera_zoom(path, avail.camera_zoom) {
        out[0] = cam;
        return 1;
    }
    if let Some(island) = wants_ultra_island_dylib(path, avail.ultra_island) {
        out[0] = island;
        return 1;
    }
    0
}

fn service_dylibs(program: &CStr, out: &mut [&'static [u8]; 2]) -> usize {
    let path = program.to_bytes();
    let sapd_on = NATIVE_SAPD.load(Ordering::Relaxed);
    let compat_on = APPLEID_COMPAT.load(Ordering::Relaxed);
    let avail = CompatAvail {
        mescal: sapd_on && guest_regular_file_exists(kMescalDylibPath),
        appleid: sapd_on && compat_on && guest_regular_file_exists(kAppleIdDylibPath),
        activation: sapd_on && compat_on && guest_regular_file_exists(kActivationDylibPath),
        location: sapd_on && compat_on && guest_regular_file_exists(kLocationDylibPath),
        fairplay: sapd_on && guest_regular_file_exists(kFairPlayDylibPath),
        camera_zoom: wants_camera_zoom(path, true).is_some() && camera_zoom_dylib_exists(),
        ultra_island: is_program_base(path, b"SpringBoard") && ultra_island_dylib_exists(),
    };
    let n = classify_service_dylibs(path, sapd_on, compat_on, avail, out);
    if sapd_on && n != 0 && out[0] != kCameraZoomDylibPath.to_bytes() && out[0] != kUltraIslandDylibPath.to_bytes() {
        logf!("ikernel: sapd-compat: injecting %zu shim(s) into %s", n, program.as_ptr());
    }
    n
}

fn ultra_island_dylib_exists() -> bool {
    guest_regular_file_exists(kUltraIslandDylibPath)
}

fn wants_ultra_island_dylib(path: &[u8], exists: bool) -> Option<&'static [u8]> {
    (exists && is_program_base(path, b"SpringBoard")).then_some(kUltraIslandDylibPath.to_bytes())
}
fn camera_zoom_dylib_exists() -> bool {
    guest_regular_file_exists(kCameraZoomDylibPath)
}

fn wants_camera_zoom(path: &[u8], exists: bool) -> Option<&'static [u8]> {
    let normalized = path
        .strip_prefix(b"/private/preboot/Cryptexes/OS")
        .or_else(|| path.strip_prefix(b"/System/Cryptexes/OS"))
        .unwrap_or(path);
    (exists && normalized == b"/Applications/Camera.app/Camera").then_some(kCameraZoomDylibPath.to_bytes())
}

/// Builds a NUL-terminated `DYLD_INSERT_LIBRARIES=<merged>` entry without duplicating `dylib`.
fn merge_dyld_insert_entry(existing_val: &[u8], dylib: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(kDyldInsertPrefix.len() + existing_val.len() + 1 + dylib.len() + 1);
    out.extend_from_slice(kDyldInsertPrefix);
    if existing_val.is_empty() {
        out.extend_from_slice(dylib);
    } else if existing_val.split(|&b| b == b':').any(|part| part == dylib) {
        out.extend_from_slice(existing_val);
    } else {
        out.extend_from_slice(existing_val);
        out.push(b':');
        out.extend_from_slice(dylib);
    }
    out.push(0);
    out
}

unsafe fn find_env_value(envp: *mut *mut c_char, key_eq: &[u8]) -> Option<*const c_char> {
    if envp.is_null() {
        return None;
    }
    // SAFETY: envp is a NULL-terminated array of NUL-terminated C strings.
    unsafe {
        let mut s = envp;
        while !(*s).is_null() {
            let bytes = CStr::from_ptr(*s).to_bytes();
            if bytes.starts_with(key_eq) {
                return Some((*s).add(key_eq.len()));
            }
            s = s.add(1);
        }
    }
    None
}

/// Copies a NULL-terminated guest string array into the host heap.
/// `extra`: strings appended to the copy (--guest-env, for every program's environment).
unsafe fn copy_strings(arr: u64, extra: &[*const c_char]) -> *mut *mut c_char {
    // SAFETY: forwarded with no dylib insertion.
    unsafe { copy_env_strings(arr, extra, &[]) }
}

/// Like `copy_strings`, additionally preserving explicit guest `CA_DISABLE_APT=` overrides and
/// merging optional `DYLD_INSERT_LIBRARIES` paths without shadowing existing entries.
unsafe fn copy_env_strings(arr: u64, extra: &[*const c_char], insert_dylibs: &[&[u8]]) -> *mut *mut c_char {
    let v = arr as *const u64;
    let mut n = 0usize;
    // SAFETY: v is null or a NUL-terminated array of guest string pointers.
    unsafe {
        if !v.is_null() {
            while *v.add(n) != 0 {
                n += 1;
            }
        }
        let extra_cap = extra.len() + usize::from(!insert_dylibs.is_empty());
        let r = libc::calloc(n + extra_cap + 1, core::mem::size_of::<*mut c_char>()).cast::<*mut c_char>();
        let mut out_len = 0usize;
        let mut guest_has_ca_disable_apt = false;
        for i in 0..n {
            let src = (*v.add(i)) as *const c_char;
            if CStr::from_ptr(src).to_bytes().starts_with(b"CA_DISABLE_APT=") {
                guest_has_ca_disable_apt = true;
            }
            *r.add(out_len) = libc::strdup(src);
            out_len += 1;
        }
        for &s in extra {
            if guest_has_ca_disable_apt && CStr::from_ptr(s).to_bytes().starts_with(b"CA_DISABLE_APT=") {
                continue;
            }
            *r.add(out_len) = libc::strdup(s);
            out_len += 1;
        }
        for &dylib in insert_dylibs {
            let mut merged = false;
            for i in 0..out_len {
                let bytes = CStr::from_ptr(*r.add(i)).to_bytes();
                if let Some(existing_val) = bytes.strip_prefix(kDyldInsertPrefix) {
                    let entry = merge_dyld_insert_entry(existing_val, dylib);
                    let dup = libc::strdup(entry.as_ptr().cast());
                    libc::free((*r.add(i)).cast());
                    *r.add(i) = dup;
                    merged = true;
                    break;
                }
            }
            if !merged {
                let entry = merge_dyld_insert_entry(b"", dylib);
                *r.add(out_len) = libc::strdup(entry.as_ptr().cast());
                out_len += 1;
            }
        }
        r
    }
}

unsafe fn free_strings(arr: *mut *mut c_char) {
    if arr.is_null() {
        return;
    }
    // SAFETY: arr was allocated by copy_strings via calloc/strdup.
    unsafe {
        let mut s = arr;
        while !(*s).is_null() {
            libc::free((*s).cast());
            s = s.add(1);
        }
        libc::free(arr.cast());
    }
}

const kSigMap: [[c_int; 2]; 19] = [
    // Darwin, Linux (those that differ)
    [7, 0], // SIGEMT
    [10, libc::SIGBUS],
    [12, libc::SIGSYS],
    [16, libc::SIGURG],
    [17, libc::SIGSTOP],
    [18, libc::SIGTSTP],
    [19, libc::SIGCONT],
    [20, libc::SIGCHLD],
    [23, libc::SIGIO],
    [29, 0], // SIGINFO
    [30, libc::SIGUSR1],
    [31, libc::SIGUSR2],
    [21, libc::SIGTTIN],
    [22, libc::SIGTTOU],
    [24, libc::SIGXCPU],
    [25, libc::SIGXFSZ],
    [26, libc::SIGVTALRM],
    [27, libc::SIGPROF],
    [28, libc::SIGWINCH],
];

fn wait_status_to_darwin(st: c_int) -> c_int {
    if libc::WIFSIGNALED(st) {
        return (st & !0x7f) | (linux_signal_to_darwin(libc::WTERMSIG(st)) & 0x7f);
    }
    if libc::WIFSTOPPED(st) {
        return (linux_signal_to_darwin(libc::WSTOPSIG(st)) << 8) | 0x7f;
    }
    st
}

pub fn darwin_signal_to_linux(sig: c_int) -> c_int {
    for m in &kSigMap {
        if m[0] == sig {
            return m[1];
        }
    }
    sig
}

pub fn linux_signal_to_darwin(sig: c_int) -> c_int {
    for m in &kSigMap {
        if m[1] == sig && m[1] != 0 {
            return m[0];
        }
    }
    sig
}

const kSlotNames: [Option<&CStr>; 8] =
    [Some(c"personas"), Some(c"fileports"), Some(c"audit"), Some(c"necp-offers"), None, None, None, None];

pub(crate) fn set_pty_owner(number: u32, owner: Option<u32>) {
    // SAFETY: the shared process table is initialized before guest opens.
    let owners = unsafe { &(*table_ptr()).pty_owners };
    if let Some(slot) = owners.get(number as usize) {
        slot.store(owner.map_or(0, |uid| uid.wrapping_add(1)), Ordering::Relaxed);
    }
}

pub(crate) fn pty_owner(number: u32) -> u32 {
    // SAFETY: same shared table, never a host chown.
    let owners = unsafe { &(*table_ptr()).pty_owners };
    owners
        .get(number as usize)
        .and_then(|owner| owner.load(Ordering::Relaxed).checked_sub(1))
        .unwrap_or_else(|| cred_copy().ruid)
}

/// A kernel object shared by every process, created in the first one (names are fixed in
/// proc.cpp: "personas").
pub fn shared_slot(name: &CStr, size: usize) -> *mut c_void {
    let t = table_ptr();
    for (i, slot_name) in kSlotNames.iter().enumerate() {
        if let Some(sn) = slot_name {
            if *sn == name {
                // Made by the first process (before any fork), so every process has the same pointer.
                // SAFETY: t is the live shared process table; slot creation runs in init_first before fork.
                unsafe {
                    if (*t).slots[i].is_null() {
                        (*t).slots[i] = shm::alloc(size);
                    }
                    return (*t).slots[i];
                }
            }
        }
    }
    null_mut()
}

/// Sets up the process table with the first process (pid 1, task 0).
pub fn init_first(pid: i32) {
    NATIVE_SAPD.store(pid == 1 && std::env::var("ONEIOS_NATIVE_SAPD").as_deref() == Ok("1"), Ordering::Relaxed);
    APPLEID_COMPAT.store(
        pid == 1 && std::env::var("ONEIOS_IKERNEL_APPLEID_COMPAT").map(|v| v != "0").unwrap_or(true),
        Ordering::Relaxed,
    );
    STORE_DOWNLOAD
        .store(pid == 1 && std::env::var("ONEIOS_IKERNEL_STORE_DOWNLOAD").as_deref() == Ok("1"), Ordering::Relaxed);
    crate::bsd_fs::revision::init();
    let t = shm::make::<Table>(1);
    g.store(t, Ordering::Relaxed);
    // SAFETY: t is freshly allocated from shm, single-threaded start-up.
    unsafe {
        (*t).next_pid = pid + 1;
        (*t).pressure_note.store(PRESSURE_NORMAL, Ordering::SeqCst);
        (*t).mem_level.store(80, Ordering::SeqCst); // until the first pressure look, as this level always answered
        shared_slot(c"personas", 32 * 1024);
        shared_slot(c"fileports", 64 * 1024);
        shared_slot(c"audit", 16 * 1024);
        shared_slot(c"necp-offers", crate::bsd_net::NECP_OFFER_BYTES);
        let p = addr_of_mut!((*t).procs[0]);
        (*p).used = true;
        (*p).started_us = start_time_us();
        (*p).pid = pid;
        (*p).ppid = 0;
        (*p).pgid = pid;
        (*p).sid = pid;
        (*p).host_pid = libc::getpid();
        (*p).host_pgid = libc::getpgrp();
        (*p).task = 0;
        (*p).persona = kNoPersona;
        (*p).asid = 100000;
        (*p).coalition_id = [1, 2];
    }
    g_self.store(0, Ordering::Relaxed);
}

pub fn self_pid() -> i32 {
    // SAFETY: init_first initialized g and self_ptr().
    unsafe { (*self_ptr()).pid }
}

/// This process's p_comm (the executable's name, cut at 16 bytes, NUL-terminated).
pub fn self_comm() -> [u8; 17] {
    // SAFETY: init_first initialized g and self_ptr().
    unsafe { (*self_ptr()).comm }
}

/// The shared word this process's watcher sleeps on: bumped (and futex-woken) by the events that concern it, or by
/// every event for the first process, which looks after them all.
pub fn events_word() -> &'static AtomicU32 {
    let t = table_ptr();
    if t.is_null() {
        &g_fallback_events
    } else if g_self.load(Ordering::Relaxed) == 0 {
        // SAFETY: t lives in the shared arena for the lifetime of the process.
        unsafe { &(*t).events }
    } else {
        // SAFETY: as above, and this process's slot stays its own.
        unsafe { &(*self_ptr()).wake_seq }
    }
}

/// What EVFILT_PROC looks at in a process. `pid` and `slot` (where it was found last, a hint) are asked for.
#[derive(Clone, Copy, Default, Debug)]
pub struct EventState {
    pub pid: i32,
    pub slot: u16,
    pub found: bool,
    pub exited: bool,
    pub execs: u32,
    pub forks: u32,
    pub status: i32,
}

/// SAFETY: the caller holds the table's lock.
unsafe fn read_event_state(t: *mut Table, state: &mut EventState) -> *mut Proc {
    // SAFETY: as above; the hint is checked against the table's size and the pid.
    unsafe {
        let mut p = addr_of_mut!((*t).procs[state.slot as usize % kMaxProcs]);
        if !(*p).used || (*p).pid != state.pid {
            p = by_pid(t, state.pid);
        }
        state.found = !p.is_null();
        if state.found {
            state.slot = slot_of(p) as u16;
            state.exited = (*p).exited;
            state.execs = (*p).execs;
            state.forks = (*p).forks;
            state.status = (*p).status;
        }
        p
    }
}

/// The states of several processes, in one hold of the table's lock.
pub fn event_states(states: &mut [EventState]) {
    let t = table_ptr();
    // SAFETY: t is the live shared process table; lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        for state in states {
            read_event_state(t, state);
        }
    }
}

/// EVFILT_PROC: a process's state, and from now on its events wake this process's watcher. None if there is none.
pub fn watch_proc(pid: i32) -> Option<EventState> {
    let t = table_ptr();
    let mut state = EventState { pid, ..EventState::default() };
    // SAFETY: t is the live shared process table; lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = read_event_state(t, &mut state);
        if p.is_null() {
            return None;
        }
        let me = g_self.load(Ordering::Relaxed) as usize;
        (*p).watchers[me / 64] |= 1 << (me % 64);
    }
    Some(state)
}

/// This process's last EVFILT_PROC knote on `pid` is gone.
pub fn unwatch_proc(pid: i32) {
    let t = table_ptr();
    // SAFETY: t is the live shared process table; lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if !p.is_null() {
            let me = g_self.load(Ordering::Relaxed) as usize;
            (*p).watchers[me / 64] &= !(1 << (me % 64));
        }
    }
}

/// The task index of a live process (-1: none or exited).
pub fn task_of_pid(pid: i32) -> c_int {
    let t = table_ptr();
    // SAFETY: t is the live shared process table; lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if !p.is_null() && !(*p).exited {
            (*p).task
        } else {
            -1
        }
    }
}

/// Normal-CFS scheduling tier applied at `exec_image` (strictly `SCHED_OTHER`, never realtime) so CoreAnimation
/// compositing (`backboardd`), SpringBoard UI/Liquid Glass/Control Center, and foreground apps execute on Big/Prime
/// cores instead of stalling on LITTLE cores while background `.appex` extensions stay at normal priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UiSchedTier {
    /// `backboardd` and `SpringBoard`: `nice -8`, `uclamp.min = 768` (75% utilization clamp -> Big/Prime cores).
    CompositorOrShell,
    /// Foreground apps under `/Applications/` or `/var/containers/Bundle/Application/` (excluding `.appex` extensions):
    /// `nice -4`, `uclamp.min = 512`.
    ForegroundApp,
    /// Heavy background wallpaper/poster extensions (`MercuryPosterExtension`, etc.) so they cannot starve compositing:
    /// `nice +4`, `uclamp.min = 0`.
    BackgroundPoster,
    /// All other daemons and helpers: explicit reset to `nice 0`, `uclamp.min = 0` so boosted parents never leak clamp.
    Default,
}

impl UiSchedTier {
    fn nice(self) -> c_int {
        match self {
            UiSchedTier::CompositorOrShell => -8,
            UiSchedTier::ForegroundApp => -4,
            UiSchedTier::BackgroundPoster => 4,
            UiSchedTier::Default => 0,
        }
    }

    fn uclamp_min(self) -> u32 {
        match self {
            UiSchedTier::CompositorOrShell => 768,
            UiSchedTier::ForegroundApp => 512,
            UiSchedTier::BackgroundPoster | UiSchedTier::Default => 0,
        }
    }
}

fn classify_ui_sched_tier(path: &[u8]) -> UiSchedTier {
    let base = match path.iter().rposition(|&b| b == b'/') {
        Some(slash) => &path[slash + 1..],
        None => path,
    };
    if base == b"backboardd" || base == b"SpringBoard" {
        return UiSchedTier::CompositorOrShell;
    }
    if find(base, b"PosterExtension").is_some() || base == b"PosterBoard" {
        return UiSchedTier::BackgroundPoster;
    }
    let is_app_bundle = path.starts_with(b"/Applications/")
        || path.starts_with(b"/var/containers/Bundle/Application/")
        || path.starts_with(b"/private/var/containers/Bundle/Application/");
    if is_app_bundle && find(path, b".appex/").is_none() {
        return UiSchedTier::ForegroundApp;
    }
    UiSchedTier::Default
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SchedAttr {
    size: u32,
    policy: u32,
    flags: u64,
    nice: i32,
    priority: u32,
    runtime: u64,
    deadline: u64,
    period: u64,
    util_min: u32,
    util_max: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SchedReadback {
    policy: u32,
    nice: c_int,
    util_min: u32,
}

/// This process (and, through fork, its children) was refused a uclamp change: EPERM without CAP_SYS_NICE.
static g_uclamp_denied: AtomicBool = AtomicBool::new(false);

/// Whether a readback misses the tier: the policy must stay SCHED_OTHER and the nice must take; the uclamp
/// only counts where this process may set it (`uclamp_here`).
fn ui_sched_mismatch(got: SchedReadback, tier: UiSchedTier, uclamp_here: bool) -> bool {
    got.policy != crate::sys::SCHED_OTHER as u32
        || got.nice != tier.nice()
        || (uclamp_here && got.util_min != tier.uclamp_min())
}

fn sched_log_once(flag: &AtomicU32) -> bool {
    flag.swap(1, Ordering::AcqRel) == 0
}

fn sched_setattr_log_flag() -> &'static AtomicU32 {
    let t = table_ptr();
    if t.is_null() {
        &g_fallback_sched_setattr_logged
    } else {
        // SAFETY: t lives in the shared arena for the lifetime of the process.
        unsafe { &(*t).sched_setattr_logged }
    }
}

fn sched_readback_log_flag() -> &'static AtomicU32 {
    let t = table_ptr();
    if t.is_null() {
        &g_fallback_sched_readback_logged
    } else {
        // SAFETY: t lives in the shared arena for the lifetime of the process.
        unsafe { &(*t).sched_readback_logged }
    }
}

/// Reads back this thread's effective Linux scheduling policy, nice value, and `uclamp.min` via `SYS_sched_getattr`
/// and `getpriority(PRIO_PROCESS, 0)`.
fn read_current_sched() -> Result<SchedReadback, c_int> {
    let mut attr = SchedAttr::default();
    let size = core::mem::size_of::<SchedAttr>() as u32;
    let rc = loop {
        // SAFETY: valid SchedAttr buffer of `size` bytes passed to SYS_sched_getattr for calling thread (tid 0).
        let r = unsafe { libc::syscall(libc::SYS_sched_getattr, 0i32, &raw mut attr, size, 0u32) };
        if r == 0 || errno() != libc::EINTR {
            break r;
        }
    };
    if rc != 0 {
        return Err(errno());
    }
    set_errno(0);
    // SAFETY: getpriority(PRIO_PROCESS, 0) queries only the calling thread's nice value.
    let eff_nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
    let nice = if eff_nice == -1 && errno() != 0 { attr.nice } else { eff_nice };
    Ok(SchedReadback { policy: attr.policy, nice, util_min: attr.util_min })
}

/// Applies the normal-CFS (`SCHED_OTHER`) nice + `uclamp.min` tier for `path` to the current process/thread, verifies
/// `sched_setattr` / `nice` readback, and logs ONCE if `sched_setattr` fails with `errno` instead of silently ignoring.
/// Never switches to realtime (`SCHED_FIFO`/`SCHED_RR`) so One UI's return path is always preserved.
fn apply_ui_sched_tier(path: &[u8]) {
    let tier = classify_ui_sched_tier(path);
    let base = match path.iter().rposition(|&b| b == b'/') {
        Some(slash) => &path[slash + 1..],
        None => path,
    };
    let mut name_buf = [0u8; 64];
    copy_cstr(&mut name_buf, base);
    let name_cstr = cbuf(&name_buf);

    // SAFETY: setpriority(PRIO_PROCESS, 0, nice) adjusts only the calling thread under SCHED_OTHER.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, tier.nice()) };
    // SCHED_FLAG_KEEP_POLICY (0x08) | SCHED_FLAG_KEEP_PARAMS (0x10) | SCHED_FLAG_UTIL_CLAMP_MIN (0x20)
    let attr = SchedAttr {
        size: core::mem::size_of::<SchedAttr>() as u32,
        policy: crate::sys::SCHED_OTHER as u32,
        flags: 0x08 | 0x10 | 0x20,
        nice: 0,
        priority: 0,
        runtime: 0,
        deadline: 0,
        period: 0,
        util_min: tier.uclamp_min(),
        util_max: 0,
    };
    // xnuhost drops CAP_SYS_NICE from the ikernel tree (realtime.rs: it bounds the realtime band), and this
    // kernel refuses any uclamp change without it (Boot #17: errno 1, even for 0). Once refused in a process,
    // its children (forked, then exec_image) inherit the answer and skip the call. The nice value above is
    // within RLIMIT_NICE and takes; xnuhost (kgsl_boost.rs UiClamp, which keeps CAP_SYS_NICE) mirrors the
    // tier's uclamp.min onto the threads from their nice during touch and animation, SCHED_OTHER only.
    let denied = g_uclamp_denied.load(Ordering::Relaxed);
    if !denied {
        let rc = loop {
            // SAFETY: complete sched_attr struct passed to SYS_sched_setattr for calling thread (tid 0); stays SCHED_OTHER.
            let r = unsafe { libc::syscall(libc::SYS_sched_setattr, 0i32, &raw const attr, 0u32) };
            if r == 0 || errno() != libc::EINTR {
                break r;
            }
        };
        if rc != 0 {
            let err = errno();
            if err == libc::EPERM {
                g_uclamp_denied.store(true, Ordering::Relaxed);
            }
            if sched_log_once(sched_setattr_log_flag()) {
                logf!(
                    "ikernel: sched_setattr(uclamp.min=%u) refused for %s: errno %d (no CAP_SYS_NICE in the ikernel tree, by design): nice only here, xnuhost mirrors uclamp.min from nice",
                    tier.uclamp_min() as c_uint,
                    name_cstr.as_ptr(),
                    err
                );
            }
        }
    }
    let uclamp_here = !g_uclamp_denied.load(Ordering::Relaxed);
    if let Ok(got) = read_current_sched() {
        let mismatch = ui_sched_mismatch(got, tier, uclamp_here);
        if (mismatch || tier == UiSchedTier::CompositorOrShell) && sched_log_once(sched_readback_log_flag()) {
            logf!(
                "ikernel: ui sched %s: policy=%u nice=%d (want %d) uclamp.min=%u (want %u)",
                name_cstr.as_ptr(),
                got.policy as c_uint,
                got.nice,
                tier.nice(),
                got.util_min as c_uint,
                tier.uclamp_min() as c_uint
            );
        }
    }
}

// ChronoKit's SwiftUI setup (24B156 and 24C69) and CopresenceCore's display
// observer (24B156) query CADisplay during startup. QuartzCore can abort
// after five seconds without a render server.
struct DisplayClient {
    path: &'static CStr,
    name: &'static CStr,
    timeout_ns: i64,
}

const DISPLAY_CLIENTS: &[DisplayClient] = &[
    DisplayClient {
        path: c"/System/Library/PrivateFrameworks/ChronoCore.framework/Support/chronod",
        name: c"chronod",
        // Boot 34 took 16 s from Chrono launch to the first swap.
        timeout_ns: 18_000_000_000,
    },
    DisplayClient {
        path: c"/System/Library/PrivateFrameworks/TelephonyUtilities.framework/callservicesd",
        name: c"callservicesd",
        // Boot 36 took 11.54 s from BackBoard's early exit to its replacement's first swap.
        timeout_ns: 12_000_000_000,
    },
];

fn display_client_index(path: &CStr) -> Option<usize> {
    DISPLAY_CLIENTS.iter().position(|client| client.path == path)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DisplayStartup {
    Wait,
    WaitAndRecover,
}

fn display_startup(build: &CStr, client: &DisplayClient) -> Option<DisplayStartup> {
    match (build.to_bytes(), client.name.to_bytes()) {
        (b"24B156", b"chronod") => Some(DisplayStartup::WaitAndRecover),
        // S23 Ultra #469: chronod aborted in query_displays 5.26 s before
        // the first swap. The render server was still starting normally.
        (b"24C69", b"chronod") | (b"24B156", b"callservicesd") => Some(DisplayStartup::Wait),
        _ => None,
    }
}

// The shared process table starts zeroed. A timeout also consumes this one chance.
#[derive(Default)]
struct DisplayStart(AtomicU32);

impl DisplayStart {
    const CLAIMED: u32 = 1;
    const READY: u32 = 2;

    fn wait_once(&self, timeout_ns: i64) -> Option<bool> {
        self.0.compare_exchange(0, Self::CLAIMED, Ordering::AcqRel, Ordering::Acquire).ok()?;
        // FUTEX_WAIT rechecks CLAIMED if the worker arrived between the CAS and
        // the syscall. Fail open on timeout or interruption even without a panel.
        shm::wait(&self.0, Self::CLAIMED, timeout_ns, None);
        Some(self.0.load(Ordering::Acquire) == Self::READY)
    }

    /// After a timed-out `wait_once`, by the same client: one more bounded wait.
    fn wait_again(&self, timeout_ns: i64) -> bool {
        shm::wait(&self.0, Self::CLAIMED, timeout_ns, None);
        self.0.load(Ordering::Acquire) == Self::READY
    }

    fn ready(&self) {
        if self.0.swap(Self::READY, Ordering::AcqRel) == Self::CLAIMED {
            shm::futex_wake_one(&self.0);
        }
    }
}

pub(crate) fn backboard_swaps_started() {
    // SAFETY: the swap worker runs after init_first. The table is shared across fork.
    let t = unsafe { &*table_ptr() };
    t.backboard_swaps.store(1, Ordering::Release);
    for start in &t.display_starts {
        start.ready();
    }
}

/// True once `backboardd`'s swap worker has started and published display swap readiness.
pub(crate) fn backboard_swaps_ready() -> bool {
    let t = table_ptr();
    // SAFETY: table_ptr() is either null (before init_first) or points to the live shared table.
    !t.is_null() && unsafe { (*t).backboard_swaps.load(Ordering::Acquire) != 0 }
}

/// backboardd opened one of the HID services: its event system runs, so it is past its early start-up.
pub(crate) fn backboard_input_started() {
    // SAFETY: the registry is served after init_first. The table is shared across fork.
    unsafe { (*table_ptr()).backboard_input.store(1, Ordering::Release) };
}

/// Bounded post-chronod grace window when `backboardd` already opened HID services but still has
/// produced zero display swaps (issue #414, Galaxy S23 boot-logo hang with `display_on=true, linked=false`).
const BACKBOARD_POST_HID_GRACE_NS: i64 = 12_000_000_000;

/// Why startup recovery decided to restart a hung `backboardd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackboardHangReason {
    /// `backboardd` had not opened any HID service when `chronod` timed out.
    BeforeHid,
    /// `backboardd` opened HID services, waited through the post-chronod grace window,
    /// and still produced zero display swaps.
    AfterHidNoSwap,
}

/// Check whether `backboardd` is eligible for startup hang recovery without yet consuming the
/// single per-boot restart bound.
fn backboard_hang_reason(t: &Table, after_post_hid_grace: bool) -> Option<BackboardHangReason> {
    if t.backboard_swaps.load(Ordering::Acquire) != 0 {
        return None;
    }
    if t.backboard_restarted.load(Ordering::Acquire) != 0 {
        return None;
    }
    let hid_opened = t.backboard_input.load(Ordering::Acquire) != 0;
    if !hid_opened {
        Some(BackboardHangReason::BeforeHid)
    } else if after_post_hid_grace {
        Some(BackboardHangReason::AfterHidNoSwap)
    } else {
        None
    }
}

/// The live guest process `name` (an executable's file name): its guest and host pids.
fn live_program(name: &[u8]) -> Option<(i32, libc::pid_t)> {
    let t = table_ptr();
    // SAFETY: the lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        (0..kMaxProcs).map(|k| addr_of_mut!((*t).procs[k])).find_map(|p| {
            let live = (*p).used && !(*p).exited && (*p).host_pid > 0;
            (live && is_program_base(cbuf(&(*p).path).to_bytes(), name)).then(|| ((*p).pid, (*p).host_pid))
        })
    }
}

/// Startup hang recovery core with injectable lookup and kill hooks so host tests cover the exact
/// pre-HID, post-HID-no-swap, swaps-ready, and single-restart-bound transitions without signaling
/// live host processes.
fn try_restart_hung_backboard<F, K>(after_post_hid_grace: bool, find_backboard: F, kill_backboard: K) -> bool
where
    F: FnOnce() -> Option<(i32, libc::pid_t)>,
    K: FnOnce(i32, libc::pid_t, BackboardHangReason) -> bool,
{
    let t_ptr = table_ptr();
    if t_ptr.is_null() {
        return false;
    }
    // SAFETY: init_first allocated the process table before this child forked.
    let t = unsafe { &*t_ptr };
    let Some(reason) = backboard_hang_reason(t, after_post_hid_grace) else {
        return false;
    };
    let Some((pid, host)) = find_backboard() else {
        match reason {
            BackboardHangReason::BeforeHid => {
                logf!("ikernel: backboardd: no HID services opened and no such process");
            }
            BackboardHangReason::AfterHidNoSwap => {
                logf!("ikernel: backboardd: HID opened with no display swaps and no such process");
            }
        }
        return false;
    };
    // Recheck swap readiness right before claiming the single restart slot.
    if t.backboard_swaps.load(Ordering::Acquire) != 0 {
        return false;
    }
    // Strictly at most one startup recovery restart per boot: never restart-loop.
    if t.backboard_restarted.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return false;
    }
    kill_backboard(pid, host, reason)
}

/// A backboardd with no frame after `DISPLAY_CLIENTS`' wait that either:
///   (a) has not even opened the HID services (about 1 s after its start on a healthy boot), or
///   (b) opened HID services yet still produced zero display swaps after `BACKBOARD_POST_HID_GRACE_NS`
/// hangs, and SpringBoard, audiomxd and bluetoothd wait for it behind the Apple logo (issue 414,
/// Galaxy S23). Log its threads' stacks and end it as iOS's watchdog does, so launchd starts
/// another. Strictly bounded to at most one restart per boot via `Table::backboard_restarted`.
/// True: it was ended.
fn restart_hung_backboard(after_post_hid_grace: bool) -> bool {
    try_restart_hung_backboard(
        after_post_hid_grace,
        || live_program(b"backboardd"),
        |pid, host, reason| {
            match reason {
                BackboardHangReason::BeforeHid => logf!(
                    "ikernel: backboardd pid %d hangs before it opened the HID services: its stacks, then a restart",
                    pid
                ),
                BackboardHangReason::AfterHidNoSwap => logf!(
                    "ikernel: backboardd pid %d hangs after opening HID with no display swaps: its stacks, then a restart",
                    pid
                ),
            }
            // A fault signal sent by kill(2) makes the handler (signals.rs) log every waiting guest thread
            // and the recent kevents. It resets the disposition and returns, so the process is ended here.
            // SAFETY: plain kill(2) to the guest's host pid, then a bounded wait for its log lines.
            unsafe {
                libc::kill(host, libc::SIGSEGV);
                libc::usleep(500_000);
            }
            match send_kill(pid, Some(host), KillRequest::signal()) {
                Ok(()) => true,
                Err(e) => {
                    // ESRCH: the signal above already ended it.
                    logf!("ikernel: backboardd pid %d: kill: errno %d", pid, e);
                    e == d::ESRCH_
                }
            }
        },
    )
}

fn wait_for_backboard(path: &CStr) {
    let Some(index) = display_client_index(path) else { return };
    if g_self.load(Ordering::Relaxed) == 0 || !identity::phone() || !gpu::present() {
        return;
    }
    let client = &DISPLAY_CLIENTS[index];
    let Some(startup) = display_startup(identity::get().os_build(), client) else { return };
    // SAFETY: init_first allocated the process table before this child forked.
    let start = unsafe { &(*table_ptr()).display_starts[index] };
    if let Some(ready) = start.wait_once(client.timeout_ns) {
        logf!(
            "ikernel: %s startup: %s",
            client.name.as_ptr(),
            if ready { c"BackBoard swaps ready" } else { c"bounded fallback" }.as_ptr()
        );
        // chronod has the longest wait. After a restart it waits for the new backboardd as it did for the first.
        if !ready && startup == DisplayStartup::WaitAndRecover {
            let mut restarted = restart_hung_backboard(false);
            if !restarted && !backboard_swaps_ready() {
                // backboardd opened HID before chronod's timeout; give it one bounded grace window
                // to produce its first swap before treating it as hung behind the boot logo.
                if start.wait_again(BACKBOARD_POST_HID_GRACE_NS) {
                    logf!("ikernel: backboardd post-HID grace: swaps ready");
                } else {
                    restarted = restart_hung_backboard(true);
                }
            }
            if restarted {
                let ready = start.wait_again(client.timeout_ns);
                logf!("ikernel: backboardd restart: %s", if ready { c"swaps ready" } else { c"no swap" }.as_ptr());
            }
        }
    }
}

/// Start the first process. argv and envp are null-terminated arrays of C strings.
pub fn exec_image(path_in: &CStr, argv_in: *const *const c_char, envp_in: *const *const c_char) -> ! {
    enter_image(path_in, argv_in, envp_in, false)
}

/// Replaces the current guest process image in place (used by `diskimage::opening` for DiskImageMounter).
pub fn exec_replace(path_in: &CStr, argv_in: *const *const c_char) -> ! {
    let mut path_copy = [0u8; 1024];
    copy_cstr(&mut path_copy, path_in.to_bytes());
    let envp: [*const c_char; 4] =
        [c"PATH=/usr/bin:/bin:/usr/sbin:/sbin".as_ptr(), c"HOME=/var/root".as_ptr(), c"TMPDIR=/tmp/".as_ptr(), null()];
    stay_if_ending();
    threads::kill_others();
    crate::bsd_aio::exec();
    kevent::reset_after_exec();
    iokit::on_process_exit();
    gpu::reset_after_fork();
    iosurface::reset_after_fork();
    iokit::reset_after_fork();
    trap::reset_sync_after_fork();
    crate::bsd::exec_pipes::close_marked();
    trap::necp_reset(trap::NecpReset::Exec);
    enter_image(cbuf(&path_copy), argv_in, envp.as_ptr(), true);
}

fn enter_image(path_in: &CStr, argv_in: *const *const c_char, envp_in: *const *const c_char, replacing: bool) -> ! {
    // Copy everything that may live in the old image first.
    let mut path_buf = [0u8; 1024];
    copy_cstr(&mut path_buf, path_in.to_bytes());

    let (mut argc, mut argv, envp) = unsafe {
        let mut argc: c_int = 0;
        let mut nenv: c_int = 0;
        if !argv_in.is_null() {
            while !(*argv_in.add(argc as usize)).is_null() {
                argc += 1;
            }
        }
        if !envp_in.is_null() {
            while !(*envp_in.add(nenv as usize)).is_null() {
                nenv += 1;
            }
        }
        let argv = libc::calloc((argc + 1) as usize, core::mem::size_of::<*mut c_char>()).cast::<*mut c_char>();
        let envp = libc::calloc((nenv + 1) as usize, core::mem::size_of::<*mut c_char>()).cast::<*mut c_char>();
        for i in 0..argc as usize {
            *argv.add(i) = libc::strdup(*argv_in.add(i));
        }
        for i in 0..nenv as usize {
            *envp.add(i) = libc::strdup(*envp_in.add(i));
        }
        (argc, argv, envp)
    };

    let hdiutil = {
        let slice = unsafe { core::slice::from_raw_parts(argv.cast::<*const c_char>(), (argc + 1) as usize) };
        crate::diskimage::plan_exec(cbuf(&path_buf), slice)
    };
    if hdiutil.is_some() {
        copy_cstr(&mut path_buf, b"/bin/sh");
    }
    let path_cstr = cbuf(&path_buf);

    if crate::diskimage::root_exec(path_cstr, argv.cast()) {
        // Disk image mount/unmount notifyutil notification runs as root (as if setuid-root).
        let t = table_ptr();
        if !t.is_null() {
            unsafe {
                let _h = shm::Hold::new(&(*t).lock);
                let s = self_ptr();
                if (*s).cred.euid != 0 {
                    (*s).cred.euid = 0;
                    (*s).cred.svuid = 0;
                    (*s).cred.sugid = true;
                }
            }
        }
    }

    // SAFETY: single-threaded exec image replacement. The shared slot is
    // updated separately once the loader has selected and mapped the image.
    unsafe {
        copy_cstr(&mut *crate::g_exe_path.get(), path_cstr.to_bytes());
    }
    {
        // The host thread name shows the guest program in ps/top (15 characters).
        let bytes = path_cstr.to_bytes();
        let base_off = bytes.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
        let base_cstr = CStr::from_bytes_with_nul(&path_buf[base_off..=bytes.len()]).unwrap_or(path_cstr);
        // SAFETY: PR_SET_NAME copies at most 16 bytes from the NUL-terminated string.
        unsafe {
            libc::prctl(libc::PR_SET_NAME, base_cstr.as_ptr(), 0usize, 0usize, 0usize);
        }
        log_program(base_cstr);
    }
    apply_ui_sched_tier(path_cstr.to_bytes());

    // SAFETY: fcntl(0, F_GETFD) has no preconditions.
    let fd0_open = unsafe { libc::fcntl(0, libc::F_GETFD) >= 0 };
    ilog!(kLoad, "exec %s: fd0 %s", path_cstr.as_ptr(), if fd0_open { c"open".as_ptr() } else { c"closed".as_ptr() });
    iosurface::reset();
    gpu::reset();
    loader::reset_and_map_shared_cache(loader::shared_cache_dir());
    commpage::install();
    let mut exe = loader::Image::default();
    let e = loader::map_executable(path_cstr, &mut exe);
    if e != 0 {
        logf!("ikernel: cannot load %s: errno %d", path_cstr.as_ptr(), e);
        on_exit(127 << 8);
        // SAFETY: _exit has no preconditions.
        unsafe { libc::_exit(127) };
    }
    // SAFETY: this process owns argc NUL-terminated strings copied above,
    // still needed below for the new image's stack.
    let args = ExecArgs::capture((0..argc as usize).map(|i| unsafe { CStr::from_ptr(*argv.add(i)) }));
    publish_exec(path_cstr, exe.uuid, args, replacing);
    crate::bsd::sandbox::on_exec(path_cstr);
    // The Sandbox policy puts a program into a sandbox as it is entered when its signature
    // names a profile, or when it is an app (those run in containers). "temporary-sandbox"
    // is the profile of daemons that have none of their own yet: it restricts nothing, and
    // such a process does not count as sandboxed (LaunchServices lets it map its database).
    const kProfileKeys: [&CStr; 3] =
        [c"com.apple.private.sandbox.profile:embedded", c"com.apple.private.sandbox.profile", c"seatbelt-profiles"];
    let mut profile = find(path_cstr.to_bytes(), b"/var/containers/Bundle/Application/").is_some();
    let mut value = [0u8; 128];
    for key in &kProfileKeys {
        if trap::entitlement(path_cstr, key, &mut value) && cbuf(&value).to_bytes() != b"temporary-sandbox" {
            profile = true;
        }
    }
    if trap::entitlement(path_cstr, c"com.apple.private.security.container-required", &mut value) {
        profile = true;
    }
    if profile {
        set_sandboxed();
    }
    probes_enable(only_matches(path_cstr));
    let mut th = current_thread();
    if th.is_null() {
        th = thread_prepare();
    }
    guest_signals_on_exec(th);
    let thread_port = ipc::ThreadPort::create();
    // SAFETY: th is this thread's live ThreadHost block.
    unsafe {
        (*th).host_tid = libc::gettid();
        (*th).set_thread_port(thread_port);
        (*th).reply_port = 0;
        // An execve's call does not return to the old image: the thread is in no call.
        (*th).in_call = null_mut();
        (*th).call_state = 0;
        (*th).suspend_count = 0;
        (*th).stopped = 0;
    }
    threads::reset_own_state_exec();
    let mut lo: u64 = 0;
    let mut hi: u64 = 0;
    let mut sp =
        loader::build_stack(&exe, path_cstr, argc, argv.cast(), envp.cast(), &mut lo, &mut hi, thread_port.name);
    let mut dyld = loader::Image::default();
    let de = loader::map_dylinker(c"/usr/lib/dyld", &mut dyld);
    if de != 0 {
        fatal!("cannot load dyld: errno %d", de);
    }
    crate::home_cores::on_exec(path_cstr.to_bytes());

    // posix_spawn with START_SUSPENDED: hold until task_resume/pid_resume.
    loop {
        // SAFETY: self_ptr() is this process's live Proc slot in shared memory.
        let (seq, sc) = unsafe {
            let s = self_ptr();
            ((*s).suspend_seq.load(Ordering::SeqCst), (*s).suspend_count.load(Ordering::Acquire))
        };
        if sc <= 0 {
            break;
        }
        // SAFETY: suspend_seq lives in shared memory for the lifetime of the arena.
        unsafe { shm::wait(&(*self_ptr()).suspend_seq, seq, -1, None) };
    }

    if let Some(ref req) = hdiutil {
        // hdiutil's output supplies the shell arguments after START_SUSPENDED resumes.
        let reply = crate::diskimage::run_exec(req);
        unsafe {
            free_strings(argv);
            argv = reply;
            argc = 0;
            while !(*argv.add(argc as usize)).is_null() {
                argc += 1;
            }
            vm::mark(lo - vm::kPage, hi - lo + vm::kPage, false);
        }
        sp = loader::build_stack(&exe, path_cstr, argc, argv.cast(), envp.cast(), &mut lo, &mut hi, thread_port.name);
    }

    loader::airplay::prepare(path_cstr);
    loader::radio::prepare(path_cstr);
    wait_for_backboard(path_cstr);
    ilog!(kLoad, "exec %s: dyld %#llx sp %#llx", path_cstr.as_ptr(), dyld.entry, sp);
    let r = threads::GuestRegs { x: [0; 8], sp, pc: dyld.entry, x18: 0 };
    enter_guest(&r);
}

/// The guest process is ending (exit or a fatal signal): release its kernel objects.
pub fn on_exit(status: c_int) {
    // SAFETY: gettid identifies the host thread initiating this process's exit.
    let tid = unsafe { libc::gettid() } as u32;
    if EXIT_OWNER.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire).is_err() {
        stay_if_ending();
        return;
    }
    release_task(status);
    // Drain last, after cleanup that can need process-local locks held by siblings.
    shm::quiesce_others();
}

fn release_task(status: c_int) {
    let t = table_ptr();
    if t.is_null() {
        return;
    }
    // SAFETY: t is the live shared process table.
    let (pid, task, path_ptr) = unsafe {
        let s = self_ptr();
        ((*s).pid, (*s).task, (*s).path.as_ptr())
    };
    // Before the parent sees the exit. Siblings asleep in semop find the process ending and take nothing.
    crate::sysv_sem::release(pid);
    if pid == 1 || log_on(Log::kLoad) {
        logf!("ikernel: pid %d (%s) exits, status %#x", pid, path_ptr, status);
    }
    // SAFETY: lock guards procs; wake_all wakes waiters on events.
    unsafe {
        let _wakes = {
            let _h = shm::Hold::new(&(*t).lock);
            let s = self_ptr();
            (*s).status = status;
            (*s).exited = true; // its task slot may be reused; the entry waits for the reaper
            let parent = by_pid(t, (*s).ppid);
            if !parent.is_null() {
                (*parent).child_exited.store(1, Ordering::Release);
            }
            Wakes::of(s, parent) // a wait of the parent's sleeps on its word too
        };
    }
    torch::on_process_exit();
    iokit::on_process_exit();
    ipc::task_destroy(task, pid);
    // SAFETY: lock guards self_ptr().task_gone.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        (*self_ptr()).task_gone = true;
    }
}

/// Host memory pressure as the guest's memorystatus level (kern.memorystatus_level,
/// memorystatus_get_level): XNU exposes available memory as a percentage of total memory
/// (0..100, falling as pressure rises; the base answered a constant 80). iOS sheds processes
/// itself when memory runs out, lowest priority first; ikernel has no memorystatus daemon,
/// and until now the first thing to die under Android pressure was the panel app whole
/// (LMK-killed, every guest process in it). So pid 1, from poll_children, watches the host's
/// MemAvailable and under pressure kills restartable guest processes: on-demand extensions
/// (widget and poster .appex processes, which launchd starts again when asked) below 12%,
/// and non-core system daemons below 6%. WebKit helpers follow other extensions
/// when the One UI reserve is at risk or pressure is severe. Core daemons (including iDroid's own installer and
/// DNS daemons), active camera capture, and foreground apps are never shed.
pub fn memorystatus_level() -> i32 {
    let t = table_ptr();
    if t.is_null() {
        80
    } else {
        // SAFETY: t lives in the shared arena.
        unsafe { (*t).mem_level.load(Ordering::SeqCst) }
    }
}

// Darwin NOTE_MEMORYSTATUS_PRESSURE_* flags. Warn before the 12% extension
// and 6% daemon thresholds. Require three points of recovery to avoid churn.
pub const PRESSURE_NORMAL: u32 = 1;
const PRESSURE_WARN: u32 = 2;
const PRESSURE_CRITICAL: u32 = 4;

pub(crate) fn next_pressure(previous: u32, pct: i32) -> u32 {
    if pct < 10 || (previous == PRESSURE_CRITICAL && pct < 13) {
        PRESSURE_CRITICAL
    } else if pct < 16 || (previous != PRESSURE_NORMAL && pct < 19) {
        PRESSURE_WARN
    } else {
        PRESSURE_NORMAL
    }
}

pub fn pressure_note() -> u32 {
    let t = table_ptr();
    if t.is_null() {
        return PRESSURE_NORMAL;
    }
    // SAFETY: the table lives in the shared arena.
    unsafe { (*t).pressure_note.load(Ordering::Acquire) }
}

fn protected_daemon(path: &[u8]) -> bool {
    const kProtectedPaths: [&[u8]; 4] = [
        b"/usr/libexec/idroid-installd",
        b"/usr/libexec/idroid-dns",
        b"/usr/libexec/cameracaptured",
        b"/usr/libexec/ikernel-gpsd",
    ];
    for &prot in &kProtectedPaths {
        if path == prot {
            return true;
        }
    }
    // Core system daemons matching fwprep's launchdCoreKeepLabels set, matched by
    // full executable basename rather than 16-byte truncated p.comm (which would
    // truncate containermanagerd, iconservicesagent, MobileFileIntegrity, etc.).
    let base = match path.iter().rposition(|&b| b == b'/') {
        Some(slash) => &path[slash + 1..],
        None => path,
    };
    const kCore: [&[u8]; 43] = [
        b"launchd",
        b"SpringBoard",
        b"backboardd",
        b"runningboardd",
        b"configd",
        b"logd",
        b"tccd",
        b"securityd",
        b"notifyd",
        b"distnoted",
        b"fseventsd",
        b"containermanagerd",
        b"cfprefsd",
        b"lsd",
        b"trustd",
        b"timed",
        b"powerd",
        b"powerexceptionsd",
        b"UserEventAgent",
        b"mDNSResponder",
        b"audiomxd",
        b"iconservicesagent",
        b"pkd",
        b"fontservicesd",
        b"keybagd",
        b"usermanagerd",
        b"MobileFileIntegrity",
        b"apfs_iosd",
        b"syslogd",
        b"bluetoothd",
        b"wifid",
        b"WirelessRadioManager",
        b"PerfPowerServices",
        b"seld",
        b"aonsensed",
        b"dhcp6d",
        b"sntpd",
        b"ClarityBoard",
        b"checkerboard",
        b"idroid-installd",
        b"idroid-dns",
        b"cameracaptured",
        b"ikernel-gpsd",
    ];
    for &k in &kCore {
        if base == k {
            return true;
        }
    }
    false
}

fn parse_meminfo_kb(line: &[u8], prefix: &[u8]) -> Option<c_long> {
    let rest = line.strip_prefix(prefix)?;
    let mut i = 0;
    while i < rest.len() && (rest[i] == b' ' || rest[i] == b'\t') {
        i += 1;
    }
    let start = i;
    while i < rest.len() && rest[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    let mut v: c_long = 0;
    for &b in &rest[start..i] {
        v = v.saturating_mul(10).saturating_add((b - b'0') as c_long);
    }
    Some(v)
}

fn steady_now_ns() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: plain clock_gettime into a local timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as i64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as i64)
}

#[derive(Clone, Copy)]
struct Victim {
    pid: i32,
    host: i32,
    tier: c_int,
    band: i16,
    slot: usize,
    path: [u8; 512],
}

/// RunningBoard sends both ordinary and assertion-driven priority changes.
/// Keep its latest band for the lifetime of this guest pid. It only orders
/// eligible victims, never grants protection from host memory pressure.
pub(crate) fn set_jetsam_priority(pid: i32, priority: i32) -> Sys {
    // XNU kern_memorystatus.h: idle-head precedes idle, -1 is the default.
    // The aging bands up to 20 are reserved and map to idle for normal callers.
    let band = match priority {
        -2 => -2,
        -1 => 180,
        0..=20 => 0,
        21..=210 => priority as i16,
        _ => return Sys::fail(d::EINVAL_),
    };
    let t = table_ptr();
    // SAFETY: the process lock protects credentials, the executable's entitlement
    // and the target slot. New children get fresh zeroed slots.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let caller = self_ptr();
        if (*caller).cred.euid != 0 && !(*caller).memorystatus_entitled {
            return Sys::fail(d::EPERM_);
        }
        let p = by_pid(t, pid);
        if p.is_null() || (*p).exited {
            return Sys::fail(d::ESRCH_);
        }
        if pid == 1 {
            return Sys::fail(d::EPERM_);
        }
        (*p).jetsam_band = band;
        (*p).jetsam_assigned = true;
    }
    Sys::ok(0)
}

fn reclaim_band(p: &Proc) -> i16 {
    if p.jetsam_assigned {
        return p.jetsam_band;
    }
    // Until the first priority update, use the task role already recorded
    // by setpriority(PRIO_DARWIN_ROLE) or task_policy_set.
    match p.task_role {
        1 => 100,       // foreground
        9 => 90,        // user-initiated
        2 | 5 | 8 => 0, // background, throttled, Darwin background
        _ => 30,
    }
}

fn order_victims(victims: &mut [Victim]) {
    // The pressure path must not allocate a sort buffer. Preserve the old
    // table order on ties and keep WebKit and daemon eligibility unchanged.
    victims.sort_unstable_by_key(|v| (v.tier, v.band, v.slot));
}

#[derive(Clone, Copy)]
struct ShedEntry {
    hash: u64,
    at_ns: i64,
    again: u8,
}

const kCooldownCap: usize = 512;
const kCooldownNs: i64 = 20_000_000_000;
static g_shed_last_ns: AtomicI64 = AtomicI64::new(0);
struct ShedHistory([ShedEntry; kCooldownCap]);
static SHED: std::sync::Mutex<ShedHistory> = std::sync::Mutex::new(ShedHistory::new());

impl ShedHistory {
    const fn new() -> Self {
        Self([ShedEntry { hash: 0, at_ns: 0, again: 0 }; kCooldownCap])
    }

    fn key(path: &[u8]) -> u64 {
        path.iter().fold(1469598103934665603u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(1099511628211)).max(1)
    }

    // The usual pass prefers paths which have stayed away. Under pressure
    // on the One UI reserve, retain a second chance at the old 20 s floor.
    // This preserves the whole existing relief budget before moving up a tier.
    fn pass(&self, hash: u64, now: i64, severe: bool, reserve: bool) -> Option<bool> {
        let Some(e) = self.0.iter().find(|e| e.hash == hash) else { return Some(false) };
        let elapsed = now.saturating_sub(e.at_ns);
        if elapsed < kCooldownNs {
            return None;
        }
        if severe || elapsed >= kCooldownNs << e.again {
            return Some(false);
        }
        reserve.then_some(true)
    }

    fn record(&mut self, hash: u64, now: i64) {
        let mut oldest = 0;
        for i in 0..self.0.len() {
            if self.0[i].hash == hash {
                let e = &mut self.0[i];
                let elapsed = now.saturating_sub(e.at_ns);
                let wait = kCooldownNs << e.again;
                if elapsed >= 2 * wait {
                    e.again = 0;
                } else if elapsed >= wait {
                    e.again = (e.again + 1).min(5);
                }
                e.at_ns = now;
                return;
            }
            if self.0[oldest].hash != 0 && (self.0[i].hash == 0 || self.0[i].at_ns < self.0[oldest].at_ns) {
                oldest = i;
            }
        }
        self.0[oldest] = ShedEntry { hash, at_ns: now, again: 0 };
    }
}

thread_local! {
    static t_victims: RefCell<Vec<Victim>> = const { RefCell::new(Vec::new()) };
}

// WebKit's WebContent, Network and GPU extensions can own a live page.
// Prefer restartable extensions, but keep these helpers eligible whenever
// available memory has fallen into the One UI return reserve (iDroid #1862).
fn pressure_tier(path: &[u8], severe: bool, reserve_at_risk: bool) -> Option<c_int> {
    pressure_tier_for(path, severe, reserve_at_risk, loader::is_macos())
}

fn pressure_tier_for(path: &[u8], severe: bool, reserve_at_risk: bool, mac: bool) -> Option<c_int> {
    if let Some(end) = find(path, b".appex/") {
        let name = path.rsplit(|b| *b == b'/').next()?;
        if matches!(name, b"com.apple.WebKit.WebContent" | b"com.apple.WebKit.Networking" | b"com.apple.WebKit.GPU") {
            return (severe || reserve_at_risk).then_some(1);
        }
        if !severe {
            let bundle = path[..end].rsplit(|&b| b == b'/').next()?;
            // On iOS, PhotosPosterProvider.appex serves interactive photo-wallpaper selection,
            // editing, and active custom photo wallpapers; spare it from early widget/poster jetsam
            // just like macOS wallpaper providers (iDroid #4292).
            let photos_poster =
                path.starts_with(b"/System/Library/ExtensionKit/Extensions/") && bundle == b"PhotosPosterProvider";
            if photos_poster {
                return reserve_at_risk.then_some(2);
            }
            if mac {
                let wallpaper = path.starts_with(b"/System/Library/ExtensionKit/Extensions/")
                    && matches!(bundle, b"Wallpaper" | b"WallpaperImageExtension" | b"WallpaperAerialsExtension");
                if wallpaper
                    || ![b"Widget".as_slice(), b"Poster", b"Wallpaper", b"Complication"]
                        .iter()
                        .any(|kind| find(bundle, kind).is_some())
                {
                    // Attached settings panes and wallpaper providers stay live
                    // except as a last resort to protect return or at severe pressure.
                    return reserve_at_risk.then_some(2);
                }
            }
        }
        return Some(0);
    }
    (severe
        && !protected_daemon(path)
        && find(path, b".app/").is_none()
        && (path.starts_with(b"/usr/libexec/") || path.starts_with(b"/System/Library/")))
    .then_some(1)
}

fn shed_under_pressure() {
    let now = steady_now_ns();
    // Claim this second's look only when actually taking it: poll_children runs on every
    // process event, and stamping the time on every call would push the next look out forever
    // exactly while events churn.
    let last = g_shed_last_ns.load(Ordering::SeqCst);
    if now - last < 1_000_000_000 {
        return;
    }
    if g_shed_last_ns.compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return;
    }

    let mut total_kb: c_long = 0;
    let mut avail_kb: c_long = -1;
    // SAFETY: standard fopen/fgets/fclose on /proc/meminfo with a local buffer.
    unsafe {
        let f = libc::fopen(c"/proc/meminfo".as_ptr(), c"r".as_ptr());
        if !f.is_null() {
            let mut line = [0u8; 128];
            while !libc::fgets(line.as_mut_ptr().cast(), line.len() as c_int, f).is_null() {
                let bytes = cbuf(&line).to_bytes();
                if let Some(v) = parse_meminfo_kb(bytes, b"MemTotal:") {
                    total_kb = v;
                    continue;
                }
                if let Some(v) = parse_meminfo_kb(bytes, b"MemAvailable:") {
                    avail_kb = v;
                    break;
                }
            }
            libc::fclose(f);
        }
    }
    if total_kb <= 0 || avail_kb < 0 {
        return;
    }
    let mut pct = avail_kb * 100 / total_kb;
    if pct < 0 {
        pct = 0;
    }
    if pct > 100 {
        pct = 100;
    }
    let t = table_ptr();
    // SAFETY: t is the live shared process table.
    unsafe { (*t).mem_level.store(pct as i32, Ordering::SeqCst) };
    let previous = pressure_note();
    let note = next_pressure(previous, pct as i32);
    if note != previous {
        // SAFETY: pid 1 publishes transitions to every process's watcher; the lock guards procs.
        unsafe {
            (*t).pressure_note.store(note, Ordering::Release);
            let _wakes = {
                let _h = shm::Hold::new(&(*t).lock);
                let mut slots = Slots::default();
                for k in (0..kMaxProcs).filter(|&k| (*t).procs[k].used) {
                    slots[k / 64] |= 1 << (k % 64);
                }
                Wakes::bump(slots)
            };
        }
    }
    if pct >= 12 {
        return;
    }
    let severe = pct < 6;
    let reserve_at_risk = (avail_kb as u64).saturating_mul(1024) <= vm::return_reserve();

    t_victims.with(|cell| {
        let mut victims = cell.borrow_mut();
        victims.clear();
        // SAFETY: t is the live shared process table; lock guards procs.
        unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            for k in 0..kMaxProcs {
                let p = addr_of!((*t).procs[k]);
                if !(*p).used || (*p).exited || (*p).host_pid <= 0 || (*p).pid == 1 {
                    continue;
                }
                let gp = cbuf(&(*p).path).to_bytes();
                let Some(tier) = pressure_tier(gp, severe, reserve_at_risk) else { continue };
                let mut v = Victim {
                    pid: (*p).pid,
                    host: (*p).host_pid,
                    tier,
                    band: reclaim_band(&*p),
                    slot: k,
                    path: [0; 512],
                };
                copy_cstr(&mut v.path, gp);
                victims.push(v);
            }
        }
        // One batch a tick. Keep a full 20 s history even at 16 kills/s.
        // A delayed scan can overlap the next second, so guard the table too.
        let budget = if severe { 16 } else { 8 };
        let mut killed = 0;
        order_victims(&mut victims);
        let mut history = SHED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (tier, fallback) in [(0, false), (0, true), (1, false), (1, true), (2, false), (2, true)] {
            if killed >= budget {
                break;
            }
            if fallback && (!reserve_at_risk || severe) {
                continue;
            }
            for v in victims.iter() {
                if killed >= budget {
                    break;
                }
                if v.tier != tier {
                    continue;
                }
                let key = ShedHistory::key(cbuf(&v.path).to_bytes());
                if history.pass(key, now, severe, reserve_at_risk) != Some(fallback) {
                    continue;
                }
                // The task can have gained foreground priority or exec'd a new
                // program since the snapshot. Recheck under the delivery lock.
                if send_kill_if(v.pid, Some(v.host), KillRequest::jetsam(), |p| {
                    reclaim_band(p) <= v.band
                        && cbuf(&p.path) == cbuf(&v.path)
                        && pressure_tier(cbuf(&p.path).to_bytes(), severe, reserve_at_risk) == Some(v.tier)
                })
                .is_err()
                {
                    continue;
                }
                killed += 1;
                history.record(key, now);
                // SAFETY: t is the live shared process table.
                let lvl = unsafe { (*t).mem_level.load(Ordering::SeqCst) };
                logf!(
                    "ikernel: jetsam: pid %d (%s, host %d) shed at memory level %d (available %ld of %ld kB)",
                    v.pid,
                    v.path.as_ptr(),
                    v.host,
                    lvl,
                    avail_kb,
                    total_kb
                );
            }
        }
    });
}

#[derive(Clone, Copy)]
struct Child {
    slot: usize,
    host: libc::pid_t,
    pid: i32,
}

thread_local! {
    static t_kids: RefCell<Vec<Child>> = const { RefCell::new(Vec::new()) };
}

/// A process that is killed (SIGKILL from another guest, from Android, a crash inside the
/// kernel) never gets to say so. Its parent finds out here: called from time to time in
/// every process that has children, it marks those that have died exited (EVFILT_PROC
/// then tells the guest, which reaps them) and ends their tasks. Returns whether this
/// process has children that run.
pub fn poll_children() -> bool {
    let t = table_ptr();
    let my_pid = self_pid();
    let running = t_kids.with(|cell| {
        let mut kids = cell.borrow_mut();
        kids.clear();
        // SAFETY: t is the live shared process table; lock guards procs.
        unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            for k in 0..kMaxProcs {
                let p = addr_of!((*t).procs[k]);
                if !(*p).used || (*p).exited || (*p).ppid != my_pid || (*p).host_pid <= 0 {
                    continue;
                }
                kids.push(Child { slot: k, host: (*p).host_pid, pid: (*p).pid });
            }
        }
        let mut running = false;
        for &kid in kids.iter() {
            // SAFETY: local zeroed siginfo_t passed to waitid(2).
            let (wait_ok, pid_seen, code, st) = unsafe {
                let mut si: libc::siginfo_t = core::mem::zeroed();
                // WNOWAIT: the guest's wait4 collects it.
                let r = libc::waitid(
                    libc::P_PID,
                    kid.host as libc::id_t,
                    &mut si,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                );
                (r == 0, si_pid(&si), si.si_code, si_status(&si))
            };
            if !wait_ok || pid_seen == 0 {
                running = true;
                continue;
            }
            // SAFETY: t is the live shared process table; lock guards procs[kid.slot].
            let (task, pid, path_copy, request, wakes) = unsafe {
                let _h = shm::Hold::new(&(*t).lock);
                let p = addr_of_mut!((*t).procs[kid.slot]);
                if !(*p).used || (*p).exited || (*p).pid != kid.pid || (*p).host_pid != kid.host {
                    continue;
                }
                let pid = (*p).pid;
                let path_copy = (*p).path;
                (*p).status = if code == CLD_EXITED { (st & 0xff) << 8 } else { linux_signal_to_darwin(st) & 0x7f };
                (*p).exited = true;
                (*self_ptr()).child_exited.store(1, Ordering::Release);
                (take_task(p), pid, path_copy, (*p).kill_request, Wakes::of(p, self_ptr()))
            };
            if code == libc::CLD_KILLED && st == libc::SIGKILL && request.sender != 0 {
                // The pressure path already logged the victim and available memory.
                if request.sender > 0 {
                    logf!(
                        "ikernel: pid %d (%s, host %d) SIGKILL requested by guest pid %d (%s) namespace %u code %#llx",
                        pid,
                        path_copy.as_ptr(),
                        kid.host,
                        request.sender,
                        request.comm.as_ptr(),
                        request.namespace,
                        request.code
                    );
                }
            } else {
                logf!(
                    "ikernel: pid %d (%s, host %d) ended without notice: %s %d",
                    pid,
                    path_copy.as_ptr(),
                    kid.host,
                    if code == CLD_EXITED { c"exit status".as_ptr() } else { c"host signal".as_ptr() },
                    st
                );
            }
            if task >= 0 {
                ipc::task_destroy(task, kid.pid);
            }
            torch::release_process(kid.host);
            drop(wakes);
        }
        running
    });
    if my_pid == 1 {
        shed_under_pressure();
    }
    running
}

// Return the same executable path that was checked, for process metadata and the loader.
/// `base`: the directory a relative path starts from, where it is not this process's.
fn exec_target(requested: &CStr, base: Option<&CStr>) -> Result<Target, c_int> {
    let effective_gpath = crate::gnss::gpsd_exec_override(requested).unwrap_or(requested);
    exec_target::find(effective_gpath, base, script_fallbacks())
}

/// Whether a script's `/bin/sh` may be the jailbreak's: read once, from the first process's root.
fn script_fallbacks() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        use std::os::unix::ffi::OsStrExt;
        let root = std::path::Path::new(std::ffi::OsStr::from_bytes(path::root().to_bytes()));
        crate::jailbreak::JailbreakGates::resolve_current(root).jailbreak_enabled
    })
}

/// The directory posix_spawn's CHDIR actions lead to, in the guest's terms: the child looks for a relative program
/// there. None without one, or an action's errno.
///
/// # Safety
/// `fa` is null or the guest's _posix_spawn_file_actions.
unsafe fn spawn_cwd(fa: u64) -> Result<Option<CString>, c_int> {
    let mut cwd: Option<CString> = None;
    if fa == 0 {
        return Ok(cwd);
    }
    // SAFETY: the caller's: a count at +4, then actions of 1040 bytes each from +8.
    let count = unsafe { ptr::read_unaligned((fa + 4) as *const c_int) }.clamp(0, 256) as usize;
    for i in 0..count {
        // SAFETY: as above; a CHDIR action (5) has its path at +8.
        let dir = unsafe {
            let act = (fa as *const u8).add(8 + i * 1040);
            if ptr::read_unaligned(act.cast::<c_int>()) != 5 {
                continue;
            }
            CStr::from_ptr(act.add(8).cast())
        };
        let (mut host, mut guest) = ([0u8; path::kMax], [0u8; path::kMax]);
        let e = path::resolve(dir, true, &mut host, Some(&mut guest), cwd.as_deref());
        if e != 0 {
            return Err(e);
        }
        // SAFETY: path::resolve terminated the host path; access reads it.
        if unsafe { libc::access(host.as_ptr().cast(), libc::X_OK) } != 0 {
            return Err(d::err(errno()));
        }
        cwd = Some(cbuf(&guest).to_owned());
    }
    Ok(cwd)
}

/// A script's arguments: the interpreter's line and the script's path, then the caller's after its first.
///
/// # Safety
/// `argv` is copy_strings's, and is the result's from here on.
unsafe fn script_argv(argv: *mut *mut c_char, target: &Target) -> *mut *mut c_char {
    if target.script_args.is_empty() {
        return argv;
    }
    // SAFETY: the caller's array of strings, which ends with a null.
    unsafe {
        let n = (0..).take_while(|&i| !(*argv.add(i)).is_null()).count();
        let first = target.script_args.len();
        let out = libc::calloc(first + n + 1, core::mem::size_of::<*mut c_char>()).cast::<*mut c_char>();
        for (i, word) in target.script_args.iter().enumerate() {
            *out.add(i) = libc::strdup(word.as_ptr());
        }
        if n > 0 {
            libc::free((*argv).cast());
            ptr::copy_nonoverlapping(argv.add(1), out.add(first), n - 1);
        }
        libc::free(argv.cast());
        out
    }
}

/// posix_spawn(pid_t* pid, const char* path, struct _posix_spawn_args_desc* adesc,
///             char** argv, char** envp)
pub fn posix_spawn(_c: &mut Ctx, a: &[u64]) -> Sys {
    // SAFETY: guest passed a NUL-terminated path string in a[1].
    let requested = unsafe { CStr::from_ptr(a[1] as *const c_char) };
    // SAFETY: a[2] is null or the guest's _posix_spawn_args_desc, with its file actions at +24.
    let cwd = match unsafe { spawn_cwd(if a[2] != 0 { *(a[2] as *const u64).add(3) } else { 0 }) } {
        Ok(cwd) => cwd,
        Err(e) => return Sys::fail(e),
    };
    let target = match exec_target(requested, cwd.as_deref()) {
        Ok(target) => target,
        Err(e) => return Sys::fail(e),
    };
    let effective_gpath = target.path.as_c_str();
    let gpath = effective_gpath.as_ptr();
    let mut flags: i16 = 0;
    let mut fa: u64 = 0;
    let mut pa: u64 = 0;
    let mut sigdefault: u32 = 0;
    let mut sigmask: u32 = 0;
    let mut spawn_pgroup: i32 = 0;
    let mut persona: [u32; 4] = [0; 4];
    let mut have_persona = false;
    let mut spawn_coal: [u64; 2] = [0; 2];
    let mut spawn_sandbox = false;
    let mut spawn_container = [0u8; crate::bsd_fs::K_DARWIN_PATH_MAX];
    if a[2] != 0 {
        // SAFETY: a[2] is the guest's _posix_spawn_args_desc pointer.
        unsafe {
            let desc = a[2] as *const u64;
            let attr = *desc.add(1);
            fa = *desc.add(3);
            pa = *desc.add(5);
            if *desc.add(8) >= 48 && *desc.add(9) != 0 && vm::range_in_guest(*desc.add(9), 48) {
                // _posix_spawn_coalition_info: two 24-byte entries (resource, jetsam), psci_id at +0.
                let ci = *desc.add(9) as *const u8;
                spawn_coal[0] = ptr::read_unaligned(ci.cast::<u64>());
                spawn_coal[1] = ptr::read_unaligned(ci.add(24).cast::<u64>());
            }
            if *desc.add(6) >= 8 && *desc.add(7) != 0 && !identity::mac() {
                // _posix_spawn_mac_policy_extensions: {alloc, count, {policy name[128], data, length}...}.
                // On macOS, Seatbelt profiles live as .sb files compiled in user space (secinitd /
                // libsandbox); skipping sandbox_spawnattrs_t lets secinitd + user containermanagerd
                // assign the user's container and apply App Sandbox after exec.
                // Data for the "Sandbox" policy is sandbox_spawnattrs_t: container length at +0x0c and
                // null-terminated container path at +0x50 (_sandbox_spawnattrs_setcontainer).
                let mx = *desc.add(7) as *const u8;
                let count = ptr::read_unaligned(mx.add(4).cast::<i32>());
                let mut i: i32 = 0;
                while i < count && 8 + (i as u64 + 1) * 144 <= *desc.add(6) {
                    let ent = mx.add(8 + (i as usize) * 144);
                    if libc::strncmp(ent.cast(), c"Sandbox".as_ptr(), 128) == 0 {
                        spawn_sandbox = true;
                        let sdata = ptr::read_unaligned(ent.add(128).cast::<u64>());
                        let slen = ptr::read_unaligned(ent.add(136).cast::<u64>());
                        if sdata != 0 && slen > 0x50 && vm::range_in_guest(sdata, 0x51) {
                            let clen = ptr::read_unaligned((sdata + 0x0c) as *const u32);
                            if clen > 0
                                && (clen as usize) < spawn_container.len()
                                && 0x50u64 + u64::from(clen) <= slen
                                && vm::range_in_guest(sdata + 0x50, u64::from(clen))
                            {
                                ptr::copy_nonoverlapping(
                                    (sdata + 0x50) as *const u8,
                                    spawn_container.as_mut_ptr(),
                                    clen as usize,
                                );
                                spawn_container[clen as usize] = 0;
                            } else {
                                let cp = (sdata + 0x50) as *const u8;
                                if *cp == b'/' {
                                    let maxn = (slen - 0x50).min(spawn_container.len() as u64);
                                    if vm::range_in_guest(sdata + 0x50, maxn) {
                                        let n = libc::strnlen(cp.cast(), maxn as usize);
                                        if n < spawn_container.len() {
                                            ptr::copy_nonoverlapping(cp, spawn_container.as_mut_ptr(), n);
                                            spawn_container[n] = 0;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    i += 1;
                }
            }
            if *desc.add(10) >= 16 && *desc.add(11) != 0 {
                // _posix_spawn_persona_info: id, flags, uid, gid, ...
                ptr::copy_nonoverlapping((*desc.add(11)) as *const u8, persona.as_mut_ptr().cast::<u8>(), 16);
                have_persona = true;
            }
            if attr != 0 {
                // Darwin _posix_spawnattr: psa_flags (+0), psa_sigdefault (+4), psa_sigmask (+8), psa_pgroup (+12).
                flags = ptr::read_unaligned(attr as *const i16);
                sigdefault = ptr::read_unaligned((attr + 4) as *const u32);
                sigmask = ptr::read_unaligned((attr + 8) as *const u32);
                spawn_pgroup = ptr::read_unaligned((attr + 12) as *const i32);
            }
        }
        if have_persona {
            ilog!(
                kLoad,
                "posix_spawn %s: persona id %u flags %#x uid %u gid %u",
                gpath,
                persona[0],
                persona[1],
                persona[2],
                persona[3]
            );
        }
    }
    let setexec = (flags & 0x40) != 0;
    let want_setpgroup = (flags & 0x02) != 0 && (flags & 0x400) == 0;
    let t = table_ptr();
    if want_setpgroup {
        if spawn_pgroup < 0 {
            return Sys::fail(d::EINVAL_);
        }
        if setexec {
            // XNU ends the process when SETEXEC cannot set the group (tests/abi/spawn_group.c).
            // Check before changing credentials, ports or files, and never enter the new image.
            if setpgid(0, spawn_pgroup).err != 0 {
                trap::guest_crashed(libc::SIGKILL);
            }
        } else if spawn_pgroup > 0 {
            let found = unsafe {
                let _h = shm::Hold::new(&(*t).lock);
                let s = self_ptr();
                let self_sid = if (*s).sid != 0 { (*s).sid } else { kProcessGroup };
                let mut found = false;
                for k in 0..kMaxProcs {
                    let p = addr_of!((*t).procs[k]);
                    let p_sid = if (*p).sid != 0 { (*p).sid } else { kProcessGroup };
                    if (*p).used && !(*p).exited && (*p).pgid == spawn_pgroup && p_sid == self_sid && (*p).host_pgid > 0
                    {
                        found = true;
                        break;
                    }
                }
                if !found {
                    let leader = by_pid(t, spawn_pgroup);
                    if !leader.is_null()
                        && !(*leader).exited
                        && (if (*leader).sid != 0 { (*leader).sid } else { kProcessGroup }) == self_sid
                        && (*leader).host_pid > 0
                    {
                        found = true;
                    }
                }
                found
            };
            if !found {
                return Sys::fail(d::EPERM_);
            }
        }
    }

    // SAFETY: a[3] and a[4] are guest argv/envp arrays.
    let argv = unsafe { script_argv(copy_strings(a[3], &[]), &target) };
    let mut added: [*const c_char; kGuestEnvCap] = [null(); kGuestEnvCap];
    let nadded = guest_env(effective_gpath, &mut added);
    let mut dylib_slots: [&'static [u8]; 2] = [b"", b""];
    let ndylibs = service_dylibs(effective_gpath, &mut dylib_slots);
    let inserts = &dylib_slots[..ndylibs];
    // SAFETY: a[4] is guest envp; added[..nadded] are valid C strings.
    let envp = unsafe { copy_env_strings(a[4], &added[..nadded], inserts) };
    if inserts == [kUltraIslandDylibPath.to_bytes()] && !g_ultra_island_logged.swap(true, Ordering::Relaxed) {
        // SAFETY: envp is the live array returned by copy_env_strings.
        let model = unsafe { find_env_value(envp, b"ONEIOS_ULTRA_MODEL=") };
        logf!(
            "ikernel: ultra-island: injecting %s into SpringBoard (ONEIOS_ULTRA_MODEL=%s)",
            kUltraIslandDylibPath.as_ptr(),
            model.unwrap_or(c"<unset>".as_ptr())
        );
    }
    if spawn_container[0] == 0 && !envp.is_null() {
        // Fallback when launchd/runningboardd passes the app's Data container via
        // CFFIXED_USER_HOME or HOME without sandbox_spawnattrs_setcontainer.
        let is_container_home = |v: &[u8]| {
            v.starts_with(b"/private/var/mobile/Containers/Data/")
                || v.starts_with(b"/var/mobile/Containers/Data/")
                || v.starts_with(b"/private/var/containers/Data/")
        };
        let mut found: Option<&[u8]> = None;
        // SAFETY: envp is a null-terminated array of strdup'd C strings.
        unsafe {
            let mut s = envp;
            while !(*s).is_null() {
                let bytes = CStr::from_ptr(*s).to_bytes();
                if let Some(rest) = bytes.strip_prefix(b"CFFIXED_USER_HOME=") {
                    if is_container_home(rest) {
                        found = Some(rest);
                        break;
                    }
                }
                if found.is_none() {
                    if let Some(rest) = bytes.strip_prefix(b"HOME=") {
                        if is_container_home(rest) {
                            found = Some(rest);
                        }
                    }
                }
                s = s.add(1);
            }
        }
        if let Some(f) = found.filter(|f| f.len() < spawn_container.len()) {
            copy_cstr(&mut spawn_container, f);
        }
    }

    let pid: i32;
    let slot: c_int; // the child's task
    let pslot: usize; // its process table slot
    if setexec {
        // SAFETY: t is the live shared process table; self_ptr() is this process's slot.
        unsafe {
            let s = self_ptr();
            pid = (*s).pid;
            slot = (*s).task;
            pslot = g_self.load(Ordering::Relaxed) as usize;
            if have_persona {
                let _h = shm::Hold::new(&(*t).lock);
                adopt_persona(s, &persona);
            }
            if spawn_coal[0] != 0 {
                (*s).coalition_id[0] = spawn_coal[0];
            }
            if spawn_coal[1] != 0 {
                (*s).coalition_id[1] = spawn_coal[1];
            }
            if spawn_sandbox {
                (*s).sandboxed.store(true, Ordering::Release);
            }
            if spawn_container[0] != 0 {
                let _h = shm::Hold::new(&(*t).lock);
                copy_cstr(&mut (*s).container, cbuf(&spawn_container).to_bytes());
            }
        }
    } else {
        if guest_sigchld_autoreap() {
            reap_auto_reaped_children();
        }
        // SAFETY: t is the live shared process table; lock guards slot allocation.
        let (alloc, _wakes) = unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            let mut found_slot: Option<usize> = None;
            for k in 0..kMaxProcs {
                if !(*t).procs[k].used {
                    found_slot = Some(k);
                    break;
                }
            }
            let Some(ps) = found_slot else {
                return {
                    free_strings(argv);
                    free_strings(envp);
                    Sys::fail(d::EAGAIN_)
                };
            };
            let new_pid = (*t).next_pid;
            (*t).next_pid += 1;
            let s = self_ptr();
            let new_slot = ipc::task_create_for_spawn(new_pid, (*s).task);
            if new_slot < 0 {
                free_strings(argv);
                free_strings(envp);
                return Sys::fail(d::EAGAIN_);
            }
            let p = addr_of_mut!((*t).procs[ps]);
            ptr::write_bytes(p, 0, 1);
            (*p).used = true;
            (*p).pid = new_pid;
            (*p).started_us = start_time_us();
            (*p).ppid = (*s).pid;
            (*p).pgid = if (*s).pgid != 0 { (*s).pgid } else { kProcessGroup };
            (*p).sid = if (*s).sid != 0 { (*s).sid } else { kProcessGroup };
            (*p).host_pgid = (*s).host_pgid;
            (*p).cred = (*s).cred;
            (*p).persona = (*s).persona;
            (*p).asid = if (*s).asid != 0 { (*s).asid } else { 100000 };
            (*p).coalition_id[0] = if spawn_coal[0] != 0 {
                spawn_coal[0]
            } else if (*s).coalition_id[0] != 0 {
                (*s).coalition_id[0]
            } else {
                1
            };
            (*p).coalition_id[1] = if spawn_coal[1] != 0 {
                spawn_coal[1]
            } else if (*s).coalition_id[1] != 0 {
                (*s).coalition_id[1]
            } else {
                2
            };
            (*p).sandboxed.store((*s).sandboxed.load(Ordering::Acquire) || spawn_sandbox, Ordering::Release);
            if spawn_container[0] != 0 {
                copy_cstr(&mut (*p).container, cbuf(&spawn_container).to_bytes());
            } else {
                (*p).container = (*s).container;
            }
            if have_persona {
                adopt_persona(p, &persona);
            }
            reset_watch_slot(t, ps);
            (*s).forks = (*s).forks.wrapping_add(1);
            let wakes = Wakes::of(s, null());
            (*p).task = new_slot;
            (*p).suspend_count.store(if (flags & 0x80) != 0 { 1 } else { 0 }, Ordering::Relaxed); // POSIX_SPAWN_START_SUSPENDED
            copy_cstr(&mut (*p).path, effective_gpath.to_bytes());
            set_comm(p, effective_gpath);
            ((new_pid, new_slot, ps), wakes)
        };
        pid = alloc.0;
        slot = alloc.1;
        pslot = alloc.2;
    }

    // Port actions: special ports for the child (TASK_BOOTSTRAP_PORT, ...).
    if pa != 0 {
        // SAFETY: pa points to guest _posix_spawn_port_actions.
        let count = unsafe { ptr::read_unaligned((pa + 4) as *const c_int) };
        let limit = count.clamp(0, 4096) as usize; // a job with many services has hundreds (watch ports)
        for i in 0..limit {
            // SAFETY: each port action is 24 bytes starting at pa + 8.
            let (ty, port, which) = unsafe {
                let act = (pa as *const u8).add(8 + i * 24);
                (
                    ptr::read_unaligned(act.cast::<c_int>()),
                    ptr::read_unaligned(act.add(8).cast::<u32>()),
                    ptr::read_unaligned(act.add(20).cast::<c_int>()),
                )
            };
            ilog!(kLoad, "posix_spawn %s: port action type %d port %#x which %d", gpath, ty, port, which);
            if ty == 0 {
                ipc::special_port_set(slot, which, port); // PSPA_SPECIAL
            } else if ty == 2 {
                // PSPA_AU_SESSION
                let mut asid_val: u64 = 0;
                if ipc::kobject_of(port, Some(&mut asid_val)) == mig::Kobj::kAuditSession && asid_val != 0 {
                    // SAFETY: lock guards procs[pslot].asid.
                    unsafe {
                        let _h = shm::Hold::new(&(*t).lock);
                        (*t).procs[pslot].asid = asid_val as i32;
                    }
                }
            } else if ty == 4 {
                ipc::registered_set(slot, which, port); // PSPA_REGISTERED_PORTS
            } else {
                ilog!(kMissing, "posix_spawn port action type %d", ty);
            }
        }
    }

    let finish = |result: Sys| {
        // SAFETY: argv and envp were allocated by copy_strings.
        unsafe {
            free_strings(argv);
            free_strings(envp);
        }
        result
    };

    let host = if setexec { 0 } else { fork_guest() };
    if host < 0 {
        let e = errno();
        discard_child(pslot, slot, pid, 0);
        return finish(Sys::fail(d::err(e)));
    }
    if host > 0 {
        publish_host_pid(pslot, pid, host);
        if want_setpgroup {
            let pr = setpgid(pid, spawn_pgroup);
            if pr.err != 0 {
                let want_pgid = if spawn_pgroup != 0 { spawn_pgroup } else { pid };
                if pgid_of(pid) != want_pgid {
                    // SAFETY: plain kill and waitpid on our freshly forked child.
                    unsafe {
                        libc::kill(host, libc::SIGKILL);
                        let mut st: c_int = 0;
                        while libc::waitpid(host, &mut st, 0) < 0 && errno() == libc::EINTR {}
                    }
                    discard_child(pslot, slot, pid, host);
                    return finish(pr);
                }
            }
        }
        if a[0] != 0 {
            // SAFETY: guest pid_t* out pointer.
            unsafe { ptr::write_unaligned(a[0] as *mut i32, pid) };
        }
        ilog!(kTrap, "  posix_spawn %s -> pid %d (host %d, task %d)", gpath, pid, host, slot);
        return finish(Sys::ok(0));
    }

    // Child (or exec in place).
    if !setexec {
        g_self.store(pslot as i32, Ordering::Relaxed);
        // SAFETY: lock guards procs[pslot].host_pid.
        unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            (*t).procs[pslot].host_pid = libc::getpid();
        }
        ipc::become_task(slot);
        threads::reset_after_fork();
        kevent::reset_after_fork();
        gpu::reset_after_fork();
        iosurface::reset_after_fork();
        iokit::reset_after_fork();
        trap::reset_sync_after_fork();
        guest_signals_on_fork(current_thread());
        trap::necp_reset(trap::NecpReset::Spawn);
    }

    if setexec {
        // Other threads of the old image end with it, before the file actions change what they use.
        stay_if_ending();
        threads::kill_others();
        crate::bsd_aio::exec();
        trap::reset_sync_after_fork();
        gpu::reset_after_fork();
    }
    gpu::release_spawn_surface_ram();
    // File actions.
    let mut keep = [false; 1025];
    if fa != 0 {
        // SAFETY: fa points to guest _posix_spawn_file_actions.
        let count = unsafe { ptr::read_unaligned((fa + 4) as *const c_int) };
        let limit = count.clamp(0, 256) as usize;
        for i in 0..limit {
            // SAFETY: each file action is 1040 bytes starting at fa + 8.
            let act = unsafe { (fa as *const u8).add(8 + i * 1040) };
            let (ty, fd) =
                unsafe { (ptr::read_unaligned(act.cast::<c_int>()), ptr::read_unaligned(act.add(4).cast::<c_int>())) };
            if ty == 2 {
                // SAFETY: DUP2 action stores newfd at +8.
                let nfd = unsafe { ptr::read_unaligned(act.add(8).cast::<c_int>()) };
                if (0..1024).contains(&nfd) {
                    keep[nfd as usize] = true;
                }
            } else if (0..1024).contains(&fd) && ty != 1 {
                keep[fd as usize] = true;
            }
            // POSIX_SPAWN_SETEXEC still has the old image's kevent state here (reset_after_exec below): the
            // descriptor an action closes or replaces is no longer the socket it held back.
            if ty == 1 {
                if setexec {
                    kevent::socket_gone(fd);
                }
                trap::net_fd_closed(fd);
            }
            match ty {
                0 => {
                    // OPEN
                    // SAFETY: OPEN action has oflag (+8), mode (+12), path (+14).
                    let (oflag, mode, fpath) = unsafe {
                        (
                            ptr::read_unaligned(act.add(8).cast::<c_int>()),
                            ptr::read_unaligned(act.add(12).cast::<u16>()),
                            CStr::from_ptr(act.add(14).cast()),
                        )
                    };
                    let mut hp = [0u8; path::kMax];
                    if path::resolve(fpath, (oflag & d::O_NOFOLLOW_) == 0, &mut hp, None, None) == 0 {
                        // SAFETY: hp is NUL-terminated by path::resolve.
                        unsafe {
                            let nfd = libc::open(hp.as_ptr().cast(), d::open_flags_to_linux(oflag), mode as c_uint);
                            if nfd >= 0 && nfd != fd {
                                if libc::dup2(nfd, fd) >= 0 {
                                    if setexec {
                                        kevent::socket_gone(fd);
                                    }
                                    trap::net_fd_closed(fd);
                                }
                                libc::close(nfd);
                            }
                        }
                    }
                }
                1 => {
                    // CLOSE
                    // SAFETY: plain close(2).
                    unsafe { libc::close(fd) };
                }
                2 => {
                    // DUP2
                    // SAFETY: DUP2 action stores newfd at +8.
                    unsafe {
                        let nfd = ptr::read_unaligned(act.add(8).cast::<c_int>());
                        if libc::dup2(fd, nfd) >= 0 && fd != nfd {
                            if setexec {
                                kevent::socket_duplicated(fd, nfd);
                            }
                            trap::net_fd_closed(nfd);
                            trap::necp_duplicated(fd, nfd, false);
                        }
                    }
                }
                3 => {
                    // INHERIT
                    // SAFETY: plain fcntl(2).
                    unsafe {
                        let fl = libc::fcntl(fd, libc::F_GETFD);
                        if fl >= 0 {
                            libc::fcntl(fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
                        }
                    }
                }
                5 => {
                    // CHDIR
                    // SAFETY: CHDIR action stores path at +8.
                    let dir = unsafe { CStr::from_ptr(act.add(8).cast()) };
                    path::chdir(dir);
                }
                _ => {
                    ilog!(kMissing, "posix_spawn file action %d", ty);
                }
            }
        }
    }
    if (flags & 0x4000) != 0 {
        // CLOEXEC_DEFAULT: descriptors no action named are closed
        for fd in 0..1024 as c_int {
            if !keep[fd as usize] && fd != kLogFd {
                if setexec {
                    kevent::socket_gone(fd);
                }
                trap::net_fd_closed(fd);
                // SAFETY: plain close(2).
                unsafe { libc::close(fd) };
            }
        }
    }
    if (flags & 0x400) != 0 {
        let _ = setsid(); // POSIX_SPAWN_SETSID
    } else if want_setpgroup && !setexec {
        let _ = setpgid(0, spawn_pgroup); // also set by the parent
    }
    if (flags & 0x04) != 0 {
        // POSIX_SPAWN_SETSIGDEF: reset specified signals to SIG_DFL
        guest_signals_reset_default(sigdefault);
    }
    if (flags & 0x08) != 0 {
        // POSIX_SPAWN_SETSIGMASK: apply signal mask
        guest_signals_set_mask(current_thread(), sigmask);
    }
    if setexec {
        kevent::reset_after_exec();
    }
    crate::bsd::exec_pipes::close_marked();
    trap::necp_reset(trap::NecpReset::Exec);
    enter_image(effective_gpath, argv.cast(), envp.cast(), setexec);
}

/// A child's host process is there: this process's watcher looks after it from now on, which it does not while it has
/// no child, and sleeps then until it is told.
fn publish_host_pid(pslot: usize, pid: i32, host: libc::pid_t) {
    let t = table_ptr();
    // SAFETY: lock guards procs[pslot].host_pid.
    let _wakes = unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = addr_of_mut!((*t).procs[pslot]);
        ((*p).used && (*p).pid == pid).then(|| {
            (*p).host_pid = host;
            Wakes::of(p, self_ptr())
        })
    };
    kevent::watch_processes();
}

/// fork(): the child is a copy of this process (the host's fork) with only the calling
/// thread, as a new task with an empty port space that inherits the special ports.
/// Returns the child's pid and 0 to the parent, and (anything, 1) to the child.
pub fn fork() -> Sys {
    if guest_sigchld_autoreap() {
        reap_auto_reaped_children();
    }
    let t = table_ptr();
    let (pid, slot, pslot, wakes) = unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let mut found_slot: Option<usize> = None;
        for k in 0..kMaxProcs {
            if !(*t).procs[k].used {
                found_slot = Some(k);
                break;
            }
        }
        let Some(ps) = found_slot else {
            return Sys::fail(d::EAGAIN_);
        };
        let pid = (*t).next_pid;
        (*t).next_pid += 1;
        let s = self_ptr();
        let slot = ipc::task_create_for_spawn(pid, (*s).task);
        if slot < 0 {
            return Sys::fail(d::EAGAIN_);
        }
        let p = addr_of_mut!((*t).procs[ps]);
        ptr::write_bytes(p, 0, 1);
        (*p).used = true;
        (*p).pid = pid;
        (*p).ppid = (*s).pid;
        (*p).started_us = start_time_us();
        (*p).pgid = if (*s).pgid != 0 { (*s).pgid } else { kProcessGroup };
        (*p).sid = if (*s).sid != 0 { (*s).sid } else { kProcessGroup };
        (*p).host_pgid = (*s).host_pgid;
        (*p).cred = (*s).cred;
        (*p).persona = (*s).persona;
        (*p).asid = if (*s).asid != 0 { (*s).asid } else { 100000 };
        (*p).coalition_id = (*s).coalition_id;
        (*p).task_role = (*s).task_role;
        (*p).task_suppression = (*s).task_suppression;
        (*p).sandboxed.store((*s).sandboxed.load(Ordering::Acquire), Ordering::Release);
        (*p).sandbox_bypass.store((*s).sandbox_bypass.load(Ordering::Acquire), Ordering::Release);
        (*p).container = (*s).container;
        (*p).task = slot;
        copy_cstr(&mut (*p).path, cbuf(&(*s).path).to_bytes());
        (*p).args = (*s).args;
        (*p).comm = (*s).comm;
        (*p).uuid = (*s).uuid;
        (*p).memorystatus_entitled = (*s).memorystatus_entitled;
        reset_watch_slot(t, ps);
        (*s).forks = (*s).forks.wrapping_add(1);
        (pid, slot, ps, Wakes::of(s, null()))
    };
    drop(wakes);
    let surfaces = iosurface::inherit_for_fork(slot);
    let host = fork_guest();
    drop(surfaces);
    if host < 0 {
        let e = errno();
        discard_child(pslot, slot, pid, 0);
        return Sys::fail(d::err(e));
    }
    if host > 0 {
        publish_host_pid(pslot, pid, host);
        ilog!(kTrap, "  fork -> pid %d (host %d, task %d)", pid, host, slot);
        return Sys::ok2(pid as u64, 0);
    }
    g_self.store(pslot as i32, Ordering::Relaxed);
    // SAFETY: lock guards procs[pslot].host_pid.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        (*t).procs[pslot].host_pid = libc::getpid();
    }
    ipc::become_task(slot);
    threads::reset_after_fork();
    kevent::reset_after_fork();
    gpu::reset_after_fork();
    iosurface::reset_after_fork();
    iokit::reset_after_fork();
    trap::reset_sync_after_fork();
    let th = current_thread();
    if !th.is_null() {
        guest_signals_on_fork(th);
        let thread_port = ipc::ThreadPort::create();
        // SAFETY: th is this thread's live ThreadHost block.
        unsafe {
            (*th).host_tid = libc::gettid();
            (*th).set_thread_port(thread_port);
            (*th).reply_port = 0;
        }
        threads::reset_own_state();
    }
    trap::necp_reset(trap::NecpReset::Fork);
    Sys::ok2(pid as u64, 1)
}

/// execve(path, argv, envp)
pub fn execve(_c: &mut Ctx, a: &[u64]) -> Sys {
    // SAFETY: guest passed a NUL-terminated path string in a[0].
    let requested = unsafe { CStr::from_ptr(a[0] as *const c_char) };
    let target = match exec_target(requested, None) {
        Ok(target) => target,
        Err(e) => return Sys::fail(e),
    };
    let effective_gpath = target.path.as_c_str();
    let mut path_copy = [0u8; 1024];
    copy_cstr(&mut path_copy, effective_gpath.to_bytes());
    // SAFETY: a[1] and a[2] are guest argv/envp arrays.
    let argv = unsafe { script_argv(copy_strings(a[1], &[]), &target) };
    let mut added: [*const c_char; kGuestEnvCap] = [null(); kGuestEnvCap];
    let nadded = guest_env(effective_gpath, &mut added);
    let mut dylib_slots: [&'static [u8]; 2] = [b"", b""];
    let ndylibs = service_dylibs(effective_gpath, &mut dylib_slots);
    let inserts = &dylib_slots[..ndylibs];
    // SAFETY: a[2] is guest envp; added[..nadded] are valid C strings.
    let envp = unsafe { copy_env_strings(a[2], &added[..nadded], inserts) };
    if inserts == [kUltraIslandDylibPath.to_bytes()] && !g_ultra_island_logged.swap(true, Ordering::Relaxed) {
        // SAFETY: envp is the live array returned by copy_env_strings.
        let model = unsafe { find_env_value(envp, b"ONEIOS_ULTRA_MODEL=") };
        logf!(
            "ikernel: ultra-island: injecting %s into SpringBoard (ONEIOS_ULTRA_MODEL=%s)",
            kUltraIslandDylibPath.as_ptr(),
            model.unwrap_or(c"<unset>".as_ptr())
        );
    }
    // Other threads of the old image end with it (exec keeps only the calling thread).
    stay_if_ending();
    threads::kill_others();
    crate::bsd_aio::exec();
    kevent::reset_after_exec();
    iokit::on_process_exit();
    gpu::reset_after_fork();
    iosurface::reset_after_fork();
    iokit::reset_after_fork();
    trap::reset_sync_after_fork();
    crate::bsd::exec_pipes::close_marked();
    trap::necp_reset(trap::NecpReset::Exec);
    enter_image(cbuf(&path_copy), argv.cast(), envp.cast(), true);
}

// The identity the calling thread has assumed (settid), if any: that of the process whose
// pid is t_assumed_by. A fork's child (another pid) acts as its process again: XNU takes
// the child's credentials from the process, not from the forking thread.
thread_local! {
    static t_assumed_by: Cell<i32> = const { Cell::new(0) }; // 0: none
    static t_cred: UnsafeCell<Cred> = const { UnsafeCell::new(Cred::of(0, 0)) };
}

fn assumed() -> bool {
    let by = t_assumed_by.with(|c| c.get());
    by != 0 && by == self_pid()
}

/// The calling thread's: the process's, unless the thread has assumed another identity
/// (settid, pthread_setugid_np), which then is what it acts as. (C++ returns Cred&.)
pub fn cred() -> *mut Cred {
    if assumed() {
        t_cred.with(|c| c.get())
    } else {
        // SAFETY: self_ptr() is this process's live Proc slot.
        unsafe { addr_of_mut!((*self_ptr()).cred) }
    }
}

/// The calling thread's credential, read whole: no other thread's change is in it by half.
pub fn cred_copy() -> Cred {
    // SAFETY: the table is live, and its lock guards this process's credential.
    unsafe {
        let _h = shm::Hold::new(&(*table_ptr()).lock);
        *cred()
    }
}

/// setgroups and initgroups: root's list replaces the groups, each kept once. Under the process lock, which fork
/// and spawn copy credentials under, so a child gets the old list or the new one whole. Returns a Darwin errno.
pub fn set_groups(gids: &[u32]) -> c_int {
    let mut groups = [0; kMaxGroups];
    let mut n = 0;
    for &gid in gids {
        if n < kMaxGroups && !groups[..n].contains(&gid) {
            groups[n] = gid;
            n += 1;
        }
    }
    // SAFETY: as cred_copy.
    unsafe {
        let _h = shm::Hold::new(&(*table_ptr()).lock);
        let cr = cred();
        if (*cr).euid != 0 {
            return d::EPERM_;
        }
        (*cr).groups = groups;
        (*cr).ngroups = n as u32;
    }
    0
}

/// Decide and commit a set-ID call under the process lock. One that changes the credential taints the process until
/// its next exec (XNU's kauth_cred_proc_update with PROC_SETTOKEN_SETUGID). Returns what `change` answered, and the
/// credential after it.
pub fn change_ids(change: impl FnOnce(&mut Cred) -> bool) -> (bool, Cred) {
    // SAFETY: as cred_copy.
    unsafe {
        let _h = shm::Hold::new(&(*table_ptr()).lock);
        let cr = &mut *cred();
        let before = *cr;
        let allowed = change(cr);
        cr.sugid |= *cr != before;
        (allowed, *cr)
    }
}

/// Whether the calling thread acts as an identity it assumed (settid), not as its process.
pub fn assumed_identity() -> bool {
    assumed()
}

/// settid: the calling thread takes uid/gid as its identity, or goes back to the
/// process's when uid is kAuthIdNone. Returns 0 or a Darwin errno.
pub fn assume_identity(uid: u32, gid: u32) -> c_int {
    // SAFETY: self_ptr() is this process's live Proc slot.
    let (euid, sugid) = unsafe { ((*self_ptr()).cred.euid, (*self_ptr()).cred.sugid) };
    if euid != 0 {
        return d::EPERM_;
    }
    if uid == kAuthIdNone {
        if !assumed() {
            return d::EPERM_;
        }
        t_assumed_by.with(|c| c.set(0));
        return 0;
    }
    if assumed() {
        return d::EPERM_;
    }
    t_cred.with(|c| {
        // SAFETY: thread-local cell, accessed only by the current thread.
        unsafe {
            *c.get() = Cred { sugid, ..Cred::of(uid, gid) };
        }
    });
    t_assumed_by.with(|c| c.set(self_pid()));
    0
}

/// Whether a sandbox profile has been applied to a process (at spawn, or by itself).
pub fn set_sandboxed() {
    // SAFETY: self_ptr() is this process's live Proc slot.
    unsafe { (*self_ptr()).sandboxed.store(true, Ordering::Release) };
}

pub fn self_sandboxed() -> bool {
    // SAFETY: the current slot is live from process initialization until exit.
    !table_ptr().is_null() && unsafe { (*self_ptr()).sandboxed.load(Ordering::Acquire) }
}

pub fn sandboxed(pid: i32) -> bool {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        !p.is_null() && (*p).sandboxed.load(Ordering::Acquire)
    }
}

/// The sandbox data container path of a process (empty if uncontainerized).
pub fn set_container(pid: i32, path_in: &CStr) -> bool {
    if path_in.to_bytes().len() >= crate::bsd_fs::K_DARWIN_PATH_MAX {
        return false;
    }
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = if pid != 0 { pid } else { (*self_ptr()).pid };
        let p = by_pid(t, target);
        if p.is_null() {
            return false;
        }
        let b = path_in.to_bytes();
        if !b.is_empty() {
            copy_cstr(&mut (*p).container, b);
        } else {
            (*p).container[0] = 0;
        }
        true
    }
}

pub fn set_sandbox_bypass(bypass: bool) {
    let t = table_ptr();
    if !t.is_null() {
        // SAFETY: self_ptr() is this process's live Proc slot.
        unsafe { (*self_ptr()).sandbox_bypass.store(bypass, Ordering::Release) };
    }
}

pub fn sandbox_bypass_of_pid(pid: i32) -> bool {
    let t = table_ptr();
    if t.is_null() {
        return false;
    }
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = if pid != 0 { pid } else { (*self_ptr()).pid };
        let p = by_pid(t, target);
        !p.is_null() && (*p).sandbox_bypass.load(Ordering::Acquire)
    }
}

pub fn coalition_ids_of_pid(pid: i32) -> Option<[u64; 2]> {
    let t = table_ptr();
    if t.is_null() {
        return None;
    }
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = if pid != 0 { pid } else { (*self_ptr()).pid };
        let p = by_pid(t, target);
        if p.is_null() || (*p).exited {
            None
        } else {
            Some((*p).coalition_id)
        }
    }
}

/// A targeted sandbox container extension takes effect only when the recipient consumes it.
pub fn issue_container(pid: i32, path_in: &CStr) {
    let b = path_in.to_bytes();
    if pid <= 0 || b.first().copied() != Some(b'/') || b.len() >= crate::bsd_fs::K_DARWIN_PATH_MAX {
        return;
    }
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if !p.is_null() {
            copy_cstr(&mut (*p).pending_container, b);
        }
    }
}

/// Only a matching pending offer may become a new container. Return true
/// for a consumed foreign offer that needs a separate, releasable handle.
pub fn consume_container(path_in: &CStr) -> bool {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = self_ptr();
        if (*p).pending_container[0] == 0 || cbuf(&(*p).pending_container) != path_in {
            return false;
        }
        (*p).pending_container[0] = 0;
        if (*p).container[0] == 0 {
            copy_cstr(&mut (*p).container, path_in.to_bytes());
        }
        cbuf(&(*p).container) != path_in
    }
}

/// out.len() is the C++ cap.
pub fn container_of_pid(pid: i32, out: &mut [u8]) -> bool {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = if pid != 0 { pid } else { (*self_ptr()).pid };
        let p = by_pid(t, target);
        if p.is_null() || (*p).container[0] == 0 {
            return false;
        }
        copy_cstr(out, cbuf(&(*p).container).to_bytes());
        true
    }
}

pub fn persona_of_pid(pid: i32) -> u32 {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    let persona = unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if p.is_null() {
            return kNoPersona;
        }
        (*p).persona
    };
    if persona == kNoPersona && identity::watch() {
        return kSystemPersona;
    }
    persona
}

/// The audit session id (au_asid_t) of this process or another (default 100000).
pub fn asid() -> i32 {
    // SAFETY: self_ptr() is this process's live Proc slot.
    let v = unsafe { (*self_ptr()).asid };
    if v != 0 {
        v
    } else {
        100000
    }
}

pub fn set_asid(id: i32) {
    let t = table_ptr();
    // SAFETY: lock guards self_ptr().asid.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        (*self_ptr()).asid = if id != 0 { id } else { 100000 };
    }
}

pub fn asid_of_pid(pid: i32) -> i32 {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if !p.is_null() && (*p).asid != 0 {
            (*p).asid
        } else {
            100000
        }
    }
}

/// Another process's credentials (false: no such process).
pub fn cred_of_pid(pid: i32, out: &mut Cred) -> bool {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if p.is_null() {
            return false;
        }
        *out = (*p).cred;
        true
    }
}

/// The host pids of the guest processes that run (up to out.len()). Returns how many.
pub fn host_pids(out: &mut [i32]) -> c_int {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let mut n = 0usize;
        for k in 0..kMaxProcs {
            let p = addr_of!((*t).procs[k]);
            if (*p).used && !(*p).exited && (*p).host_pid > 0 && n < out.len() {
                out[n] = (*p).host_pid;
                n += 1;
            }
        }
        n as c_int
    }
}

/// -1: no such process.
pub fn host_pid_of(pid: i32) -> i32 {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if !p.is_null() {
            (*p).host_pid
        } else {
            -1
        }
    }
}

pub fn setsid() -> Sys {
    let t = table_ptr();
    // SAFETY: plain setsid(2).
    let r = unsafe { libc::setsid() };
    if r < 0 {
        // Allow best-effort fallback only when the first guest process (pid 1) inherited host
        // process-group leadership from its launcher; real forked children get POSIX EPERM if
        // already a process group leader.
        // SAFETY: lock guards self_ptr().
        return unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            let s = self_ptr();
            if (*s).pid != 1 && (*s).pgid == (*s).pid {
                return Sys::fail(d::EPERM_);
            }
            (*s).sid = (*s).pid;
            (*s).pgid = (*s).pid;
            (*s).host_pgid = libc::getpgrp();
            Sys::ok((*s).pid as u64)
        };
    }
    // SAFETY: lock guards self_ptr().
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let s = self_ptr();
        (*s).sid = (*s).pid;
        (*s).pgid = (*s).pid;
        (*s).host_pgid = r;
        Sys::ok((*s).pid as u64)
    }
}

pub fn getsid(gpid: i32) -> Sys {
    if gpid < 0 {
        return Sys::fail(d::EINVAL_);
    }
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = if gpid != 0 { gpid } else { (*self_ptr()).pid };
        let p = by_pid(t, target);
        if p.is_null() || (*p).exited {
            return Sys::fail(d::ESRCH_);
        }
        let sid = if (*p).sid != 0 { (*p).sid } else { kProcessGroup };
        Sys::ok(sid as u64)
    }
}

pub fn setpgid(gpid: i32, gpgid: i32) -> Sys {
    if gpid < 0 || gpgid < 0 {
        return Sys::fail(d::EINVAL_);
    }
    let t = table_ptr();
    let target_gpid = if gpid != 0 { gpid } else { self_pid() };
    let target_gpgid = if gpgid != 0 { gpgid } else { target_gpid };
    let (target_hpid, target_hpgid) = unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = by_pid(t, target_gpid);
        if target.is_null() || (*target).exited {
            return Sys::fail(d::ESRCH_);
        }
        // The first guest process can lead a session without leading its host's.
        if (*target).sid == (*target).pid {
            return Sys::fail(d::EPERM_);
        }
        let thpid = (*target).host_pid;
        let mut thpgid: libc::pid_t = -1;
        if target_gpgid == target_gpid {
            thpgid = (*target).host_pid;
        } else {
            for k in 0..kMaxProcs {
                let p = addr_of!((*t).procs[k]);
                if (*p).used
                    && !(*p).exited
                    && (*p).pgid == target_gpgid
                    && (*p).sid == (*target).sid
                    && (*p).host_pgid > 0
                {
                    thpgid = (*p).host_pgid;
                    break;
                }
            }
            if thpgid <= 0 {
                let leader = by_pid(t, target_gpgid);
                if !leader.is_null() && !(*leader).exited && (*leader).sid == (*target).sid && (*leader).host_pid > 0 {
                    thpgid = (*leader).host_pid;
                }
            }
            if thpgid <= 0 {
                return Sys::fail(d::EPERM_);
            }
        }
        (thpid, thpgid)
    };
    // SAFETY: plain setpgid(2).
    if unsafe { libc::setpgid(target_hpid, target_hpgid) } != 0 {
        return Sys::fail(d::err(errno()));
    }
    // SAFETY: lock guards target's pgid/host_pgid.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = by_pid(t, target_gpid);
        if !target.is_null() {
            (*target).pgid = target_gpgid;
            (*target).host_pgid = target_hpgid;
        }
    }
    Sys::ok(0)
}

pub fn getpgid(gpid: i32) -> Sys {
    if gpid < 0 {
        return Sys::fail(d::EINVAL_);
    }
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = if gpid != 0 { gpid } else { (*self_ptr()).pid };
        let p = by_pid(t, target);
        if p.is_null() || (*p).exited {
            return Sys::fail(d::ESRCH_);
        }
        let pgid = if (*p).pgid != 0 { (*p).pgid } else { kProcessGroup };
        Sys::ok(pgid as u64)
    }
}

pub fn pgid_of(gpid: i32) -> i32 {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = if gpid != 0 { gpid } else { (*self_ptr()).pid };
        let p = by_pid(t, target);
        if !p.is_null() && (*p).pgid != 0 {
            (*p).pgid
        } else {
            kProcessGroup
        }
    }
}

pub fn host_pgid_of_guest(guest_pgid: i32) -> i32 {
    if guest_pgid <= 0 {
        return -1;
    }
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        for k in 0..kMaxProcs {
            let p = addr_of!((*t).procs[k]);
            if (*p).used && !(*p).exited && (*p).pgid == guest_pgid && (*p).host_pgid > 0 {
                return (*p).host_pgid;
            }
        }
        let leader = by_pid(t, guest_pgid);
        if !leader.is_null() && !(*leader).exited && (*leader).host_pid > 0 {
            return (*leader).host_pid;
        }
        -1
    }
}

pub fn guest_pgid_of_host(host_pgid: i32) -> i32 {
    if host_pgid <= 0 {
        return kProcessGroup;
    }
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        for k in 0..kMaxProcs {
            let p = addr_of!((*t).procs[k]);
            if (*p).used && !(*p).exited && (*p).host_pgid == host_pgid && (*p).pgid > 0 {
                return (*p).pgid;
            }
        }
        for k in 0..kMaxProcs {
            let p = addr_of!((*t).procs[k]);
            if (*p).used && (*p).host_pgid == host_pgid && (*p).pgid > 0 {
                return (*p).pgid;
            }
        }
        let leader = by_host_pid(t, host_pgid);
        if !leader.is_null() {
            return if (*leader).pgid != 0 { (*leader).pgid } else { (*leader).pid };
        }
        kProcessGroup
    }
}

/// -1: not a guest process.
pub fn guest_pid_of(host_pid: i32) -> i32 {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_host_pid(t, host_pid);
        if !p.is_null() {
            (*p).pid
        } else {
            -1
        }
    }
}

/// Lock-free scan safe inside signal handlers.
pub fn guest_pid_of_signal_safe(host_pid: i32) -> i32 {
    let t = table_ptr();
    if t.is_null() || host_pid <= 0 {
        return -1;
    }
    for i in 0..kMaxProcs {
        // SAFETY: t is the live shared table; atomic loads match proc.cpp's lock-free scan.
        unsafe {
            let p = addr_of_mut!((*t).procs[i]);
            let used = AtomicU8::from_ptr(addr_of_mut!((*p).used).cast::<u8>());
            if used.load(Ordering::Acquire) == 0 {
                continue;
            }
            let hp = AtomicI32::from_ptr(addr_of_mut!((*p).host_pid));
            if hp.load(Ordering::Relaxed) == host_pid {
                let pid = AtomicI32::from_ptr(addr_of_mut!((*p).pid)).load(Ordering::Relaxed);
                if used.load(Ordering::Acquire) != 0 && hp.load(Ordering::Relaxed) == host_pid {
                    return pid;
                }
            }
        }
    }
    -1
}

/// Lock-free check-and-clear of child-exited flag for self.
pub fn take_child_exited() -> bool {
    let t = table_ptr();
    if t.is_null() {
        return false;
    }
    // SAFETY: self_ptr() lives in the shared arena.
    let exited = unsafe { &(*self_ptr()).child_exited };
    // Most traps find no work. Only contend for the cache line on an actual exit.
    exited.load(Ordering::Acquire) != 0 && exited.swap(0, Ordering::AcqRel) != 0
}

/// Reap zombies when guest sets SIGCHLD SIG_IGN/SA_NOCLDWAIT.
pub fn reap_auto_reaped_children() {
    let t = table_ptr();
    let mut st: c_int = 0;
    loop {
        // SAFETY: plain non-blocking waitpid(2).
        let r = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
        if r <= 0 {
            break;
        }
        let mut out_pid: i32 = 0;
        let mut reap_task: c_int = -1;
        // SAFETY: lock guards procs.
        unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            let p = by_host_pid(t, r);
            if !p.is_null() {
                out_pid = (*p).pid;
                if libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
                    (*p).exited = true;
                    (*p).used = false;
                    reap_task = take_task(p);
                }
            }
        }
        if reap_task >= 0 {
            ipc::task_destroy(reap_task, out_pid);
        }
        if libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
            torch::release_process(r);
        }
    }
}

/// A collected child's usage, added to what RUSAGE_CHILDREN answers as XNU's ruadd adds it: times and counts summed,
/// the largest resident size kept.
fn add_usage(to: &mut libc::rusage, ru: &libc::rusage) {
    let add_time = |to: &mut libc::timeval, t: &libc::timeval| {
        to.tv_sec += t.tv_sec;
        to.tv_usec += t.tv_usec;
        if to.tv_usec >= 1_000_000 {
            to.tv_sec += 1;
            to.tv_usec -= 1_000_000;
        }
    };
    add_time(&mut to.ru_utime, &ru.ru_utime);
    add_time(&mut to.ru_stime, &ru.ru_stime);
    to.ru_maxrss = to.ru_maxrss.max(ru.ru_maxrss);
    for (to, add) in [
        (&mut to.ru_ixrss, ru.ru_ixrss),
        (&mut to.ru_idrss, ru.ru_idrss),
        (&mut to.ru_isrss, ru.ru_isrss),
        (&mut to.ru_minflt, ru.ru_minflt),
        (&mut to.ru_majflt, ru.ru_majflt),
        (&mut to.ru_nswap, ru.ru_nswap),
        (&mut to.ru_inblock, ru.ru_inblock),
        (&mut to.ru_oublock, ru.ru_oublock),
        (&mut to.ru_msgsnd, ru.ru_msgsnd),
        (&mut to.ru_msgrcv, ru.ru_msgrcv),
        (&mut to.ru_nsignals, ru.ru_nsignals),
        (&mut to.ru_nvcsw, ru.ru_nvcsw),
        (&mut to.ru_nivcsw, ru.ru_nivcsw),
    ] {
        *to += add;
    }
}

/// RUSAGE_CHILDREN: the usage of the guest children this process's wait calls collected.
pub fn children_usage() -> libc::rusage {
    // SAFETY: the table is live, and its lock guards the slot.
    unsafe {
        let _h = shm::Hold::new(&(*table_ptr()).lock);
        (*self_ptr()).children_ru
    }
}

/// Which of the caller's children a waitid names (idtype and id).
#[derive(Clone, Copy)]
enum Waited {
    Any,
    Pid(i32),
    Group(i32),
}

impl Waited {
    /// SAFETY: `p` is a slot of the table, read under its lock.
    unsafe fn names(self, p: *const Proc) -> bool {
        // SAFETY: as above.
        unsafe {
            match self {
                Waited::Any => true,
                Waited::Pid(pid) => (*p).pid == pid,
                Waited::Group(group) => (*p).pgid == group,
            }
        }
    }
}

/// waitid(idtype, id, siginfo_t* infop, options). The numbers of bsd/sys/wait.h differ from Linux's. The notification
/// is copied out before it is consumed, so one that cannot be written can be waited for again, and WNOWAIT leaves it.
pub fn wait_id(c: &mut Ctx, a: &[u64]) -> Sys {
    const NOHANG: u32 = 1;
    const EXITED: u32 = 4;
    const STOPPED: u32 = 8;
    const CONTINUED: u32 = 16;
    const NOWAIT: u32 = 32;
    let (id, flags) = (a[1] as i32, a[3] as u32);
    let which = match a[0] as i32 {
        0 => Waited::Any,
        1 if id > 0 => Waited::Pid(id),
        2 if id >= 0 => Waited::Group(id),
        _ => return Sys::fail(d::EINVAL_),
    };
    if flags == 0 || flags & !(NOHANG | EXITED | STOPPED | CONTINUED | NOWAIT) != 0 {
        return Sys::fail(d::EINVAL_);
    }
    let mut events = 0;
    for (flag, event) in [(EXITED, libc::WEXITED), (STOPPED, libc::WSTOPPED), (CONTINUED, libc::WCONTINUED)] {
        if flags & flag != 0 {
            events |= event;
        }
    }
    let autoreap = guest_sigchld_autoreap();
    if autoreap {
        reap_auto_reaped_children();
    }
    let seen = events_word();
    let t = table_ptr();
    loop {
        let before = seen.load(Ordering::SeqCst);
        let mut live = false; // a child that may still have something to say
        let mut leaving = false; // one that has said its last to the table, and not yet to the host
        let mut wait_host = 0;
        let mut reaped = None; // a collected child's host pid, guest pid and task, and whether to report it
                               // SAFETY: the lock guards the table; each host wait under it returns at once, so a recycled host pid cannot be
                               // taken for the child's.
        unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            let me = self_pid();
            for k in 0..kMaxProcs {
                let p = addr_of_mut!((*t).procs[k]);
                if !(*p).used || (*p).ppid != me || (*p).pid == me || !which.names(p) {
                    continue;
                }
                if (*p).host_pid <= 0 || events == 0 {
                    live = true; // being made, or WNOHANG alone, which still checks for a child
                    continue;
                }
                let mut info: libc::siginfo_t = core::mem::zeroed();
                let host = (*p).host_pid as libc::id_t;
                if host_waitid(host, &mut info, events | libc::WNOWAIT | libc::WNOHANG) != 0 {
                    match errno() {
                        libc::ECHILD => continue, // another wait collected it
                        e => return Sys::fail(d::err(e)),
                    }
                }
                if info.si_pid() == 0 {
                    live = true;
                    leaving |= (*p).exited && flags & EXITED != 0;
                    if let Waited::Pid(_) = which {
                        wait_host = (*p).host_pid;
                    }
                    continue;
                }
                let terminal = matches!(info.si_code, libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED);
                let report = !(terminal && autoreap);
                if report {
                    let mut out = DarwinSigInfo {
                        signo: 20, // SIGCHLD
                        pid: (*p).pid,
                        uid: (*p).cred.ruid,
                        code: info.si_code,
                        status: info.si_status(),
                        ..Default::default()
                    };
                    if info.si_code != libc::CLD_EXITED {
                        out.status = linux_signal_to_darwin(out.status);
                    } else if (*p).exited {
                        // The table keeps the exit bits the host's 8 cut off, and the signal of a guest crash.
                        if libc::WIFSIGNALED((*p).status) {
                            out.code = libc::CLD_KILLED;
                            out.status = libc::WTERMSIG((*p).status);
                        } else {
                            out.status = ((*p).status as u32 >> 8) as i32;
                        }
                    }
                    if !trap::copy_out(a[2], addr_of!(out).cast(), core::mem::size_of_val(&out)) {
                        return Sys::fail(d::EFAULT_);
                    }
                    if flags & NOWAIT != 0 {
                        return Sys::ok(0);
                    }
                }
                if !terminal {
                    // Consume the stop or continue with its own filter: a wait4 could reap an exit that came since.
                    let event = if info.si_code == libc::CLD_CONTINUED { libc::WCONTINUED } else { libc::WSTOPPED };
                    let mut change: libc::siginfo_t = core::mem::zeroed();
                    if host_waitid(host, &mut change, event | libc::WNOHANG) != 0 || change.si_pid() == 0 {
                        live = true;
                        continue;
                    }
                    return Sys::ok(0);
                }
                let mut st = 0;
                let mut ru: libc::rusage = core::mem::zeroed();
                if libc::wait4((*p).host_pid, &mut st, libc::WNOHANG, &mut ru) != (*p).host_pid {
                    continue;
                }
                (*p).exited = true;
                (*p).used = false;
                if report {
                    add_usage(&mut (*self_ptr()).children_ru, &ru);
                }
                reaped = Some(((*p).host_pid, (*p).pid, take_task(p), report));
                break;
            }
        }
        if let Some((host, pid, task, report)) = reaped {
            if task >= 0 {
                ipc::task_destroy(task, pid); // when the child could not (killed)
            }
            torch::release_process(host);
            if report {
                return Sys::ok(0);
            }
            continue;
        }
        if !live {
            return Sys::fail(d::ECHILD_);
        }
        if flags & NOHANG != 0 {
            return Sys::ok(0);
        }
        let mut interrupted = false;
        if wait_host > 0 {
            // SAFETY: zeroed siginfo_t is a valid out buffer. WNOWAIT: the status is taken under the lock above.
            unsafe {
                let mut info: libc::siginfo_t = core::mem::zeroed();
                let r = libc::waitid(libc::P_PID, wait_host as libc::id_t, &mut info, events | libc::WNOWAIT);
                interrupted = r < 0 && errno() == libc::EINTR;
            }
        } else {
            // Exits bump the word. A stop, a continue and a host death no one reported do not: look again for those.
            shm::wait(seen, before, if leaving { 1_000_000 } else { 50_000_000 }, Some(&mut interrupted));
        }
        if thread_ending() || interrupted && guest_signal_has_pending(c.th) {
            return Sys::fail(d::EINTR_);
        }
    }
}

/// waitid(2) on one host process, again after a signal. 0, or -1 and errno.
unsafe fn host_waitid(host: libc::id_t, info: &mut libc::siginfo_t, options: c_int) -> c_int {
    loop {
        // SAFETY: info is a live siginfo_t.
        let r = unsafe { libc::waitid(libc::P_PID, host, info, options) };
        if r == 0 || errno() != libc::EINTR {
            return r;
        }
    }
}

/// wait4(pid, status*, options, rusage*)
pub fn wait4(c: &mut Ctx, a: &[u64]) -> Sys {
    let autoreap = guest_sigchld_autoreap();
    if autoreap {
        reap_auto_reaped_children();
    }
    let t = table_ptr();
    let gpid = a[0] as i32;
    let mut hpid: libc::pid_t = -1;
    if gpid > 0 {
        // SAFETY: lock guards procs.
        unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            let p = by_pid(t, gpid);
            if p.is_null() || (*p).ppid != (*self_ptr()).pid {
                return Sys::fail(d::ECHILD_);
            }
            hpid = (*p).host_pid;
        }
    }
    let options = (a[2] as c_int) & (libc::WNOHANG | libc::WUNTRACED);
    loop {
        let mut st: c_int = 0;
        // SAFETY: an all-zero rusage is valid.
        let mut ru: libc::rusage = unsafe { core::mem::zeroed() };
        let mut r: libc::pid_t;
        loop {
            // SAFETY: plain wait4(2).
            r = unsafe { libc::wait4(hpid, &mut st, options, &mut ru) };
            if r < 0 && errno() == libc::EINTR && (thread_ending() || guest_signal_has_pending(c.th)) {
                return Sys::fail(d::EINTR_);
            }
            if !(r < 0 && errno() == libc::EINTR) {
                break;
            }
        }
        if r < 0 {
            return Sys::fail(d::err(errno()));
        }
        if r == 0 {
            return Sys::ok(0);
        }
        let mut out_pid: i32 = 0;
        let mut reap_task: c_int = -1;
        // SAFETY: lock guards procs.
        unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            let p = by_host_pid(t, r);
            if !p.is_null() {
                out_pid = (*p).pid;
                if libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
                    (*p).exited = true;
                    (*p).used = false;
                    reap_task = take_task(p);
                    if !autoreap {
                        add_usage(&mut (*self_ptr()).children_ru, &ru); // whether asked for or not
                    }
                }
            }
        }
        if reap_task >= 0 {
            ipc::task_destroy(reap_task, out_pid); // when the child could not (killed)
        }
        if libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
            torch::release_process(r);
        }
        if autoreap && (libc::WIFEXITED(st) || libc::WIFSIGNALED(st)) {
            continue;
        }
        let dst = wait_status_to_darwin(st);
        // SAFETY: a[1] and a[3] are guest out pointers when non-null.
        unsafe {
            if a[1] != 0 {
                ptr::write_unaligned(a[1] as *mut c_int, dst);
            }
            if a[3] != 0 {
                ptr::write_unaligned(a[3] as *mut [u8; 144], d::rusage_from_linux(ru));
            }
        }
        return Sys::ok(out_pid as u64);
    }
}

/// Keep only the fixed Darwin exit reason, never pointers into another process.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct KillRequest {
    sender: i32, // 0 = no request, -1 = ikernel memory pressure
    comm: [u8; 17],
    pub namespace: u32,
    pub code: u64,
    pub flags: u64,
}

impl KillRequest {
    fn jetsam() -> Self {
        // OS_REASON_JETSAM, JETSAM_REASON_GENERIC
        Self { sender: -1, namespace: 1, code: 1, ..Self::default() }
    }

    fn signal() -> Self {
        // OS_REASON_SIGNAL
        Self { namespace: 2, code: libc::SIGKILL as u64, ..Self::default() }
    }
}

pub fn child_exit_reason(pid: i32) -> Result<KillRequest, c_int> {
    let t = table_ptr();
    // SAFETY: the lock protects the slot and its lifetime through the snapshot.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if p.is_null() {
            return Err(d::ESRCH_);
        }
        if (*p).ppid != self_pid() {
            return Err(d::EACCES_);
        }
        if !(*p).exited || (*p).status != libc::SIGKILL || (*p).kill_request.sender == 0 {
            return Err(d::ENOENT_);
        }
        Ok((*p).kill_request)
    }
}

/// Serialize delivery and attribution against poll_children. Group and pressure
/// snapshots need revalidation, and must not block once per victim.
fn send_kill(pid: i32, snapshot: Option<libc::pid_t>, request: KillRequest) -> Result<(), c_int> {
    send_kill_if(pid, snapshot, request, |_| true)
}

fn send_kill_if(
    pid: i32,
    snapshot: Option<libc::pid_t>,
    mut request: KillRequest,
    eligible: impl FnOnce(&Proc) -> bool,
) -> Result<(), c_int> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let t = table_ptr();
    // SAFETY: only a live guest with a positive host pid can be targeted. The
    // table lock covers lookup, signal delivery and recording the first request.
    let pidfd = unsafe {
        let hold = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if p.is_null() || (*p).exited || (*p).host_pid <= 0 || snapshot.is_some_and(|h| h != (*p).host_pid) {
            return Err(d::ESRCH_);
        }
        if !eligible(&*p) {
            return Err(d::EAGAIN_);
        }
        let host = (*p).host_pid;
        if request.sender == 0 {
            request.sender = self_pid();
            request.comm = (*self_ptr()).comm;
        }
        if p == self_ptr() {
            // A successful self-kill never returns to release a shared lock.
            if (*p).kill_request.sender == 0 {
                (*p).kill_request = request;
            }
            drop(hold);
            if libc::kill(host, libc::SIGKILL) == 0 {
                return Ok(());
            }
            let err = d::err(errno());
            let _hold = shm::Hold::new(&(*t).lock);
            if (*p).kill_request == request {
                (*p).kill_request = KillRequest::default();
            }
            return Err(err);
        }
        // kill(2) can succeed for a zombie. A late cleanup request must not
        // claim an earlier host kill just because waitid has not run yet.
        let fd = libc::syscall(libc::SYS_pidfd_open, host, 0) as c_int;
        let pidfd = (fd >= 0).then(|| OwnedFd::from_raw_fd(fd));
        let result = if pidfd.is_some() {
            let mut watch = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            if libc::poll(&mut watch, 1, 0) > 0 {
                return Err(d::ESRCH_);
            }
            libc::syscall(libc::SYS_pidfd_send_signal, fd, libc::SIGKILL, null::<libc::siginfo_t>(), 0) as c_int
        } else if errno() == libc::ESRCH {
            return Err(d::ESRCH_);
        } else {
            libc::kill(host, libc::SIGKILL)
        };
        if result != 0 {
            return Err(d::err(errno()));
        }
        if (*p).kill_request.sender == 0 {
            (*p).kill_request = request;
        }
        pidfd
    };
    if snapshot.is_none() {
        // One bounded wait replaces up to 50 /proc reads and 2 ms sleeps.
        // On older kernels the parent still has its periodic waitid fallback.
        if let Some(pidfd) = pidfd {
            let mut fd = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one initialized descriptor, owned through the wait.
            unsafe { libc::poll(&mut fd, 1, 100) };
        }
        // Its parent confirms the death.
        // SAFETY: t is the live shared process table; lock guards procs.
        let _wakes = unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            let p = by_pid(t, pid);
            (!p.is_null()).then(|| Wakes::of(p, by_pid(t, (*p).ppid)))
        };
    }
    Ok(())
}

/// FrontBoard's and RunningBoard's exit code for an app that did not answer in time.
const WATCHDOG_CODE: u64 = 0x8bad_f00d;
/// How long a watchdog's kill waits for the hung main thread to log its stack.
const STACK_LOG_WAIT_NS: i64 = 200_000_000;

/// The signal handler logged the stack of the thread that was asked.
pub(crate) fn stack_logged() {
    let t = table_ptr();
    if !t.is_null() {
        // SAFETY: the table stays mapped and is shared across fork.
        unsafe { shm::wake_all(&(*t).stack_logs) };
    }
}

/// iOS's watchdog ends a process because its main thread hangs: log where that thread is, while it still exists.
/// Only the main thread is asked (tgkill), so this costs one stack and one bounded wait.
fn log_hung_main_thread(pid: i32, reason: &CStr) {
    let t = table_ptr();
    // SAFETY: the lock guards the slot. A live child keeps its host pid until it is reaped under the same lock.
    let before = unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if p.is_null() || (*p).exited || (*p).host_pid <= 0 || p == self_ptr() {
            return;
        }
        let path = (*p).path;
        logf!("ikernel: pid %d (%s) hangs, iOS's watchdog ends it: %s", pid, path.as_ptr(), reason.as_ptr());
        let before = (*t).stack_logs.load(Ordering::Acquire);
        let host = (*p).host_pid;
        if libc::syscall(libc::SYS_tgkill, host, host, crate::signals::kDumpSignal) != 0 {
            return;
        }
        before
    };
    // SAFETY: as above, without the lock.
    unsafe { shm::wait(&(*t).stack_logs, before, STACK_LOG_WAIT_NS, None) };
}

pub fn terminate_with_payload(pid: i32, namespace: u32, code: u64, flags: u64, reason: &CStr) -> Sys {
    if pid <= 0 {
        return Sys::fail(d::EINVAL_);
    }
    if code == WATCHDOG_CODE {
        log_hung_main_thread(pid, reason);
    }
    // XNU build_userspace_exit_reason: filter user flags, clear ABORT for a
    // different target, set FROM_USERSPACE and default to GENERATE_CRASH_REPORT.
    let flags = (flags & 0x18c1) | 4 | if flags & 1 == 0 { 2 } else { 0 };
    let request = KillRequest { namespace, code, flags, ..KillRequest::default() };
    send_kill(pid, None, request).map_or_else(Sys::fail, |_| Sys::ok(0))
}

/// kill(pid, signum, posix)
pub fn kill(_c: &mut Ctx, a: &[u64]) -> Sys {
    let t = table_ptr();
    let gpid = a[0] as i32;
    let dsig = a[1] as c_int;
    // Signal numbers are 0..31. Anything else is refused before the target is looked at, so
    // a missing process with a bad number is EINVAL, and no number outside the guest's range
    // (a real-time signal, or the kernel's own suspend signal) reaches the host
    // (iDroid #3246).
    if dsig as u32 >= 32 {
        return Sys::fail(d::EINVAL_);
    }
    let sig = darwin_signal_to_linux(dsig);
    if gpid == -1 {
        ilog!(kMissing, "kill to all processes (-1)");
        return Sys::ok(0);
    }
    if gpid <= 0 {
        // Signal a guest process group: gpid == 0 targets self's group; gpid < -1 targets -gpid.
        // Deliver individually to live guest host_pids in the group so host processes are never hit.
        // SAFETY: self_ptr() is this process's live Proc slot.
        let target_gpgid = if gpid == 0 { unsafe { (*self_ptr()).pgid } } else { gpid.wrapping_neg() };
        let mut targets = [(0i32, 0 as libc::pid_t); kMaxProcs];
        let mut ntargets = 0usize;
        // SAFETY: lock guards procs.
        unsafe {
            let _h = shm::Hold::new(&(*t).lock);
            let my_pid = (*self_ptr()).pid;
            for k in 0..kMaxProcs {
                let p = addr_of_mut!((*t).procs[k]);
                if !(*p).used || (*p).exited || (*p).pgid != target_gpgid || (*p).host_pid <= 0 {
                    continue;
                }
                if sig == libc::SIGCONT && (*p).suspend_count.load(Ordering::Acquire) > 0 {
                    (*p).suspend_count.store(0, Ordering::Release);
                    shm::wake_all(&(*p).suspend_seq);
                }
                if (*p).pid == my_pid
                    && sig != 0
                    && sig != libc::SIGKILL
                    && sig != libc::SIGSTOP
                    && sig != libc::SIGCONT
                    && !guest_signal_is_caught(a[1] as c_int)
                {
                    continue;
                }
                targets[ntargets] = ((*p).pid, (*p).host_pid);
                ntargets += 1;
            }
        }
        if ntargets == 0 {
            return Sys::fail(d::ESRCH_);
        }
        if sig == 0 {
            return Sys::ok(0);
        }
        let mut sent = 0;
        let mut last_err = 0;
        for &(pid, target) in &targets[..ntargets] {
            if sig == libc::SIGKILL {
                match send_kill(pid, Some(target), KillRequest::signal()) {
                    Ok(()) => sent += 1,
                    Err(e) => last_err = e,
                }
            } else if unsafe { libc::kill(target, sig) } == 0 {
                sent += 1;
            } else {
                last_err = d::err(errno());
            }
        }
        if sent == 0 && last_err != 0 {
            return Sys::fail(last_err);
        }
        return Sys::ok(0);
    }
    if sig == libc::SIGKILL {
        return send_kill(gpid, None, KillRequest::signal()).map_or_else(Sys::fail, |_| Sys::ok(0));
    }
    let hpid: libc::pid_t = unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, gpid);
        if p.is_null() || (*p).host_pid <= 0 {
            return Sys::fail(d::ESRCH_);
        }
        (*p).host_pid
    };
    if sig == 0 {
        return Sys::ok(0);
    }
    if sig == libc::SIGCONT {
        // Also releases a child held by POSIX_SPAWN_START_SUSPENDED.
        // SAFETY: lock guards lookup; suspend_count/suspend_seq are atomic in shared memory.
        unsafe {
            let p = {
                let _h = shm::Hold::new(&(*t).lock);
                by_pid(t, gpid)
            };
            if !p.is_null() && (*p).suspend_count.load(Ordering::Acquire) > 0 {
                (*p).suspend_count.store(0, Ordering::Release);
                shm::wake_all(&(*p).suspend_seq);
            }
        }
    }
    if gpid == self_pid() && sig != libc::SIGSTOP && sig != libc::SIGCONT && !guest_signal_is_caught(a[1] as c_int) {
        ilog!(kMissing, "kill(self, %d): guest signal has no handler", a[1] as c_int);
        return Sys::ok(0);
    }
    // SAFETY: plain kill(2) to guest host_pid.
    if unsafe { libc::kill(hpid, sig) } != 0 {
        return Sys::fail(d::err(errno()));
    }
    Sys::ok(0)
}

/// Read the target once so an exec or a reused table slot cannot mix a
/// previous path with another image's UUID or credentials.
pub fn info_with_path(pid: i32, path: &mut [u8]) -> Option<Info> {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if p.is_null() {
            return None;
        }
        if !path.is_empty() {
            copy_cstr(path, cbuf(&(*p).path).to_bytes());
        }
        Some((*p).info())
    }
}

/// KERN_PROCARGS2 checks caller and target and takes one image under the same
/// lock. Never hold that lock across guest copyout.
pub fn exec_snapshot(pid: i32) -> Option<([u8; 512], ExecArgs)> {
    if pid <= 0 {
        return None;
    }
    let t = table_ptr();
    // SAFETY: procs and the current process credential are protected by the
    // table lock. An assumed credential is confined to the calling thread.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let target = by_pid(t, pid).as_ref()?;
        let caller = (*cred()).euid;
        if target.exited || (caller != 0 && caller != target.cred.euid) {
            return None;
        }
        Some((target.path, target.args))
    }
}

/// Every process `wanted` picks, selected and read under one hold of the table's lock, so what is given is what was
/// selected. One that is being made has no host process yet; one that exited is listed until its parent reaps it.
pub fn infos(wanted: impl Fn(&Info) -> bool) -> Vec<Info> {
    let t = table_ptr();
    let mut out = Vec::with_capacity(kMaxProcs);
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        for k in 0..kMaxProcs {
            let p = &(*t).procs[k];
            if p.used && p.host_pid > 0 {
                let info = p.info();
                if wanted(&info) {
                    out.push(info);
                }
            }
        }
    }
    out
}

pub fn path_of(pid: i32, out: &mut [u8]) -> bool {
    info_with_path(pid, out).is_some()
}

pub fn ppid_of(pid: i32) -> i32 {
    info_with_path(pid, &mut []).map_or(-1, |info| info.ppid)
}

pub fn info_of_pid(pid: i32, out: &mut Info) -> bool {
    let Some(info) = info_with_path(pid, &mut []) else { return false };
    *out = info;
    true
}

pub fn getppid() -> Sys {
    // SAFETY: self_ptr() is this process's live Proc slot.
    Sys::ok(unsafe { (*self_ptr()).ppid } as u64)
}

/// The task role of each PRIO_DARWIN_ROLE_* value, as XNU maps them: UNSPECIFIED, FOREGROUND, DEFAULT, NONUI,
/// BACKGROUND, THROTTLE, DARWINBG, USER_INIT.
const kRoleOfDarwinRole: [i32; 8] = [0, 1, 7, 6, 2, 5, 8, 9];

/// Runs `f` on the live process `pid` (0: the caller), which the caller's credential may look at.
fn with_role<R>(pid: i32, f: impl FnOnce(&mut i32) -> R) -> Result<R, c_int> {
    let t = table_ptr();
    // SAFETY: the lock guards procs and the credentials.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = if pid != 0 { by_pid(t, pid) } else { self_ptr() };
        if p.is_null() || (*p).exited {
            return Err(d::ESRCH_);
        }
        let (c, target) = (*cred(), (*p).cred.euid);
        if c.euid != 0 && c.ruid != 0 && c.euid != target && c.ruid != target {
            return Err(d::EPERM_);
        }
        Ok(f(&mut (*p).task_role))
    }
}

/// setpriority(PRIO_DARWIN_ROLE): RunningBoard gives every app its role with it.
pub fn set_darwin_role(pid: i32, darwin_role: i32) -> Sys {
    let Some(&role) = usize::try_from(darwin_role).ok().and_then(|r| kRoleOfDarwinRole.get(r)) else {
        return Sys::fail(d::EINVAL_);
    };
    match with_role(pid, |r| *r = role) {
        Ok(()) => Sys::ok(0),
        Err(e) => Sys::fail(e),
    }
}

/// getpriority(PRIO_DARWIN_ROLE).
pub fn get_darwin_role(pid: i32) -> Sys {
    match with_role(pid, |r| kRoleOfDarwinRole.iter().position(|x| x == r).unwrap_or(0)) {
        Ok(darwin_role) => Sys::ok(darwin_role as u64),
        Err(e) => Sys::fail(e),
    }
}

/// The role task_policy_get and task_policy_set name, of a live process. The task port is the authority there.
pub fn task_role(pid: i32, set: Option<i32>) -> Option<i32> {
    let t = table_ptr();
    // SAFETY: the lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if pid <= 0 || p.is_null() || (*p).exited {
            return None;
        }
        if let Some(role) = set {
            (*p).task_role = role;
        }
        Some((*p).task_role)
    }
}

pub fn task_suppression_of_pid(pid: i32) -> Option<TaskSuppressionPolicy> {
    let t = table_ptr();
    if t.is_null() {
        return None;
    }
    // SAFETY: the lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if pid <= 0 || p.is_null() || (*p).exited {
            None
        } else {
            Some((*p).task_suppression)
        }
    }
}

pub fn set_task_suppression_of_pid(pid: i32, sup: TaskSuppressionPolicy) -> bool {
    let t = table_ptr();
    if t.is_null() {
        return false;
    }
    // SAFETY: the lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if pid <= 0 || p.is_null() || (*p).exited {
            return false;
        }
        (*p).task_suppression = sup;
        true
    }
}

pub fn suspend_resume(pid: i32, suspend: bool) -> Sys {
    let t = table_ptr();
    // SAFETY: lock guards procs.
    unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let p = by_pid(t, pid);
        if p.is_null() {
            return Sys::fail(d::ESRCH_);
        }
        if suspend {
            (*p).suspend_count.fetch_add(1, Ordering::Release);
        } else if (*p).suspend_count.load(Ordering::Acquire) > 0 {
            (*p).suspend_count.fetch_sub(1, Ordering::Release);
            shm::wake_all(&(*p).suspend_seq);
        }
        Sys::ok(0)
    }
}

/// task_suspend/task_resume on a task port (MIG), by task index.
pub fn task_suspend_resume(task: c_int, suspend: bool) -> c_int {
    let t = table_ptr();
    let pid = unsafe {
        let _h = shm::Hold::new(&(*t).lock);
        let mut found: i32 = -1;
        for k in 0..kMaxProcs {
            let p = addr_of!((*t).procs[k]);
            if (*p).used && !(*p).exited && (*p).task == task {
                found = (*p).pid;
            }
        }
        found
    };
    if pid < 0 {
        return 4;
    }
    let r = suspend_resume(pid, suspend);
    if r.err != 0 {
        4
    } else {
        0
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fork_guest_for_test() -> libc::pid_t {
        fork_guest()
    }

    #[test]
    fn kill_refuses_signal_numbers_outside_the_guest_range() {
        // iDroid #3246: the number is checked before the target, so even a missing process
        // reports EINVAL, and no real-time or host-only signal reaches the host.
        let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
        for sig in [32u64, 33, 64, u64::from(u32::MAX), u64::MAX] {
            assert_eq!(kill(&mut ctx, &[0x7fff_fff0, sig, 0]), Sys::fail(d::EINVAL_), "signal {sig}");
            assert_eq!(kill(&mut ctx, &[(-1i32) as u64, sig, 0]), Sys::fail(d::EINVAL_), "signal {sig}");
        }
    }

    #[test]
    fn jetsam_orders_idle_work_before_visible_scenes_within_each_tier() {
        // The S23 reports showed batches of eight in slot order, including
        // a live lock-screen poster. An active extension remains eligible
        // if there is nothing cheaper to shed. WebKit stays in the last tier.
        let victim = |slot, tier, band| Victim { pid: slot as i32, host: 1, tier, band, slot, path: [0; 512] };
        let mut victims = vec![victim(0, 0, 100), victim(1, 1, 0), victim(2, 0, 80)];
        victims.extend((3..11).rev().map(|slot| victim(slot, 0, 0)));
        order_victims(&mut victims);
        assert_eq!(victims.iter().map(|v| v.slot).collect::<Vec<_>>(), [3, 4, 5, 6, 7, 8, 9, 10, 2, 0, 1]);
    }

    #[test]
    fn jetsam_priority_uses_guest_updates_and_validates_the_target_and_caller() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(27);
        let page = vm::test_guest_page();
        let request = |pid, flags, addr, size| {
            let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
            crate::bsd::bsd(&mut ctx, crate::gen::B_memorystatus_control, &[2, pid, flags, addr, size])
        };
        // SAFETY: the test owns the guest page and its single process slot.
        unsafe {
            let p = self_ptr();
            (*p).task_role = 1;
            assert_eq!(reclaim_band(&*p), 100);
            let addr = page + 1; // guest buffer need not be aligned
            for (priority, flags, band) in [(0i32, 1, 0), (90, 1, 90), (20, 0, 0), (-1, 0, 180), (-2, 0, -2)] {
                (addr as *mut i32).write_unaligned(priority);
                assert_eq!(request(27, flags, addr, 16), Sys::ok(0));
                assert_eq!(reclaim_band(&*p), band);
            }
            assert_eq!(request(0, 0, addr, 16), Sys::fail(d::EINVAL_));
            assert_eq!(request(27, 2, addr, 16), Sys::fail(d::EINVAL_));
            assert_eq!(request(27, 0, addr, 8), Sys::fail(d::EINVAL_));
            assert_eq!(request(27, 0, 0, 16), Sys::fail(d::EINVAL_));
            assert_eq!(request(27, 0, u64::MAX, 16), Sys::fail(d::EFAULT_));
            assert_eq!(request(28, 0, addr, 16), Sys::fail(d::ESRCH_));
            for priority in [-3, 211] {
                (addr as *mut i32).write_unaligned(priority);
                assert_eq!(request(27, 0, addr, 16), Sys::fail(d::EINVAL_));
            }
            (addr as *mut i32).write_unaligned(30);
            (*p).cred.euid = 501;
            assert_eq!(request(27, 0, addr, 16), Sys::fail(d::EPERM_));
            assert_eq!(reclaim_band(&*p), -2);
            (*p).memorystatus_entitled = true;
            assert_eq!(request(27, 0, addr, 16), Sys::ok(0));
            assert_eq!(reclaim_band(&*p), 30);
            (*p).exited = true;
            assert_eq!(request(27, 0, addr, 16), Sys::fail(d::ESRCH_));
            libc::munmap(page as *mut c_void, vm::kPage as usize);
        }
    }

    #[test]
    fn repeated_pressure_backs_off_without_spending_the_return_reserve() {
        let mut history = ShedHistory::new();
        let k = ShedHistory::key(b"/MercuryPosterExtension.appex/MercuryPosterExtension");
        let mut now = 0;
        for exponent in [0, 1, 2, 3, 4, 5, 5] {
            assert_eq!(history.pass(k, now, false, false), Some(false));
            history.record(k, now);
            let wait = kCooldownNs << exponent;
            assert_eq!(history.pass(k, now + wait - 1, false, false), None);
            assert_eq!(history.pass(k, now + kCooldownNs - 1, true, true), None);
            assert_eq!(history.pass(k, now + kCooldownNs, true, false), Some(false));
            if exponent > 0 {
                assert_eq!(history.pass(k, now + kCooldownNs, false, true), Some(true));
            }
            now += wait;
        }
        // Emergency use before normal expiry preserves the wait. After
        // two quiet intervals it starts again at 20 seconds.
        history.record(k, now);
        now += kCooldownNs;
        history.record(k, now);
        assert_eq!(history.pass(k, now + (kCooldownNs << 5) - 1, false, false), None);
        now += kCooldownNs << 6;
        history.record(k, now);
        assert_eq!(history.pass(k, now + kCooldownNs, false, false), Some(false));
        for i in 1..=kCooldownCap as u64 {
            history.record(i, now + i as i64);
        }
        assert_eq!(history.pass(k, now + 1024, false, false), Some(false));
        assert_eq!(history.pass(1, now + 1024, true, true), None);
    }

    #[test]
    fn mac_keeps_the_wallpaper_and_interactive_extensions_attached() {
        for bundle in ["Wallpaper", "WallpaperImageExtension", "WallpaperAerialsExtension", "PrivacySettings"] {
            let path = format!("/System/Library/ExtensionKit/Extensions/{bundle}.appex/{bundle}");
            assert_eq!(pressure_tier_for(path.as_bytes(), false, false, true), None);
            assert_eq!(pressure_tier_for(path.as_bytes(), false, true, true), Some(2));
            assert_eq!(pressure_tier_for(path.as_bytes(), true, false, true), Some(0));
            assert_eq!(pressure_tier_for(path.as_bytes(), false, false, false), Some(0));
        }
        for bundle in ["NewsWidget", "WeatherPoster", "MyWallpaper", "WatchComplication"] {
            let path = format!("/Applications/X.app/PlugIns/{bundle}.appex/{bundle}");
            assert_eq!(pressure_tier_for(path.as_bytes(), false, false, true), Some(0));
        }
        // PhotosPosterProvider is spared from early widget/poster jetsam on both iOS and macOS (iDroid #4292).
        let photos = b"/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex/PhotosPosterProvider";
        for mac in [false, true] {
            assert_eq!(pressure_tier_for(photos, false, false, mac), None);
            assert_eq!(pressure_tier_for(photos, false, true, mac), Some(2));
            assert_eq!(pressure_tier_for(photos, true, false, mac), Some(0));
        }
    }

    #[test]
    fn webkit_helpers_follow_restartable_extensions_and_respect_return_reserve() {
        for helper in ["WebContent", "Networking", "GPU"] {
            let path = format!(
                "/System/Library/ExtensionKit/Extensions/com.apple.WebKit.{helper}.appex/com.apple.WebKit.{helper}"
            );
            assert_eq!(pressure_tier(path.as_bytes(), false, false), None);
            assert_eq!(pressure_tier(path.as_bytes(), false, true), Some(1));
            assert_eq!(pressure_tier(path.as_bytes(), true, false), Some(1));
        }
        assert_eq!(pressure_tier(b"/Applications/Widget.appex/Widget", false, false), Some(0));
        assert_eq!(pressure_tier(b"/usr/libexec/cameracaptured", true, true), None);
        assert_eq!(pressure_tier(b"/Applications/MobileSafari.app/MobileSafari", true, true), None);
        assert_eq!(pressure_tier(b"/usr/libexec/other", false, true), None);
        assert_eq!(pressure_tier(b"/usr/libexec/other", true, true), Some(1));
    }

    #[test]
    fn exec_closes_only_marked_guest_pipe_writers_before_child_exit() {
        use crate::bsd::{bsd, exec_pipes};
        use crate::gen::{B_change_fdguard_np, B_dup2, B_dup3, B_fcntl, B_ioctl, B_pipe, B_pipe2};
        if !crate::kevent::tests::isolated_kevent_test() {
            return;
        }
        shm::init();
        init_first(1);
        let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
        let mut call = |n, args: &[u64]| {
            let mut registers = [0; 8];
            registers[..args.len()].copy_from_slice(args);
            let res = bsd(&mut ctx, n, &registers);
            assert_eq!(res.err, 0, "call {n}");
            res
        };
        let pair = call(B_pipe, &[]);
        let r = pair.v0;
        let w = pair.v1;
        call(B_fcntl, &[w, 2, 1]);
        call(B_dup2, &[w, w]); // a spawn DUP2 to self keeps the flag
        let duplicate = call(B_fcntl, &[w, 67, 42]).v0;
        let replaced = call(B_fcntl, &[w, 0, 43]).v0;
        call(B_dup3, &[w, replaced, d::O_CLOEXEC_ as u64]);
        let guarded = call(B_fcntl, &[w, 0, 44]).v0;
        call(B_change_fdguard_np, &[guarded, 0, 0, 1, 2, 0]);
        let ioctl = call(B_fcntl, &[w, 0, 45]).v0;
        call(B_ioctl, &[ioctl, 0x20006601, 0]);
        let watch = call(B_pipe2, &[0, d::O_CLOEXEC_ as u64]);
        crate::fsevents::note(watch.v0 as c_int);
        let clear = call(B_pipe2, &[0, d::O_CLOEXEC_ as u64]);
        call(B_fcntl, &[clear.v1, 2, 0]);
        let inherited = call(B_pipe2, &[0, d::O_CLOEXEC_ as u64]);
        let other = call(B_fcntl, &[clear.v1, 0, 46]).v0;
        call(B_dup2, &[inherited.v1, other]);
        let mut helper = [0; 2];
        let mut sync = [0; 2];
        // SAFETY: isolated child owns each fd, including the live synchronization socket.
        unsafe {
            assert_eq!(libc::pipe2(helper.as_mut_ptr(), libc::O_CLOEXEC), 0);
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sync.as_mut_ptr()), 0);
            // A stale registration points at a different host pipe which is also CLOEXEC.
            assert_eq!(crate::sys::dup3(helper[1], clear.v0 as c_int, libc::O_CLOEXEC), clear.v0 as c_int);
            let marked = [w, duplicate, replaced, guarded, ioctl, watch.v0, watch.v1];
            let child = fork_guest();
            assert!(child >= 0);
            let mut byte = 0u8;
            if child == 0 {
                libc::alarm(4);
                libc::close(sync[0]);
                // Spawn INHERIT explicitly clears the flag.
                assert_eq!(libc::fcntl(inherited.v1 as c_int, libc::F_SETFD, 0), 0);
                exec_pipes::close_marked();
                for fd in marked {
                    assert_eq!(libc::fcntl(fd as c_int, libc::F_GETFD), -1, "fd {fd}");
                }
                for fd in [r, clear.v0, clear.v1, inherited.v1, other, helper[0] as u64, helper[1] as u64] {
                    assert!(libc::fcntl(fd as c_int, libc::F_GETFD) >= 0, "fd {fd}");
                }
                assert!(!crate::fsevents::watched(watch.v0 as c_int));
                assert_eq!(libc::write(sync[1], (&raw const byte).cast(), 1), 1);
                assert_eq!(libc::read(sync[1], (&raw mut byte).cast(), 1), 1);
                libc::_exit(0);
            }
            libc::close(sync[1]);
            for fd in marked {
                assert_eq!(libc::close(fd as c_int), 0);
            }
            assert_eq!(libc::read(sync[0], (&raw mut byte).cast(), 1), 1);
            assert_eq!(libc::fcntl(r as c_int, libc::F_SETFL, libc::O_NONBLOCK), 0);
            assert_eq!(libc::read(r as c_int, (&raw mut byte).cast(), 1), 0);
            assert_eq!(libc::write(sync[0], (&raw const byte).cast(), 1), 1);
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            assert_eq!(status, 0);
        }
    }

    #[test]
    fn exit_drains_nested_locks_and_parks_waiters_until_the_process_ends() {
        // The stopping flag and blocked siblings live until exit_group. Use a
        // separate test process so parallel tests keep their own live task.
        const CHILD: &str = "IKERNEL_TEST_EXIT_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let current = std::thread::current();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", current.name().unwrap(), "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success() && stderr.contains("exit checked"), "{stderr} {:?}", output.status);
            return;
        }

        // SAFETY: bound failures in this dedicated subprocess.
        unsafe { libc::alarm(5) };
        shm::init();
        ipc::init(27);
        init_first(27);
        let sem = ipc::semaphore_create(0);
        let (entered, ready) = std::sync::mpsc::channel();
        let waiting = entered.clone();
        std::thread::spawn(move || {
            let _ = ipc::semaphore_wait_with(sem, -1, None, |word, seq, left, interrupted| {
                waiting.send(()).unwrap();
                shm::wait(word, seq, left, interrupted)
            });
            stay_if_ending();
            panic!("semaphore waiter returned to guest during exit");
        });
        static OUTER: shm::Lock = shm::Lock::new();
        static DEFERRED: AtomicU32 = AtomicU32::new(0);
        std::thread::spawn(move || {
            let outer = shm::Hold::new(&OUTER);
            entered.send(()).unwrap();
            assert!(shm::wait(&shm::DRAIN_STARTED, 0, 1_000_000_000, None));
            // A nested arena operation must still finish, and the deferred
            // wake must run after unlock but before the holder parks.
            shm::free(shm::alloc(128));
            let deferred = shm::defer_exit();
            drop(outer);
            shm::wake_all(&DEFERRED);
            drop(deferred);
            panic!("sibling resumed past the last deferred wake");
        });
        ready.recv().unwrap();
        ready.recv().unwrap();
        on_exit(42 << 8);
        assert_eq!(OUTER.s_.load(Ordering::Acquire), 0);
        assert_eq!(DEFERRED.load(Ordering::Acquire), 1);
        std::thread::spawn(|| on_exit(99 << 8));
        loop {
            let parked = shm::PARKED.load(Ordering::Acquire);
            if parked >= 3 {
                break;
            }
            assert!(shm::wait(&shm::PARKED, parked, 1_000_000_000, None));
        }
        // SAFETY: all guest siblings are now parked. A real fork must
        // clear both exit markers before the first shared lock acquisition.
        unsafe {
            assert_eq!((*self_ptr()).status, 42 << 8);
            let pid = fork_guest();
            assert!(pid >= 0);
            if pid == 0 {
                libc::alarm(2);
                stay_if_ending();
                drop(shm::Hold::new(&OUTER));
                libc::_exit(0);
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            assert_eq!(status, 0);
        }
        eprintln!("exit checked");
    }

    #[test]
    fn display_start_24c69_waits_only_for_the_first_chrono_launch_without_restarting_backboard() {
        let chrono = &DISPLAY_CLIENTS
            [display_client_index(c"/System/Library/PrivateFrameworks/ChronoCore.framework/Support/chronod").unwrap()];
        let calls = &DISPLAY_CLIENTS[display_client_index(
            c"/System/Library/PrivateFrameworks/TelephonyUtilities.framework/callservicesd",
        )
        .unwrap()];
        assert_eq!(display_startup(c"24C69", chrono), Some(DisplayStartup::Wait));
        assert_eq!(display_startup(c"24C69", calls), None);
        assert_eq!(display_startup(c"24B156", chrono), Some(DisplayStartup::WaitAndRecover));
        assert_eq!(display_startup(c"24B156", calls), Some(DisplayStartup::Wait));
        assert_eq!(display_startup(c"24A446", chrono), None);
        assert_eq!(display_startup(c"", chrono), None);
        let start = DisplayStart::default();
        assert_eq!(start.wait_once(0), Some(false));
        start.ready();
        assert_eq!(start.wait_once(chrono.timeout_ns), None);
    }

    #[test]
    fn display_start_only_for_stock_clients_with_independent_first_launches() {
        let chrono =
            display_client_index(c"/System/Library/PrivateFrameworks/ChronoCore.framework/Support/chronod").unwrap();
        let calls =
            display_client_index(c"/System/Library/PrivateFrameworks/TelephonyUtilities.framework/callservicesd")
                .unwrap();
        assert_eq!(DISPLAY_CLIENTS[chrono].timeout_ns, 18_000_000_000);
        assert_eq!(DISPLAY_CLIENTS[calls].timeout_ns, 12_000_000_000);
        let starts: [DisplayStart; DISPLAY_CLIENTS.len()] = Default::default();
        assert_eq!(starts[chrono].wait_once(0), Some(false));
        assert_eq!(starts[calls].wait_once(0), Some(false));
        assert_eq!(starts[chrono].wait_once(0), None);
        assert_eq!(starts[calls].wait_once(0), None);
        for other in [
            c"/usr/libexec/backboardd",
            c"/sbin/launchd",
            c"/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
            c"/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenterMobileHelper",
            c"/Applications/Other.app/chronod",
            c"/Applications/Other.app/callservicesd",
        ] {
            assert_eq!(display_client_index(other), None);
        }
    }

    #[test]
    fn display_start_skips_ready_display_and_never_retries_a_timeout() {
        let ready = DisplayStart::default();
        ready.ready();
        assert_eq!(ready.wait_once(0), None);
        let headless = DisplayStart::default();
        assert_eq!(headless.wait_once(0), Some(false));
        assert_eq!(headless.wait_once(0), None);
        assert!(!headless.wait_again(0));
        headless.ready();
        assert!(headless.wait_again(0));
        assert_eq!(headless.wait_once(0), None);
    }

    #[test]
    fn display_start_handles_worker_racing_the_first_client() {
        let start = DisplayStart::default();
        std::thread::scope(|scope| {
            let client = scope.spawn(|| start.wait_once(1_000_000_000));
            start.ready();
            assert_ne!(client.join().unwrap(), Some(false));
        });
        assert_eq!(start.wait_once(0), None);
    }

    #[test]
    fn native_sapd_only_supplies_the_mescal_client_to_catalog_programs() {
        for target in [
            b"/Applications/AppStore.app/AppStore".as_slice(),
            b"/Applications/Stocks.app/Stocks",
            b"/private/preboot/Cryptexes/OS/Applications/Stocks.app/Stocks",
            b"/System/Cryptexes/OS/Applications/Stocks.app/Stocks",
            b"/System/Cryptexes/OS/Applications/Weather.app/Weather",
            b"/Applications/Weather.app/Extensions/WeatherFace.appex/WeatherFace",
            b"/Applications/Weather.app/Extensions/WeatherWidget.appex/WeatherWidget",
            b"/System/Cryptexes/OS/Applications/Weather.app/Extensions/WeatherFace.appex/WeatherFace",
            b"/System/Library/PrivateFrameworks/AppStoreDaemon.framework/Support/appstored",
        ] {
            assert!(mescal_client(target, true));
            assert!(!mescal_client(target, false));
        }
        for other in [
            b"/usr/libexec/akd".as_slice(),
            b"/usr/libexec/mobileactivationd",
            b"/usr/libexec/fairplayd.H2",
            b"/tmp/appstored",
            b"/var/mobile/Containers/Bundle/Application/foo/AppStore.app/AppStore",
            b"/var/mobile/Containers/Bundle/Application/foo/Stocks.app/Stocks",
            b"/Applications/Stocks.app/Stocks.old",
            b"/Applications/Stocks.app/PlugIns/StocksDiagnosticExtension.appex/StocksDiagnosticExtension",
            b"/Applications/Music.app/Music.old",
            b"/usr/libexec/locationd",
        ] {
            assert!(!mescal_client(other, true));
        }
        let entry = merge_dyld_insert_entry(b"/a.dylib", kMescalDylibPath.to_bytes());
        let value = &entry[kDyldInsertPrefix.len()..entry.len() - 1];
        assert!(value.starts_with(b"/a.dylib:"));
        assert_eq!(merge_dyld_insert_entry(value, kMescalDylibPath.to_bytes()), entry);
    }

    // set_root changes process-wide state. Keep each fixture that replaces it
    // in a fresh process so it cannot invalidate the path tests' shared root.
    pub(crate) fn isolated_guest_root(name: &str) -> bool {
        const CHILD: &str = "IKERNEL_TEST_GUEST_ROOT";
        if std::env::var(CHILD).as_deref() == Ok(name) {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(CHILD, name)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        false
    }

    #[test]
    fn a_script_goes_between_its_interpreter_and_the_callers_arguments() {
        let words = |argv: &[&CStr], script: &[&CStr]| {
            let target =
                Target { path: c"/bin/sh".to_owned(), script_args: script.iter().map(|&w| w.to_owned()).collect() };
            let mut guest: Vec<u64> = argv.iter().map(|w| w.as_ptr() as u64).collect();
            guest.push(0);
            // SAFETY: an array of live strings, ended by a null; what comes back is freed once.
            unsafe {
                let out = script_argv(copy_strings(guest.as_ptr() as u64, &[]), &target);
                let all = (0..).map(|i| *out.add(i)).take_while(|s| !s.is_null());
                let all: Vec<String> = all.map(|s| CStr::from_ptr(s).to_str().unwrap().to_owned()).collect();
                free_strings(out);
                all.join(" ")
            }
        };
        assert_eq!(words(&[c"run", c"1"], &[]), "run 1");
        assert_eq!(words(&[c"run", c"1", c"2"], &[c"/bin/sh", c"-e", c"/w/run"]), "/bin/sh -e /w/run 1 2");
        assert_eq!(words(&[], &[c"/bin/sh", c"/w/run"]), "/bin/sh /w/run");
    }

    #[test]
    fn a_relative_program_is_looked_for_where_the_actions_lead() {
        if !isolated_guest_root("proc::tests::a_relative_program_is_looked_for_where_the_actions_lead") {
            return;
        }
        let root = std::env::temp_dir().join(format!("ikernel-spawn-cwd-{}", std::process::id()));
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        path::set_root(&CString::new(root.to_str().unwrap()).unwrap());
        let actions = |dirs: &[(c_int, &[u8])]| {
            let mut fa = vec![0u8; 8 + dirs.len() * 1040];
            fa[4..8].copy_from_slice(&(dirs.len() as c_int).to_ne_bytes());
            for (i, (ty, dir)) in dirs.iter().enumerate() {
                let act = &mut fa[8 + i * 1040..];
                act[..4].copy_from_slice(&ty.to_ne_bytes());
                act[8..8 + dir.len()].copy_from_slice(dir);
            }
            // SAFETY: the array has the layout spawn_cwd reads.
            unsafe { spawn_cwd(fa.as_ptr() as u64) }
        };
        assert_eq!(actions(&[(1, b"/gone")]), Ok(None), "no CHDIR");
        assert_eq!(actions(&[(5, b"/a"), (2, b""), (5, b"b")]), Ok(Some(c"/a/b".to_owned())));
        assert_eq!(actions(&[(5, b"/a"), (5, b"gone")]), Err(d::ENOENT_));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn checked_exec_path_selects_the_installed_gnss_bridge() {
        use std::ffi::CString;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        if !isolated_guest_root("proc::tests::checked_exec_path_selects_the_installed_gnss_bridge") {
            return;
        }

        use crate::gnss::{kGpsdPath, kIkernelGpsdPath};
        let base = std::env::temp_dir().join(format!("ikernel-gpsd-{}", std::process::id()));
        let root = base.join("root");
        let libexec = root.join("usr/libexec");
        fs::create_dir_all(&libexec).unwrap();
        path::set_root(&CString::new(root.as_os_str().as_encoded_bytes()).unwrap());
        let sock = base.join("gnss.sock");
        crate::gnss::set_socket(&CString::new(sock.as_os_str().as_encoded_bytes()).unwrap());

        let stock = libexec.join("gpsd");
        let bridge = libexec.join("ikernel-gpsd");
        for executable in [&stock, &bridge] {
            fs::write(executable, []).unwrap();
            fs::set_permissions(executable, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let checked_exec_path = |path: &CStr| exec_target(path, None).map(|t| t.path);
        assert_eq!(checked_exec_path(kGpsdPath), Ok(kGpsdPath.to_owned()));
        let _listener = UnixListener::bind(&sock).unwrap();
        assert_eq!(checked_exec_path(kGpsdPath), Ok(kIkernelGpsdPath.to_owned()));
        fs::remove_file(stock).unwrap();
        assert_eq!(checked_exec_path(kGpsdPath), Ok(kIkernelGpsdPath.to_owned()));
        fs::set_permissions(bridge, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(checked_exec_path(kGpsdPath), Err(d::ENOENT_));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn compositor_and_apps_get_ca_disable_apt_while_vsync_is_on() {
        assert!(wants_ca_disable_apt(b"/usr/libexec/backboardd", true));
        assert!(wants_ca_disable_apt(b"backboardd", true));
        assert!(!wants_ca_disable_apt(b"/usr/libexec/backboardd", false), "IKERNEL_VSYNC=0: the rollback");
        assert!(wants_ca_disable_apt(b"/System/Library/CoreServices/SpringBoard.app/SpringBoard", true));
        assert!(wants_ca_disable_apt(b"/Applications/Preferences.app/Preferences", true));
        assert!(!wants_ca_disable_apt(
            b"/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex/MercuryPosterExtension",
            true
        ));
        assert!(!wants_ca_disable_apt(b"/sbin/launchd", true));
        assert!(!wants_ca_disable_apt(b"/usr/libexec/backboardd.old", true));
        assert_eq!(kCaDisableAptEnv.to_bytes(), b"CA_DISABLE_APT=1");
    }

    #[test]
    fn camera_zoom_is_confined_to_the_camera_app_and_installed_file() {
        let camera = b"/Applications/Camera.app/Camera";
        let normalized_camera = b"/System/Cryptexes/OS/Applications/Camera.app/Camera";
        let expected = Some(kCameraZoomDylibPath.to_bytes());
        assert_eq!(wants_camera_zoom(camera, true), expected);
        assert_eq!(wants_camera_zoom(normalized_camera, true), expected);
        assert_eq!(wants_camera_zoom(b"/private/preboot/Cryptexes/OS/Applications/Camera.app/Camera", true), expected);
        assert_eq!(wants_camera_zoom(camera, false), None);
        assert_eq!(wants_camera_zoom(b"/Applications/Camera.app/CameraHelper", true), None);
        assert_eq!(wants_camera_zoom(b"/Applications/Other.app/Camera", true), None);
        assert_eq!(wants_camera_zoom(b"/Applications/Camera.app/PlugIns/CameraWidget.appex/CameraWidget", true), None);
        assert_eq!(wants_camera_zoom(b"/System/Library/CoreServices/SpringBoard.app/SpringBoard", true), None);
    }
    #[test]
    fn springboard_gets_ultra_island_dylib_merged_cleanly_when_present() {
        if !isolated_guest_root("proc::tests::springboard_gets_ultra_island_dylib_merged_cleanly_when_present") {
            return;
        }
        assert_eq!(
            wants_ultra_island_dylib(b"/System/Library/CoreServices/SpringBoard.app/SpringBoard", true),
            Some(kUltraIslandDylibPath.to_bytes())
        );
        assert_eq!(wants_ultra_island_dylib(b"/System/Library/CoreServices/SpringBoard.app/SpringBoard", false), None);
        assert_eq!(wants_ultra_island_dylib(b"/usr/libexec/backboardd", true), None);

        // Fresh injection when launchd stripped DYLD_INSERT_LIBRARIES.
        let guest_plain = [c"ONEIOS_ULTRA_MODEL=SM-S928B".as_ptr() as u64, 0];
        let extra = [c"CA_HEARTBEAT_RATE=120".as_ptr(), kCaDisableAptEnv.as_ptr()];
        unsafe {
            let envp = copy_env_strings(guest_plain.as_ptr() as u64, &extra, &[kUltraIslandDylibPath.to_bytes()]);
            let mut entries = Vec::new();
            let mut p = envp;
            while !(*p).is_null() {
                entries.push(CStr::from_ptr(*p).to_bytes().to_vec());
                p = p.add(1);
            }
            assert_eq!(
                entries,
                vec![
                    b"ONEIOS_ULTRA_MODEL=SM-S928B".to_vec(),
                    b"CA_HEARTBEAT_RATE=120".to_vec(),
                    b"CA_DISABLE_APT=1".to_vec(),
                    b"DYLD_INSERT_LIBRARIES=/usr/local/lib/liboneios-ultra-island.dylib".to_vec(),
                ]
            );
            assert_eq!(
                find_env_value(envp, b"ONEIOS_ULTRA_MODEL=").map(|v| CStr::from_ptr(v).to_bytes()),
                Some(&b"SM-S928B"[..])
            );
            free_strings(envp);
        }

        // Merges into an existing DYLD_INSERT_LIBRARIES without duplicating or shadowing,
        // and preserves an explicit guest CA_DISABLE_APT=0 override.
        let guest_existing =
            [c"DYLD_INSERT_LIBRARIES=/usr/lib/libfoo.dylib".as_ptr() as u64, c"CA_DISABLE_APT=0".as_ptr() as u64, 0];
        unsafe {
            let envp = copy_env_strings(guest_existing.as_ptr() as u64, &extra, &[kUltraIslandDylibPath.to_bytes()]);
            let mut entries = Vec::new();
            let mut p = envp;
            while !(*p).is_null() {
                entries.push(CStr::from_ptr(*p).to_bytes().to_vec());
                p = p.add(1);
            }
            assert_eq!(
                entries,
                vec![
                    b"DYLD_INSERT_LIBRARIES=/usr/lib/libfoo.dylib:/usr/local/lib/liboneios-ultra-island.dylib".to_vec(),
                    b"CA_DISABLE_APT=0".to_vec(),
                    b"CA_HEARTBEAT_RATE=120".to_vec(),
                ]
            );
            free_strings(envp);
        }

        // Idempotent when already listed.
        assert_eq!(
            merge_dyld_insert_entry(
                b"/a.dylib:/usr/local/lib/liboneios-ultra-island.dylib",
                kUltraIslandDylibPath.to_bytes()
            ),
            b"DYLD_INSERT_LIBRARIES=/a.dylib:/usr/local/lib/liboneios-ultra-island.dylib\0"
        );

        // Guest-root existence probe resolves /usr/local/lib/liboneios-ultra-island.dylib under the root.
        let base = std::env::temp_dir().join(format!("oneios-ultra-island-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("usr/local/lib")).unwrap();
        let root_c = std::ffi::CString::new(base.to_string_lossy().as_bytes()).unwrap();
        path::set_root(&root_c);
        assert!(!ultra_island_dylib_exists(), "absent dylib must not be injected");
        std::fs::write(base.join("usr/local/lib/liboneios-ultra-island.dylib"), b"dylib").unwrap();
        assert!(ultra_island_dylib_exists(), "readable regular dylib in guest root triggers injection");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn ui_sched_mismatch_ignores_uclamp_where_it_is_refused() {
        let tier = UiSchedTier::CompositorOrShell;
        let other = crate::sys::SCHED_OTHER as u32;
        let nice_only = SchedReadback { policy: other, nice: -8, util_min: 0 };
        assert!(!ui_sched_mismatch(nice_only, tier, false), "no CAP_SYS_NICE: nice took, xnuhost mirrors uclamp");
        assert!(ui_sched_mismatch(nice_only, tier, true));
        assert!(!ui_sched_mismatch(SchedReadback { policy: other, nice: -8, util_min: 768 }, tier, true));
        assert!(ui_sched_mismatch(SchedReadback { policy: other, nice: 0, util_min: 0 }, tier, false), "nice failed");
        assert!(ui_sched_mismatch(SchedReadback { policy: 1, nice: -8, util_min: 0 }, tier, false), "never realtime");
    }

    #[test]
    fn signal_mapping_and_wait_status() {
        assert_eq!(darwin_signal_to_linux(7), 0);
        assert_eq!(darwin_signal_to_linux(29), 0);
        assert_eq!(darwin_signal_to_linux(10), libc::SIGBUS);
        assert_eq!(darwin_signal_to_linux(17), libc::SIGSTOP);
        assert_eq!(darwin_signal_to_linux(19), libc::SIGCONT);
        assert_eq!(darwin_signal_to_linux(20), libc::SIGCHLD);
        assert_eq!(darwin_signal_to_linux(30), libc::SIGUSR1);
        assert_eq!(darwin_signal_to_linux(31), libc::SIGUSR2);
        assert_eq!(darwin_signal_to_linux(libc::SIGKILL), libc::SIGKILL);

        assert_eq!(linux_signal_to_darwin(libc::SIGBUS), 10);
        assert_eq!(linux_signal_to_darwin(libc::SIGSTOP), 17);
        assert_eq!(linux_signal_to_darwin(libc::SIGCONT), 19);
        assert_eq!(linux_signal_to_darwin(libc::SIGCHLD), 20);
        assert_eq!(linux_signal_to_darwin(libc::SIGUSR1), 30);
        assert_eq!(linux_signal_to_darwin(libc::SIGUSR2), 31);
        assert_eq!(linux_signal_to_darwin(0), 0);
        assert_eq!(linux_signal_to_darwin(libc::SIGKILL), libc::SIGKILL);

        // WIFEXITED(0x2a00) unchanged
        assert_eq!(wait_status_to_darwin(0x2a00), 0x2a00);
        // WIFSIGNALED(SIGUSR1) -> Darwin 30, preserving core-dump bit 0x80
        assert_eq!(wait_status_to_darwin(libc::SIGUSR1 | 0x80), 30 | 0x80);
        // WIFSTOPPED(SIGSTOP) -> (17 << 8) | 0x7f
        assert_eq!(wait_status_to_darwin((libc::SIGSTOP << 8) | 0x7f), (17 << 8) | 0x7f);
    }

    #[test]
    fn protected_and_meminfo_helpers() {
        assert!(protected_daemon(b"/usr/libexec/idroid-installd"));
        assert!(protected_daemon(b"/usr/libexec/cameracaptured"));
        assert!(protected_daemon(b"/System/Library/CoreServices/SpringBoard.app/SpringBoard"));
        assert!(protected_daemon(b"/usr/libexec/containermanagerd"));
        assert!(!protected_daemon(b"/usr/libexec/some-other-daemon"));

        assert_eq!(parse_meminfo_kb(b"MemTotal:       11738624 kB\n", b"MemTotal:"), Some(11738624));
        assert_eq!(parse_meminfo_kb(b"MemAvailable:    4123456 kB\n", b"MemAvailable:"), Some(4123456));
        assert_eq!(parse_meminfo_kb(b"MemFree:          100000 kB\n", b"MemAvailable:"), None);
    }

    #[test]
    fn guest_kills_preserve_parent_reason_and_external_kills_stay_unattributed() {
        use std::process::{Command, Stdio};

        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(42);
        let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
        let mut status = 0i32;
        let code = 0x123456788badf00du64;
        assert_eq!(terminate_with_payload(0, 15, code, 0, c""), Sys::fail(d::EINVAL_));
        assert_eq!(terminate_with_payload(-2, 15, code, 0, c""), Sys::fail(d::EINVAL_));
        assert_eq!(child_exit_reason(42), Err(d::EACCES_));
        // SAFETY: isolated fixture, fresh table. Use a guest-range mapping
        // without MAP_FIXED so an occupied address is never overwritten.
        let buf = unsafe {
            libc::mmap(
                vm::kGuestLo as *mut c_void,
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert!(vm::range_in_guest(buf as u64, 4096));
        for (idx, expected) in
            [Some((15, code)), Some((2, 9)), Some((1, 1)), Some((2, 9)), None].into_iter().enumerate()
        {
            let mut child = Command::new("cat").stdin(Stdio::piped()).spawn().unwrap();
            let host = child.id() as i32;
            // SAFETY: fresh slot or one reaped in the previous iteration.
            unsafe {
                let p = addr_of_mut!((*table_ptr()).procs[1]);
                ptr::write_bytes(p, 0, 1);
                (*p).used = true;
                (*p).pid = 133;
                (*p).ppid = 42;
                (*p).pgid = 133;
                (*p).task_gone = true;
                (*p).host_pid = host;
                set_comm(self_ptr(), c"/usr/libexec/runningboardd");
            }
            assert_eq!(child_exit_reason(133), Err(d::ENOENT_));
            assert_eq!(send_kill(133, Some(host + 1), KillRequest::jetsam()), Err(d::ESRCH_));
            assert_eq!(set_jetsam_priority(133, 100), Sys::ok(0));
            assert_eq!(
                send_kill_if(133, Some(host), KillRequest::jetsam(), |p| reclaim_band(p) <= 30),
                Err(d::EAGAIN_)
            );
            assert!(child.try_wait().unwrap().is_none());
            match idx {
                0 => assert_eq!(
                    crate::bsd::bsd(&mut ctx, crate::gen::B_terminate_with_payload, &[133, 15, code, 0, 0, 0, 0x201]),
                    Sys::ok(0)
                ),
                1 => assert_eq!(kill(&mut ctx, &[(-133i32) as u64, 9, 0]), Sys::ok(0)),
                2 => send_kill(133, Some(host), KillRequest::jetsam()).unwrap(),
                3 => assert_eq!(kill(&mut ctx, &[133, 9, 0]), Sys::ok(0)),
                _ => child.kill().unwrap(),
            }
            // SAFETY: wait for this test child, leaving it for the guest reaper.
            unsafe {
                let mut si = core::mem::zeroed();
                assert_eq!(libc::waitid(libc::P_PID, host as _, &mut si, libc::WEXITED | libc::WNOWAIT), 0);
            }
            assert!(!poll_children());
            assert!(take_child_exited());
            assert!(!poll_children());
            assert!(!take_child_exited());
            assert_eq!(child_exit_reason(133).ok().map(|r| (r.namespace, r.code)), expected);
            if idx == 0 {
                let reason = child_exit_reason(133).unwrap();
                assert_eq!(reason.sender, 42);
                assert_eq!(cbuf(&reason.comm), c"runningboardd");
                assert_eq!(reason.flags, 5);
                let query =
                    |ctx: &mut Ctx, flavor, cap| crate::bsd_proc::proc_info(ctx, &[2, 133, flavor, 0, buf as u64, cap]);
                assert_eq!(query(&mut ctx, 25, 23), Sys::fail(d::ENOMEM_));
                assert_eq!(query(&mut ctx, 25, 24), Sys::ok(24));
                assert_eq!(query(&mut ctx, 24, 32), Sys::fail(d::ENOMEM_));
                // SAFETY: the mapping is writable and covers the packed 32-byte structure.
                unsafe {
                    let b = buf.cast::<u8>();
                    assert_eq!(b.cast::<u32>().read_unaligned(), 15);
                    assert_eq!(b.add(4).cast::<u64>().read_unaligned(), code);
                    assert_eq!(b.add(12).cast::<u64>().read_unaligned(), 5);
                    b.add(24).cast::<u64>().write_unaligned(buf as u64 + 32);
                    assert_eq!(query(&mut ctx, 24, 32), Sys::ok(32));
                    assert_eq!(b.add(20).cast::<u32>().read_unaligned(), 0);
                    assert_eq!(b.add(24).cast::<u64>().read_unaligned(), buf as u64 + 32);
                }
            }
            assert_eq!(wait4(&mut ctx, &[133, ptr::addr_of_mut!(status) as u64, 0, 0]), Sys::ok(133));
            assert_eq!(status, libc::SIGKILL);
            assert_eq!(child_exit_reason(133), Err(d::ESRCH_));
        }
        // SAFETY: release the mapping acquired above.
        unsafe { libc::munmap(buf, 4096) };
    }

    #[test]
    fn a_watchdog_kill_asks_the_hung_main_thread_before_it_ends_it() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(42);
        // A stand-in for the hung app: it says that it was asked, and stays alive. It spins, as a shell that blocks in
        // read just after it looked for signals would answer only once the read is over.
        let mut child = Command::new("sh")
            .args(["-c", "trap 'echo asked' PWR; echo up; while :; do :; done"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(out.next().unwrap().unwrap(), "up");
        // SAFETY: this test owns a fresh process table.
        unsafe {
            let p = addr_of_mut!((*table_ptr()).procs[1]);
            ptr::write_bytes(p, 0, 1);
            (*p).used = true;
            (*p).pid = 133;
            (*p).ppid = 42;
            (*p).task_gone = true;
            (*p).host_pid = child.id() as i32;
        }
        let started = std::time::Instant::now();
        assert_eq!(terminate_with_payload(133, 10, WATCHDOG_CODE, 0, c"scene-update"), Sys::ok(0));
        // No handler answered here, so the wait ran out and the kill went ahead.
        assert!(started.elapsed() >= std::time::Duration::from_nanos(STACK_LOG_WAIT_NS as u64));
        assert_eq!(out.next().unwrap().unwrap(), "asked");
        // SAFETY: wait for this test's child, leaving it for the guest reaper.
        unsafe {
            let mut si = core::mem::zeroed();
            assert_eq!(libc::waitid(libc::P_PID, child.id(), &mut si, libc::WEXITED | libc::WNOWAIT), 0);
        }
        assert!(!poll_children());
        assert_eq!(child_exit_reason(133).map(|r| (r.namespace, r.code)), Ok((10, WATCHDOG_CODE)));
        let before = unsafe { (*table_ptr()).stack_logs.load(Ordering::SeqCst) };
        stack_logged();
        // SAFETY: as above.
        assert_ne!(unsafe { (*table_ptr()).stack_logs.load(Ordering::SeqCst) }, before);
        child.wait().unwrap();
    }

    #[test]
    fn ps_reads_one_exec_with_padded_path_whole_arguments_and_stable_process_birth() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        let before = start_time_us();
        init_first(42);
        let start = info_with_path(42, &mut []).unwrap().started_us;
        assert!((before..=start_time_us()).contains(&start));
        let large = std::ffi::CString::new(vec![b'x'; 1023]).unwrap();
        let args = ExecArgs::capture([c"custom name", c"child", c"", large.as_c_str(), c"too late"]);
        publish_exec(c"/bin/ps", [23; 16], args, true);
        let page = crate::vm::test_guest_page();
        let out = page + 64;
        let len = page + 32;
        let ask = |oid: &[i32], target: u64, cap: u64, newp: u64| {
            // SAFETY: the page is private to this test, with disjoint regions for OID, length and data.
            unsafe {
                ptr::copy_nonoverlapping(oid.as_ptr(), page as *mut i32, oid.len());
                (len as *mut u64).write(cap);
            }
            let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
            let r = crate::bsd_sysctl::sysctl(&mut ctx, &[page, oid.len() as u64, target, len, newp, 0]);
            // SAFETY: the size word belongs to this test.
            (r, unsafe { *(len as *const u64) })
        };
        let arg_oid = [1, 49, 42];
        let expected = b"\x03\0\0\0/bin/ps\0custom name\0child\0\0\0";
        assert_eq!(ask(&arg_oid, 0, 0, 0), (Sys::ok(0), expected.len() as u64));
        assert_eq!(ask(&arg_oid, out, 4, 0).0, Sys::fail(d::EINVAL_));
        assert_eq!(ask(&arg_oid, out, 1_048_581, 0).0, Sys::fail(d::EINVAL_));
        assert_eq!(ask(&arg_oid, 1, 1024, 0).0, Sys::fail(d::EFAULT_));
        assert_eq!(ask(&arg_oid, out, 1024, 1).0, Sys::fail(d::EPERM_));
        assert_eq!(ask(&arg_oid, out, 7, 0), (Sys::ok(0), 7));
        // SAFETY: each read copies materialized output from this test's private page.
        let read = |len: usize| unsafe { core::slice::from_raw_parts(out as *const u8, len).to_vec() };
        assert_eq!(read(8), [3, 0, 0, 0, b'/', b'b', b'i', 0]);
        assert_eq!(ask(&arg_oid, out, 1024, 0), (Sys::ok(0), expected.len() as u64));
        assert_eq!(read(expected.len()), expected);
        assert_eq!(assume_identity(501, 20), 0);
        let other_uid = ask(&arg_oid, out, 1024, 0);
        assert_eq!(assume_identity(kAuthIdNone, 0), 0);
        assert_eq!(other_uid.0, Sys::fail(d::EINVAL_));
        publish_image(c"/sbin/foo", [8; 16], true);
        let padded = b"\x01\0\0\0/sbin/foo\0\0\0\0\0\0\0/sbin/foo\0\0";
        assert_eq!(ask(&arg_oid, out, 2048, 0), (Sys::ok(0), padded.len() as u64));
        assert_eq!(read(padded.len()), padded);
        let exact = ExecArgs::capture([large.as_c_str(), c""]);
        assert_eq!((exact.argc, exact.bytes().len()), (1, 1024));
        assert_eq!(ask(&[1, 14, 1, 42], out, 2048, 0), (Sys::ok(0), 648));
        let timeval = read(16);
        assert_eq!(&timeval[..8], &(start / 1_000_000).to_ne_bytes());
        assert_eq!(&timeval[8..], &(start % 1_000_000).to_ne_bytes());
        let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
        assert_eq!(crate::bsd_proc::proc_info(&mut ctx, &[2, 42, 3, 0, out, 136]), Sys::ok(136));
        assert_eq!(read(136)[120..], timeval);
        // SAFETY: this test owns the process table.
        unsafe { (*self_ptr()).exited = true };
        assert_eq!(ask(&arg_oid, out, 1024, 0).0, Sys::fail(d::EINVAL_));
        assert!(exec_snapshot(-1).is_none());
        assert!(exec_snapshot(43).is_none());
    }

    /// iDroid #3329: the list ps and killall read.
    #[test]
    fn kern_proc_lists_the_processes_a_selection_matches() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(42);
        for (slot, pid, pgid, uid, exited) in [(1, 43, 7, 501, false), (2, 44, 7, 0, true), (3, 45, 9, 501, false)] {
            // SAFETY: this test owns a fresh process table.
            unsafe {
                let p = addr_of_mut!((*table_ptr()).procs[slot]);
                ptr::write_bytes(p, 0, 1);
                (*p).used = true;
                (*p).pid = pid;
                (*p).pgid = pgid;
                (*p).host_pid = if pid == 45 { 0 } else { 1 << 30 }; // 45 is being made
                (*p).exited = exited;
                (*p).cred.euid = uid;
            }
        }
        let (oid, out) = (crate::vm::test_guest_page(), crate::vm::test_guest_page());
        let len = out + 4096;
        let ask = |op: i32, arg: i32, old: u64, cap: u64| {
            // SAFETY: this test's own pages.
            unsafe {
                (oid as *mut [i32; 4]).write([1, 14, op, arg]);
                (len as *mut u64).write(cap);
            }
            let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
            let r = crate::bsd_sysctl::sysctl(&mut ctx, &[oid, 4, old, len, 0, 0]);
            // SAFETY: as above.
            let (n, list) = unsafe { (*(len as *const u64), core::slice::from_raw_parts(out as *const u8, 4096)) };
            let pid = |k: usize| i32::from_ne_bytes(list[k * 648 + 40..k * 648 + 44].try_into().unwrap());
            (r, n, (0..(n / 648).min(3) as usize).map(pid).collect::<Vec<_>>(), list[36])
        };
        assert_eq!(ask(0, 0, 0, 0).1, 8 * 648);
        assert_eq!(ask(0, 0, out, 4096).2, [42, 43, 44]);
        let (r, n, pids, stat) = ask(2, 7, out, 4096);
        assert_eq!((r, n, pids, stat), (Sys::ok(0), 2 * 648, vec![43, 44], 2));
        let (_, _, pids, stat) = ask(5, 0, out, 4096);
        assert_eq!((pids, stat), (vec![42, 44], 2));
        assert_eq!(ask(5, 501, out, 4096).2, [43]);
        let (r, n, ..) = ask(0, 0, out, 2 * 648);
        assert_eq!((r, n), (Sys::fail(d::ENOMEM_), 0));
        assert_eq!(ask(3, 1, out, 4096).1, 0);
        // SAFETY: this test's own process.
        unsafe { (*self_ptr()).cred.euid = 501 };
        assert_eq!(ask(0, 0, out, 4096).2, [42]);
        // SAFETY: as above.
        unsafe { (*self_ptr()).cred.euid = 0 };
    }

    /// iDroid #3636 and #3330: waitid's numbers, WNOWAIT, a report that cannot be written, and the children's usage.
    #[test]
    fn waitid_observes_before_it_collects() {
        use crate::gen::*;
        const EXITED: u64 = 4;
        const STOPPED: u64 = 8;
        const CONTINUED: u64 = 16;
        const NOWAIT: u64 = 32;
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(42);
        let call = |num, args: &[u64]| {
            let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
            crate::bsd::bsd(&mut ctx, num, args)
        };
        let start = |slot: usize, pid: i32, pgid: i32, script: &str| {
            let child = std::process::Command::new("/bin/sh").args(["-c", script]).spawn().unwrap();
            // SAFETY: this test owns a fresh process table.
            unsafe {
                let p = addr_of_mut!((*table_ptr()).procs[slot]);
                ptr::write_bytes(p, 0, 1);
                (*p).used = true;
                (*p).pid = pid;
                (*p).ppid = 42;
                (*p).pgid = pgid;
                (*p).host_pid = child.id() as i32;
                (*p).task_gone = true;
                (*p).cred.ruid = 501;
            }
            child.id() as i32
        };
        let page = crate::vm::test_guest_page();
        // SAFETY: the page is this test's own.
        let info = unsafe { &mut *(page as *mut DarwinSigInfo) };
        assert_eq!(call(B_waitid, &[0, 0, page, EXITED]), Sys::fail(d::ECHILD_));
        for bad in [[3, 0, page, EXITED], [1, 0, page, EXITED], [0, 0, page, 0], [0, 0, page, EXITED | 2]] {
            assert_eq!(call(B_waitid, &bad), Sys::fail(d::EINVAL_));
        }

        let host = start(1, 43, 1, "kill -STOP $$; exit 7");
        assert_eq!(call(B_waitid, &[2, 9, page, EXITED]), Sys::fail(d::ECHILD_));
        assert_eq!(call(B_waitid, &[2, 1, page, STOPPED]), Sys::ok(0));
        // Darwin's SIGSTOP is 17.
        assert_eq!((info.signo, info.code, info.pid, info.uid, info.status), (20, libc::CLD_STOPPED, 43, 501, 17));
        assert_eq!(call(B_waitid, &[0, 0, page, EXITED | STOPPED | 1]), Sys::ok(0)); // the stop was taken
                                                                                     // SAFETY: this test's own child.
        unsafe { libc::kill(host, libc::SIGCONT) };
        assert_eq!(call(B_waitid, &[1, 43, page, EXITED | NOWAIT]), Sys::ok(0));
        assert_eq!((info.code, info.status), (libc::CLD_EXITED, 7));
        assert_eq!(call(B_waitid, &[1, 43, 8, EXITED]), Sys::fail(d::EFAULT_));
        *info = DarwinSigInfo::default();
        assert_eq!(call(B_waitid, &[0, 0, page, EXITED | CONTINUED]), Sys::ok(0));
        assert_eq!((info.pid, info.status), (43, 7));
        assert_eq!(call(B_waitid, &[1, 43, page, EXITED]), Sys::fail(d::ECHILD_));

        // The status the table kept, past the 8 bits of the host's.
        start(1, 44, 1, "exit 1");
        // SAFETY: this test's own table.
        unsafe {
            (*table_ptr()).procs[1].exited = true;
            (*table_ptr()).procs[1].status = 0x12345 << 8;
        }
        assert_eq!(call(B_waitid, &[0, 0, page, EXITED]), Sys::ok(0));
        assert_eq!((info.pid, info.status), (44, 0x12345));

        let usage = |who: i64| {
            assert_eq!(call(B_getrusage, &[who as u64, page]), Sys::ok(0));
            // SAFETY: the 144 bytes just written.
            unsafe { *(page as *const libc::rusage) }
        };
        let children = usage(-1);
        assert!(children.ru_maxrss > 64 * 1024 && children.ru_minflt > 0, "{}", children.ru_maxrss);
        assert_eq!(children.ru_maxrss, children_usage().ru_maxrss * 1024);
        assert!(usage(0).ru_maxrss > 1 << 20);
        assert_eq!(call(B_getrusage, &[1, page]), Sys::fail(d::EINVAL_));

        start(1, 45, 1, "exit 3");
        assert_eq!(call(B_wait4, &[45, page, 0, page + 16]), Sys::ok(45));
        // SAFETY: what wait4 just wrote.
        unsafe {
            assert_eq!(*(page as *const i32), 3 << 8);
            let ru = *((page + 16) as *const libc::rusage);
            assert!(ru.ru_minflt > 0);
            assert!(children_usage().ru_minflt >= children.ru_minflt + ru.ru_minflt);
        }
    }

    #[test]
    fn a_process_event_wakes_only_the_watchers_it_concerns() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(1);
        let t = table_ptr();
        // SAFETY: this test owns a fresh process table.
        unsafe {
            for k in 1..5 {
                let p = addr_of_mut!((*t).procs[k]);
                ((*p).used, (*p).pid, (*p).ppid) = (true, 100 + k as i32, if k == 4 { 101 } else { 1 });
            }
        }
        let words = || unsafe {
            let w = |k: usize| (*t).procs[k].wake_seq.load(Ordering::SeqCst);
            [(*t).events.load(Ordering::SeqCst), w(1), w(2), w(3), w(4)]
        };
        // Process 102 follows 104.
        g_self.store(2, Ordering::Relaxed);
        assert!(std::ptr::eq(events_word(), unsafe { &(*t).procs[2].wake_seq }));
        assert_eq!(watch_proc(104).map(|s| (s.slot, s.execs)), Some((4, 0)));
        let exec = || {
            g_self.store(4, Ordering::Relaxed);
            publish_image(c"/usr/bin/next", [0; 16], true);
            g_self.store(2, Ordering::Relaxed);
        };
        exec();
        assert_eq!(words(), [1, 0, 1, 0, 0]);
        // Its state is found by the slot it had, and by its pid where that hint is wrong.
        let mut states = [4, 1].map(|slot| EventState { pid: 104, slot, ..EventState::default() });
        event_states(&mut states);
        assert!(states.iter().all(|s| s.found && s.slot == 4 && s.execs == 1));
        // A host process for it wakes its watcher, and who made it.
        g_self.store(1, Ordering::Relaxed);
        publish_host_pid(4, 104, 0);
        assert_eq!(words(), [2, 1, 2, 0, 0]);
        // Nothing is left of a watch that ends, or of what a slot's previous occupant followed.
        g_self.store(2, Ordering::Relaxed);
        unwatch_proc(104);
        exec();
        assert_eq!(words(), [3, 1, 2, 0, 0]);
        watch_proc(104).unwrap();
        // SAFETY: one thread uses this table.
        unsafe { reset_watch_slot(t, 2) };
        exec();
        assert_eq!(words(), [4, 1, 2, 0, 0]);
        g_self.store(0, Ordering::Relaxed);
    }

    #[test]
    fn executable_uuid_tracks_target_exec_and_reaped_slots() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(42);
        let before = events_word().load(Ordering::SeqCst);
        publish_image(c"/sbin/parent", [42; 16], false);
        // SAFETY: this test owns a fresh process table. Simulate a spawned
        // child and later reuse its slot, as posix_spawn does before exec.
        let spawn = |pid| unsafe {
            let p = addr_of_mut!((*table_ptr()).procs[1]);
            ptr::write_bytes(p, 0, 1);
            (*p).used = true;
            (*p).pid = pid;
            (*p).ppid = 42;
        };
        spawn(43);
        g_self.store(1, Ordering::Relaxed);
        let uuid = *b"0123456789abcdef";
        publish_image(c"/usr/libexec/child", uuid, false);
        assert_eq!(events_word().load(Ordering::SeqCst), before);
        g_self.store(0, Ordering::Relaxed);
        let query = |pid, flavor, out: &mut [u8]| {
            let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
            crate::bsd_proc::proc_info(&mut ctx, &[2, pid, flavor, 0, out.as_mut_ptr() as u64, out.len() as u64])
        };
        let mut unique = [0xee; 56];
        let mut combined = [0xee; 192];
        assert_eq!(query(43, 17, &mut unique[..55]), Sys::fail(d::ENOMEM_));
        assert_eq!(query(43, 18, &mut combined[..191]), Sys::fail(d::ENOMEM_));
        assert_eq!(unique, [0xee; 56]);
        assert_eq!(combined, [0xee; 192]);
        assert_eq!(query(43, 17, &mut unique), Sys::ok(56));
        assert_eq!(query(43, 18, &mut combined), Sys::ok(192));
        assert_eq!(&combined[48..54], b"child\0");
        assert_eq!(combined[136..], unique);
        assert_eq!(unique[..16], uuid);
        assert_eq!(unique[16..24], 43u64.to_ne_bytes());
        assert_eq!(unique[24..32], 42u64.to_ne_bytes());
        assert_eq!(unique[32..36], 1i32.to_ne_bytes());
        assert_eq!(query(0, 17, &mut unique), Sys::ok(56));
        assert_eq!(unique[..16], [42; 16]);

        g_self.store(1, Ordering::Relaxed);
        publish_image(c"/usr/bin/next", [0; 16], true);
        g_self.store(0, Ordering::Relaxed);
        assert_eq!(events_word().load(Ordering::SeqCst), before + 1);
        assert_eq!(query(43, 18, &mut combined), Sys::ok(192));
        assert_eq!(&combined[48..53], b"next\0");
        assert_eq!(combined[136..152], [0; 16]);
        spawn(44);
        assert_eq!(query(43, 17, &mut unique), Sys::fail(d::ESRCH_));
        assert_eq!(query(44, 17, &mut unique), Sys::ok(56));
        assert_eq!(unique[..16], [0; 16]);
    }

    #[test]
    fn process_table_lifecycle() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(1);

        assert_eq!(self_pid(), 1);
        assert_eq!(ppid_of(1), 0);
        assert_eq!(getppid(), Sys::ok(0));
        assert_eq!(task_of_pid(1), 0);
        assert_eq!(task_of_pid(999), -1);
        assert_eq!(memorystatus_level(), 80);

        let hp = unsafe { libc::getpid() };
        assert_eq!(host_pid_of(1), hp);
        assert_eq!(guest_pid_of(hp), 1);
        assert_eq!(guest_pid_of(-99), -1);
        assert_eq!(guest_pid_of_signal_safe(hp), 1);
        assert_eq!(guest_pid_of_signal_safe(-99), -1);
        assert!(!take_child_exited());
        unsafe { (*self_ptr()).child_exited.store(1, Ordering::Release) };
        assert!(take_child_exited());
        assert!(!take_child_exited());

        let mut pids = [0i32; 8];
        assert_eq!(host_pids(&mut pids), 1);
        assert_eq!(pids[0], hp);

        // shared_slot returns stable non-null pointers for known names, null for unknown
        let p1 = shared_slot(c"personas", 32 * 1024);
        assert!(!p1.is_null());
        assert_eq!(shared_slot(c"personas", 32 * 1024), p1);
        assert!(!shared_slot(c"fileports", 64 * 1024).is_null());
        assert!(!shared_slot(c"audit", 16 * 1024).is_null());
        assert!(!shared_slot(c"necp-offers", crate::bsd_net::NECP_OFFER_BYTES).is_null());
        assert!(shared_slot(c"unknown", 64).is_null());

        // PRIO_DARWIN_ROLE, and the task role a task port reads and sets
        assert_eq!(get_darwin_role(0), Sys::ok(0));
        assert_eq!(set_darwin_role(1, 2), Sys::ok(0));
        assert_eq!((get_darwin_role(1), task_role(1, None)), (Sys::ok(2), Some(7)), "DEFAULT");
        assert_eq!(task_role(1, Some(1)), Some(1));
        assert_eq!(get_darwin_role(0), Sys::ok(1), "FOREGROUND");
        assert_eq!(set_darwin_role(1, 8), Sys::fail(d::EINVAL_));
        assert_eq!(set_darwin_role(999, 1), Sys::fail(d::ESRCH_));
        assert_eq!((task_role(999, None), task_role(-1, Some(1))), (None, None));
        assert_eq!(set_darwin_role(0, 0), Sys::ok(0));

        // asid, sandboxed, container, persona
        assert_eq!(asid(), 100000);
        set_asid(100042);
        assert_eq!(asid(), 100042);
        assert_eq!(asid_of_pid(1), 100042);
        set_asid(0);
        assert_eq!(asid(), 100000);

        assert!(!sandboxed(1));
        set_sandboxed();
        assert!(sandboxed(1));

        let mut cbuf_out = [0u8; 64];
        assert!(!container_of_pid(1, &mut cbuf_out));
        set_container(0, c"/var/mobile/Containers/Data/Application/TEST");
        assert!(container_of_pid(0, &mut cbuf_out));
        assert_eq!(cbuf(&cbuf_out), c"/var/mobile/Containers/Data/Application/TEST");
        set_container(1, c"");
        assert!(!container_of_pid(1, &mut cbuf_out));

        // issue_container + consume_container: only matching path promotes pending_container -> container
        issue_container(1, c"relative/path"); // ignored (must start with '/')
        consume_container(c"relative/path");
        assert!(!container_of_pid(1, &mut cbuf_out));
        issue_container(1, c"/Users/test/Library/Containers/App/Data");
        assert!(!container_of_pid(1, &mut cbuf_out));
        consume_container(c"/Users/test/Library/Containers/Other/Data");
        assert!(!container_of_pid(1, &mut cbuf_out));
        consume_container(c"/Users/test/Library/Containers/App/Data");
        assert!(container_of_pid(1, &mut cbuf_out));
        assert_eq!(cbuf(&cbuf_out), c"/Users/test/Library/Containers/App/Data");
        set_container(1, c"");
        assert!(!container_of_pid(1, &mut cbuf_out));

        assert_eq!(persona_of_pid(999), kNoPersona);

        // credentials & assume_identity
        assert!(!assumed_identity());
        assert_eq!(assume_identity(501, 501), 0);
        assert!(assumed_identity());
        unsafe {
            assert_eq!((*cred()).euid, 501);
            assert_eq!((*cred()).egid, 501);
        }
        assert_eq!(assume_identity(502, 502), d::EPERM_);
        assert_eq!(assume_identity(kAuthIdNone, 0), 0);
        assert!(!assumed_identity());
        assert_eq!(assume_identity(kAuthIdNone, 0), d::EPERM_);

        use crate::gen::*;
        // iDroid #3661: root's groups, each once and egid first; 16 in all.
        let call = |num, args: &[u64]| {
            let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
            crate::bsd::bsd(&mut ctx, num, args)
        };
        let groups = |size: u64, out: u64| call(B_getgroups, &[size, out]);
        let page = crate::vm::test_guest_page();
        // SAFETY: the page is this test's own.
        let list = unsafe { &mut *(page as *mut [u32; 32]) };
        assert_eq!(groups(0, 0), Sys::ok(1));
        list[..5].copy_from_slice(&[20, 80, 20, 0, 12]);
        assert_eq!(call(B_setgroups, &[17, page]), Sys::fail(d::EINVAL_));
        assert_eq!(call(B_setgroups, &[5, 8]), Sys::fail(d::EFAULT_));
        assert_eq!(call(B_setgroups, &[5, page]), Sys::ok(0));
        assert_eq!(groups(0, 0), Sys::ok(4));
        assert_eq!(groups(3, page), Sys::fail(d::EINVAL_));
        assert_eq!(groups(16, 8), Sys::fail(d::EFAULT_));
        assert_eq!(groups(16, page), Sys::ok(4));
        assert_eq!(list[..4], [0, 20, 80, 12]);
        assert!(cred_copy().in_group(80) && !cred_copy().in_group(81));
        for (k, gid) in list.iter_mut().enumerate() {
            *gid = 100 + k as u32;
        }
        assert_eq!(call(B_initgroups, &[16, page, 501]), Sys::ok(0));
        assert_eq!(groups(0, 0), Sys::ok(16));
        assert!(cred_copy().in_group(114) && !cred_copy().in_group(115));

        // iDroid #3617: a set-ID call that changes the credential taints until the next exec.
        assert_eq!(call(B_issetugid, &[]), Sys::ok(0));
        assert_eq!(call(B_setuid, &[0]), Sys::ok(0));
        assert_eq!(call(B_issetugid, &[]), Sys::ok(0));
        assert_eq!(call(B_seteuid, &[501]), Sys::ok(0));
        assert_eq!(call(B_issetugid, &[]), Sys::ok(1));
        assert_eq!(call(B_setgroups, &[0, 0]), Sys::ok(0));
        assert_eq!(groups(0, 0), Sys::ok(16));
        assert_eq!(call(B_setuid, &[502]), Sys::fail(d::EPERM_));
        assert_eq!(call(B_seteuid, &[0]), Sys::ok(0));
        assert_eq!(call(B_issetugid, &[]), Sys::ok(1));
        publish_image(c"/sbin/launchd", [42; 16], false);
        assert_eq!(call(B_issetugid, &[]), Sys::ok(0));

        let mut cr = Cred::default();
        assert!(cred_of_pid(1, &mut cr));
        assert_eq!(cr.euid, 0);

        // events_word & event_state & publishing a replacement image
        let w = events_word();
        let before = w.load(Ordering::SeqCst);
        publish_image(c"/sbin/launchd", [42; 16], true);
        assert_eq!(w.load(Ordering::SeqCst), before + 1);
        let state = watch_proc(1).unwrap();
        assert_eq!((state.execs, state.forks, state.exited, state.status), (1, 0, false, 0));
        assert!(watch_proc(999).is_none());

        // pgid / sid queries
        assert_eq!(getpgid(0), Sys::ok(1));
        assert_eq!(getsid(0), Sys::ok(1));
        assert_eq!(pgid_of(1), 1);
        assert_eq!(getpgid(-1), Sys::fail(d::EINVAL_));
        assert_eq!(getsid(999), Sys::fail(d::ESRCH_));

        // suspend_resume / task_suspend_resume
        assert_eq!(suspend_resume(1, true), Sys::ok(0));
        assert_eq!(suspend_resume(1, false), Sys::ok(0));
        assert_eq!(suspend_resume(999, true), Sys::fail(d::ESRCH_));
        assert_eq!(task_suspend_resume(0, true), 0);
        assert_eq!(task_suspend_resume(0, false), 0);
        assert_eq!(task_suspend_resume(42, true), 4);

        // info_of_pid & path_of
        let mut pbuf = [0u8; 64];
        assert!(path_of(1, &mut pbuf));
        assert_eq!(cbuf(&pbuf), c"/sbin/launchd");
        assert!(path_of(1, &mut []));
        let mut info = Info::default();
        assert!(info_of_pid(1, &mut info));
        assert_eq!(cbuf(&info.comm), c"launchd");
        assert_eq!(info.uuid, [42; 16]);
        assert_eq!(info.ppid, 0);
        assert!(!info.exited);

        // guest_env deduplication
        let mut out_env: [*const c_char; kGuestEnvCap] = [null(); kGuestEnvCap];
        unsafe {
            (*g_guest_env.get())[0] = c"FOO=1".as_ptr();
            (*g_guest_env.get())[1] = c"BAR=2".as_ptr();
            (*g_guest_env.get())[2] = c"FOO=3".as_ptr();
        }
        g_nguest_env.store(3, Ordering::Relaxed);
        g_panel_env.store(c"CA_HEARTBEAT_RATE=120".as_ptr() as *mut c_char, Ordering::Relaxed);
        let n = guest_env(c"/sbin/launchd", &mut out_env);
        assert_eq!(n, 3);
        unsafe {
            assert_eq!(CStr::from_ptr(out_env[0]), c"BAR=2");
            assert_eq!(CStr::from_ptr(out_env[1]), c"FOO=3");
            assert_eq!(CStr::from_ptr(out_env[2]), c"CA_HEARTBEAT_RATE=120");
        }
        g_nguest_env.store(0, Ordering::Relaxed);
        g_panel_env.store(null_mut(), Ordering::Relaxed);
    }

    #[test]
    fn ui_sched_tier_boosts_compositor_springboard_and_apps_only() {
        assert_eq!(classify_ui_sched_tier(b"/usr/libexec/backboardd"), UiSchedTier::CompositorOrShell);
        assert_eq!(
            classify_ui_sched_tier(b"/System/Library/CoreServices/SpringBoard.app/SpringBoard"),
            UiSchedTier::CompositorOrShell
        );
        assert_eq!(UiSchedTier::CompositorOrShell.nice(), -8);
        assert_eq!(UiSchedTier::CompositorOrShell.uclamp_min(), 768);

        assert_eq!(classify_ui_sched_tier(b"/Applications/MobileSafari.app/MobileSafari"), UiSchedTier::ForegroundApp);
        assert_eq!(
            classify_ui_sched_tier(b"/private/var/containers/Bundle/Application/UUID/Demo.app/Demo"),
            UiSchedTier::ForegroundApp
        );
        assert_eq!(UiSchedTier::ForegroundApp.nice(), -4);
        assert_eq!(UiSchedTier::ForegroundApp.uclamp_min(), 512);

        // Background poster/widget extensions must not inherit compositor/app boosts.
        assert_eq!(
            classify_ui_sched_tier(
                b"/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex/MercuryPosterExtension"
            ),
            UiSchedTier::BackgroundPoster
        );
        assert_eq!(
            classify_ui_sched_tier(b"/Applications/Weather.app/PlugIns/WeatherWidget.appex/WeatherWidget"),
            UiSchedTier::Default
        );
        assert_eq!(classify_ui_sched_tier(b"/sbin/launchd"), UiSchedTier::Default);
        assert_eq!(UiSchedTier::Default.nice(), 0);
        assert_eq!(UiSchedTier::Default.uclamp_min(), 0);
    }

    #[test]
    fn sapd_compat_classifies_account_store_activation_location_and_fairplay_targets() {
        let all = CompatAvail {
            mescal: true,
            appleid: true,
            activation: true,
            location: true,
            fairplay: true,
            camera_zoom: false,
            ultra_island: false,
        };
        let mut slots: [&'static [u8]; 2] = [b"", b""];

        // Store + Apple ID daemons get colon-joined Mescal + AppleID shims.
        for path in [
            b"/Applications/AppStore.app/AppStore".as_slice(),
            b"/System/Library/Frameworks/Accounts.framework/Support/accountsd",
            b"/System/Library/PrivateFrameworks/AppStoreDaemon.framework/Support/appstored",
            b"/System/Library/PrivateFrameworks/iTunesStore.framework/Support/itunesstored",
            b"/System/Library/PrivateFrameworks/AppleMediaServices.framework/amsaccountsd",
        ] {
            assert_eq!(classify_service_dylibs(path, true, true, all, &mut slots), 2);
            assert_eq!(slots[0], kMescalDylibPath.to_bytes());
            assert_eq!(slots[1], kAppleIdDylibPath.to_bytes());
            assert!(wants_store_download_env(path, true, true, true));
            assert!(!wants_store_download_env(path, true, true, false));
        }

        // AuthKit and CoreADI get only liboneios-appleid.dylib and never ONEIOS_STORE_DOWNLOAD=1.
        for path in [b"/System/Library/PrivateFrameworks/AuthKit.framework/akd".as_slice(), b"/usr/libexec/adid"] {
            assert_eq!(classify_service_dylibs(path, true, true, all, &mut slots), 1);
            assert_eq!(slots[0], kAppleIdDylibPath.to_bytes());
            assert!(!wants_store_download_env(path, true, true, true));
        }

        // Scoped single-purpose shims.
        assert_eq!(classify_service_dylibs(b"/usr/libexec/mobileactivationd", true, true, all, &mut slots), 1);
        assert_eq!(slots[0], kActivationDylibPath.to_bytes());
        assert_eq!(classify_service_dylibs(b"/usr/libexec/locationd", true, true, all, &mut slots), 1);
        assert_eq!(slots[0], kLocationDylibPath.to_bytes());
        assert_eq!(classify_service_dylibs(b"/usr/sbin/fairplayd.H2", true, true, all, &mut slots), 1);
        assert_eq!(slots[0], kFairPlayDylibPath.to_bytes());

        // compat_on=false keeps catalog-only Mescal and drops Apple ID / activation / location shims.
        assert_eq!(classify_service_dylibs(b"/Applications/AppStore.app/AppStore", true, false, all, &mut slots), 1);
        assert_eq!(slots[0], kMescalDylibPath.to_bytes());
        assert_eq!(classify_service_dylibs(b"/usr/libexec/mobileactivationd", true, false, all, &mut slots), 0);

        // User container binaries with a colliding basename are never matched.
        assert_eq!(
            classify_service_dylibs(
                b"/private/var/containers/Bundle/Application/UUID/Fake.app/AppStore",
                true,
                true,
                all,
                &mut slots,
            ),
            0
        );
        assert!(!wants_store_download_env(
            b"/private/var/containers/Bundle/Application/UUID/Fake.app/AppStore",
            true,
            true,
            true,
        ));
    }

    #[test]
    fn ui_sched_readback_stays_sched_other_and_logs_once() {
        let flag = AtomicU32::new(0);
        assert!(sched_log_once(&flag));
        assert!(!sched_log_once(&flag));
        assert!(!sched_log_once(&flag));

        let before = read_current_sched().expect("SYS_sched_getattr must succeed on Linux");
        assert_eq!(before.policy, crate::sys::SCHED_OTHER as u32, "test thread must run under normal CFS");

        // Default tier resets nice=0, uclamp.min=0 and must never switch to realtime.
        apply_ui_sched_tier(b"/sbin/launchd");
        let after = read_current_sched().expect("SYS_sched_getattr must succeed after apply_ui_sched_tier");
        assert_eq!(after.policy, crate::sys::SCHED_OTHER as u32);
        assert_eq!(after.util_min, 0);
    }

    #[test]
    fn backboard_startup_recovery_pre_hid_hang_restarts_once() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(1);
        assert!(!backboard_swaps_ready());

        // Missing backboardd process must not consume the single-restart slot.
        let mut kills = Vec::new();
        assert!(!try_restart_hung_backboard(
            false,
            || None,
            |pid, host, reason| {
                kills.push((pid, host, reason));
                true
            }
        ));
        assert!(kills.is_empty());

        // Live pre-HID hung backboardd restarts immediately once.
        assert!(try_restart_hung_backboard(
            false,
            || Some((42, 4200)),
            |pid, host, reason| {
                kills.push((pid, host, reason));
                true
            }
        ));
        assert_eq!(kills, vec![(42, 4200, BackboardHangReason::BeforeHid)]);

        // Single-restart bound prevents any second restart (pre-HID or post-HID).
        assert!(!try_restart_hung_backboard(
            false,
            || Some((43, 4300)),
            |pid, host, reason| {
                kills.push((pid, host, reason));
                true
            }
        ));
        assert!(!try_restart_hung_backboard(
            true,
            || Some((43, 4300)),
            |pid, host, reason| {
                kills.push((pid, host, reason));
                true
            }
        ));
        assert_eq!(kills.len(), 1);
    }

    #[test]
    fn backboard_startup_recovery_post_hid_zero_swaps_restarts_once_after_grace() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(1);
        backboard_input_started();
        assert!(!backboard_swaps_ready());

        let mut kills = Vec::new();
        // Before the post-HID grace window elapses, do not restart and do not consume the bound.
        assert!(!try_restart_hung_backboard(
            false,
            || Some((51, 5100)),
            |pid, host, reason| {
                kills.push((pid, host, reason));
                true
            }
        ));
        assert!(kills.is_empty());

        // After the bounded post-HID grace window with zero swaps, restart once with AfterHidNoSwap.
        assert!(try_restart_hung_backboard(
            true,
            || Some((51, 5100)),
            |pid, host, reason| {
                kills.push((pid, host, reason));
                true
            }
        ));
        assert_eq!(kills, vec![(51, 5100, BackboardHangReason::AfterHidNoSwap)]);

        // Single-restart bound prevents a second restart even if replacement also stalls.
        assert!(!try_restart_hung_backboard(
            true,
            || Some((52, 5200)),
            |pid, host, reason| {
                kills.push((pid, host, reason));
                true
            }
        ));
        assert_eq!(kills.len(), 1);
    }

    #[test]
    fn backboard_startup_recovery_skips_when_swaps_ready() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(1);
        backboard_input_started();
        backboard_swaps_started();
        assert!(backboard_swaps_ready());

        let mut kills = 0usize;
        assert!(!try_restart_hung_backboard(
            false,
            || Some((60, 6000)),
            |_, _, _| {
                kills += 1;
                true
            }
        ));
        assert!(!try_restart_hung_backboard(
            true,
            || Some((60, 6000)),
            |_, _, _| {
                kills += 1;
                true
            }
        ));
        assert_eq!(kills, 0);
    }
}
