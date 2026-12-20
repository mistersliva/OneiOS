// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/memobj.h, kernel/memobj.cpp (G4). Mach memory entries (named memory objects) shared between processes:
//! each is a backing file in /.ikernel-shm/mem-<id> whose metadata sits in the shared arena.
//!
//! Mutable entries (MAP_MEM_VM_SHARE / NAMED_CREATE) are mapped MAP_SHARED so writes are
//! visible across processes. Immutable CoW snapshot entries (MAP_MEM_VM_COPY / large
//! mach_vm_copy) are always mapped MAP_PRIVATE, and write-protected in the local process
//! until a write occurs (on_write_fault / prepare_write), allowing repeated mach_vm_copy +
//! make_entry(VM_COPY) handoffs (e.g. lsd's 11.5 MiB CSStore) to run zero-copy.

use core::cell::{Cell, UnsafeCell};
use core::ffi::{c_char, c_int, c_ulonglong, c_void, CStr};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};

use crate::global::{find, Global};
use crate::ipc;
use crate::mig::Kobj;
use crate::path;
use crate::proc;
use crate::shm;
use crate::sys::{errno, set_errno};
use crate::vm;

const PROT_NONE: c_int = libc::PROT_NONE;
const PROT_READ: c_int = libc::PROT_READ;
const PROT_WRITE: c_int = libc::PROT_WRITE;
const PROT_EXEC: c_int = libc::PROT_EXEC;
// <asm-generic/mman-common.h>
const MADV_FREE: c_int = 8;

/// A tagged or purgeable named object, or a complete live purgeable allocation
/// exported for sharing. Copies and subranges cannot transfer an object's charge.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ledger {
    #[default]
    kNone = 0,
    kTagged = 1,
    kPurgeable = 2,
}

// An entry (a VM object, in XNU's terms) lives while a port names it or a process has it
// mapped. Ports are counted here; mappings are not (they end with munmap and with a
// process's death), so entries no port names are looked for in the processes' maps from
// time to time and the unmapped ones freed (collect()).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Entry {
    used: bool,
    reserved: bool,  // a growing file gets its blocks at once: two addresses of a process share it
    immutable: bool, // true => CoW snapshot (VM_COPY / vm_copy); clients always map MAP_PRIVATE
    owner: i32,      // host pid of the process that made it
    gen: u32,        // moves with each new reference, reuse and free: what a scan saw is still so if this has not
    // Low 32 bits: the ports naming it (and 1 while it is being made, or pinned for a mapping). High 32 bits: a
    // sequence that moves with file_size, so dropping the last reference never counts a stale size.
    refs: u64,
    size: u64,      // logical size of the object
    file_size: u64, // length of its file, which a mapping past the object's end grows
    ledger: Ledger, // what mach_memory_entry_ownership may give away (memobj.h)
    // One charge per object, independent of how many ports or mappings refer to
    // it. The guest pid is stable across reuse of an IPC task slot.
    charged_pid: i32,
    ledger_tag: i32,
    ledger_flags: i32,
}

const kEntries: usize = 4096;
const kCollectMin: i32 = 1024;
// Entries no port names, and the bytes of their files, that start a scan before kCollectMin entries are in use.
const kDeadCollectStep: i32 = 64;
const kDeadBytesCollectStep: i64 = 32 << 20;
const kSizeSeqStep: u64 = 1 << 32;
// A collector that has held its claim longer than this has died or is stuck: another may scan.
const kCollectClaimNs: i64 = 10_000_000_000;
// A subentry still maps the same backing file. Keep its right to charge the
// complete object separate from that of a full memory-entry port.
pub const VM_PROT_IS_MASK: u32 = 0x40;
const PARTIAL_ENTRY: u64 = 1 << 63;
// A memory entry port's kobject data is the entry's index and, from the bits below: the page a view starts at, the
// protections the port does not give, and the pages of a view. A view has PARTIAL_ENTRY too. The protections are the
// port's as XNU's named entry keeps a protection of its own: an entry made read only of a writable object is the same
// object here. Nothing set there gives all three.
const VIEW_BASE: u32 = 12;
const REFUSED_PROT: u32 = 32;
const VIEW_PAGES: u32 = 35;
const _: () = assert!(kEntries == 1 << VIEW_BASE);

fn entry_index(data: u64) -> u64 {
    data & (kEntries as u64 - 1)
}

/// The entry a port names, whole or partial, without its protection.
fn entry_range(data: u64) -> u64 {
    data & !(7 << REFUSED_PROT)
}

/// Where a port's entry starts in the object, and its length if it is a view of a part.
fn entry_view(data: u64) -> (u64, Option<u64>) {
    if data & PARTIAL_ENTRY == 0 {
        return (0, None);
    }
    let field = |from: u32, to: u32| (data >> from & ((1 << (to - from)) - 1)) * vm::kPage;
    (field(VIEW_BASE, REFUSED_PROT), Some(field(VIEW_PAGES, 63)))
}

/// The name of the pages [base, base + len) of entry id, None where they are too many for it.
fn view_of(id: u64, base: u64, len: u64) -> Option<u64> {
    let (base, pages) = (base / vm::kPage, len / vm::kPage);
    (base >> (REFUSED_PROT - VIEW_BASE) == 0 && pages >> (63 - VIEW_PAGES) == 0)
        .then_some(id | base << VIEW_BASE | pages << VIEW_PAGES | PARTIAL_ENTRY)
}

/// The protections a memory entry port gives.
pub fn entry_prot(data: u64) -> c_int {
    7 & !((data >> REFUSED_PROT) as c_int)
}

/// With the cur_prot of map_entry and map_entry_remote: the low bits are the protection as given, none included.
/// Without it a protection of 0 is the helper's own default (read, and in another task read and write).
pub const kExactProt: c_int = 0x100;

fn wanted_prot(cur_prot: c_int, default: c_int) -> c_int {
    if cur_prot & kExactProt != 0 || cur_prot & 7 != 0 {
        cur_prot & 7
    } else {
        default
    }
}
const kRemoteMaps: usize = 512;
const kRemoteLo: u64 = 0x410000000; // inside unused [kDefaultRangeEnd, kHeapRangeLo) gap
const kRemoteHi: u64 = 0x4f0000000;
const kCowMinSize: u64 = 64 * 1024; // minimum size for zero-copy CoW snapshots
const kHostPage: u64 = 4096;

#[repr(C)]
struct RemoteMap {
    // 0 = free, 1 = pending (holds +1 ref on entry_id), 2 = busy (realizing/cancelling/trimming),
    // 3 = initializing under g->lock.
    state: AtomicU32,
    target_task: AtomicI32,
    entry_id: i32,
    prot: i32,
    addr: AtomicU64,
    end: AtomicU64, // exclusive upper bound (addr + len); trim updates only one endpoint
    offset: u64,
    immutable: bool,
}

#[repr(C)]
struct Table {
    lock: shm::Lock,
    used: AtomicI32,                  // entries in use
    collect_at: AtomicI32,            // collect when `used` reaches this
    dead_entries: AtomicI32,          // used entries no port names
    dead_collect_at: AtomicI32,       // collect when `dead_entries` reaches this
    dead_bytes: AtomicI64,            // bytes of the files of those
    dead_bytes_collect_at: AtomicI64, // collect when `dead_bytes` reaches this
    collect_owner_pid: i32,           // the process scanning now, 0 none
    collect_token: u64,
    collect_started_ns: i64,
    collector: AtomicU32, // shared futex: 0 inline, 1 idle, 2 requested or collecting
    remote_cursor: u64,
    remote_hint: i32,
    entries: [Entry; kEntries],
    remote: [RemoteMap; kRemoteMaps],
}

static g: Global<*mut Table> = Global::new(ptr::null_mut());

#[inline]
fn g_ptr() -> *mut Table {
    // SAFETY: set once in the first process before any fork (ensure_table), then only read.
    unsafe { *g.get() }
}

/// The shared table lock.
#[inline]
fn table_lock() -> &'static shm::Lock {
    // SAFETY: callers check g (or ensure_table ran); the table lives in the shared arena for the process's life.
    unsafe { &(*g_ptr()).lock }
}

/// The shared counters, which are read and moved without the lock.
#[inline]
fn counters() -> &'static Table {
    // SAFETY: callers check g (or ensure_table ran). Only the atomic fields are used through this.
    unsafe { &*g_ptr() }
}

/// __atomic_* on entries[i].refs.
#[inline]
fn refs(i: usize) -> &'static AtomicU64 {
    // SAFETY: an aligned u64 in the shared table, accessed atomically as the C++ does.
    unsafe { AtomicU64::from_ptr(ptr::addr_of_mut!((*g_ptr()).entries[i].refs)) }
}

#[inline]
fn file_size(i: usize) -> &'static AtomicU64 {
    // SAFETY: as refs().
    unsafe { AtomicU64::from_ptr(ptr::addr_of_mut!((*g_ptr()).entries[i].file_size)) }
}

/// The ports naming entry i.
fn ports(i: usize) -> u32 {
    refs(i).load(Ordering::Acquire) as u32
}

/// One more reference to entry i. Lock held; the caller checked that the entry is in use.
fn add_ref_locked(i: usize) {
    if refs(i).fetch_add(1, Ordering::AcqRel) as u32 == 0 {
        counters().dead_bytes.fetch_sub(file_size(i).load(Ordering::Relaxed) as i64, Ordering::AcqRel);
        counters().dead_entries.fetch_sub(1, Ordering::AcqRel);
    }
    // SAFETY: g->lock held.
    unsafe { (*g_ptr()).entries[i].gen = (*g_ptr()).entries[i].gen.wrapping_add(1) };
}

/// One reference less. Takes no lock and is async-signal-safe: port_gone runs under the IPC lock, on_remote_fault in a
/// SIGSEGV handler.
fn drop_ref(i: usize) {
    if g_ptr().is_null() || i == 0 || i >= kEntries {
        return;
    }
    let (refs, table) = (refs(i), counters());
    let mut state = refs.load(Ordering::Acquire);
    loop {
        match state as u32 {
            0 => return,
            1 => {}
            _ => match refs.compare_exchange_weak(state, state - 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return,
                Err(now) => {
                    state = now;
                    continue;
                }
            },
        }
        // Counted before the reference goes, so that whoever takes the entry up again or frees it never subtracts
        // first. The file growing meanwhile moves the sequence, and the exchange fails.
        let bytes = file_size(i).load(Ordering::Acquire) as i64;
        table.dead_entries.fetch_add(1, Ordering::AcqRel);
        table.dead_bytes.fetch_add(bytes, Ordering::AcqRel);
        match refs.compare_exchange(state, state - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(now) => state = now,
        }
        table.dead_bytes.fetch_sub(bytes, Ordering::AcqRel);
        table.dead_entries.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Raw pointer to remote slot `i` in the shared table (avoids aliasing `&mut Table` with concurrent atomics/lock).
#[inline]
fn remote_slot(i: usize) -> *mut RemoteMap {
    // SAFETY: callers check g (or ensure_table ran) and i < kRemoteMaps.
    unsafe { ptr::addr_of_mut!((*g_ptr()).remote[i]) }
}

// Per-process cache of memory-entry mappings and write-protected CoW snapshot ranges.
// Protected by an async-signal-safe spinlock that is NEVER held across guest memory
// dereferences, so on_write_fault() can safely acquire it from SIGSEGV context.
#[derive(Clone, Copy, Default)]
struct LocalMap {
    lo: u64,
    hi: u64,
    entry_id: c_int,  // > 0: mem-<entry_id>; 0: transient write guard; -1: anonymous purgeable allocation
    file_off: u64,    // offset into mem-<entry_id>, or the anonymous allocation generation
    orig_prot: c_int, // logical guest protection
    cow_ro: bool,     // true => host mapping is write-protected (orig_prot & ~PROT_WRITE)
    shared: bool,     // true => MAP_SHARED on mutable mem-<entry_id>
    immutable: bool,  // true => entry_id is an immutable CoW snapshot
}

#[allow(clippy::too_many_arguments)]
const fn lm(
    lo: u64,
    hi: u64,
    entry_id: c_int,
    file_off: u64,
    orig_prot: c_int,
    cow_ro: bool,
    shared: bool,
    immutable: bool,
) -> LocalMap {
    LocalMap { lo, hi, entry_id, file_off, orig_prot, cow_ro, shared, immutable }
}

const kLocalMaps: usize = 512;
const ANON_PURGEABLE: c_int = -1;
static PURGEABLE_GENERATION: AtomicU64 = AtomicU64::new(1);
const kEmptyLocal: LocalMap = lm(0, 0, 0, 0, 0, false, false, false);
static g_local: Global<[LocalMap; kLocalMaps]> = Global::new([kEmptyLocal; kLocalMaps]);
static g_local_used: Global<usize> = Global::new(0);
static g_local_lock: AtomicBool = AtomicBool::new(false);
static g_local_count: AtomicU32 = AtomicU32::new(0);
static g_cow_count: AtomicU32 = AtomicU32::new(0);

// Several image workers can fault on different bands of the same CoW snapshot before
// the first handler restores its permissions. Keep a bounded history under LocalGuard
// so each peer can replay that pending store once, even after the last guard is gone.
// These records never change permissions or participate in snapshot reuse.
const kRestored: usize = 8;
#[derive(Clone, Copy, Default)]
struct RestoredWrite {
    lo: u64,
    hi: u64,
    generation: u64,
}
const EMPTY_RESTORED: RestoredWrite = RestoredWrite { lo: 0, hi: 0, generation: 0 };
static g_restored: Global<[RestoredWrite; kRestored]> = Global::new([EMPTY_RESTORED; kRestored]);
static g_restored_generation: AtomicU64 = AtomicU64::new(0);
static g_has_restored: AtomicBool = AtomicBool::new(false);
thread_local! {
    static tls_restored: [Cell<u64>; kRestored] = const { [const { Cell::new(0) }; kRestored] };
}

struct LocalGuard;
impl LocalGuard {
    fn invalidate_restored(&mut self, lo: u64, hi: u64) {
        if !g_has_restored.load(Ordering::Relaxed) {
            return;
        }
        let mut any = false;
        // SAFETY: the same process-local lock protects mappings and their restorations.
        for r in unsafe { &mut *g_restored.get() } {
            if lo < r.hi && hi > r.lo {
                *r = EMPTY_RESTORED;
            }
            any |= r.generation != 0;
        }
        g_has_restored.store(any, Ordering::Relaxed);
    }

    fn restore_writes(&mut self, i: usize, faulting: bool) -> bool {
        let m = self.get(i);
        if !m.cow_ro || m.orig_prot & PROT_WRITE == 0 || mprotect(m.lo, m.hi - m.lo, m.orig_prot) != 0 {
            return false;
        }
        let generation = g_restored_generation.load(Ordering::Relaxed).wrapping_add(1).max(1);
        g_restored_generation.store(generation, Ordering::Relaxed);
        let slot = generation as usize % kRestored;
        // SAFETY: LocalGuard serializes faults, unmaps and protection changes.
        unsafe { (*g_restored.get())[slot] = RestoredWrite { lo: m.lo, hi: m.hi, generation } };
        g_has_restored.store(true, Ordering::Relaxed);
        if faulting {
            tls_restored.with(|seen| seen[slot].set(generation));
        }
        self.erase_slot_locked(i);
        true
    }

    fn retry_restored(&self, addr: u64) -> bool {
        // SAFETY: g_local_lock held; the permission was already restored successfully.
        let recent = unsafe { &*g_restored.get() };
        for (slot, r) in recent.iter().enumerate() {
            if r.lo <= addr && addr < r.hi {
                return tls_restored.with(|seen| seen[slot].replace(r.generation) != r.generation);
            }
        }
        false
    }

    fn new() -> Self {
        while g_local_lock.swap(true, Ordering::Acquire) {}
        LocalGuard
    }

    #[inline]
    fn used(&self) -> usize {
        // SAFETY: g_local_lock held.
        unsafe { *g_local_used.get() }
    }

    #[inline]
    fn maps(&self) -> &[LocalMap] {
        // SAFETY: g_local_lock held; borrow ends before any &mut self call.
        unsafe { &(&*g_local.get())[..*g_local_used.get()] }
    }

    #[inline]
    fn get(&self, i: usize) -> LocalMap {
        // SAFETY: g_local_lock held; caller bounds-checks i < self.used().
        unsafe { (*g_local.get())[i] }
    }

    #[inline]
    fn get_mut(&mut self, i: usize) -> &mut LocalMap {
        // SAFETY: g_local_lock held exclusively via &mut self.
        unsafe { &mut (*g_local.get())[i] }
    }

    fn erase_slot_locked(&mut self, i: usize) {
        // SAFETY: g_local_lock held exclusively via &mut self.
        unsafe {
            let l = &mut *g_local.get();
            let used = &mut *g_local_used.get();
            if i >= *used {
                return;
            }
            if l[i].cow_ro {
                g_cow_count.fetch_sub(1, Ordering::Relaxed);
            }
            *used -= 1;
            if i < *used {
                l[i] = l[*used];
            }
            l[*used] = LocalMap::default();
            g_local_count.store(*used as u32, Ordering::Relaxed);
        }
    }

    fn insert_slot_locked(&mut self, m: LocalMap) -> bool {
        if self.used() >= kLocalMaps {
            // Evict a non-write-protected entry (safe: only loses fast-path reuse hint).
            let victim = self.maps().iter().position(|x| !x.cow_ro);
            match victim {
                None => return false,
                Some(v) => self.erase_slot_locked(v),
            }
        }
        // SAFETY: g_local_lock held exclusively via &mut self; *used < kLocalMaps.
        unsafe {
            let l = &mut *g_local.get();
            let used = &mut *g_local_used.get();
            l[*used] = m;
            *used += 1;
            g_local_count.store(*used as u32, Ordering::Relaxed);
        }
        if m.cow_ro {
            g_cow_count.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    // Removes or splits any LocalMap overlapping [lo, hi). If splitting a cow_ro entry cannot
    // allocate a slot for the surviving right tail, unprotects that tail so no writable page
    // is ever left write-protected without a LocalMap entry.
    fn remove_overlap_locked(&mut self, lo: u64, hi: u64) {
        self.invalidate_restored(lo, hi);
        if hi <= lo || self.used() == 0 {
            return;
        }
        let mut i = self.used() as isize - 1;
        while i >= 0 {
            let iu = i as usize;
            i -= 1;
            if iu >= self.used() {
                continue;
            }
            let m = self.get(iu);
            if m.hi <= lo || m.lo >= hi {
                continue;
            }
            // Any hole invalidates whole-object ownership, including a trim
            // whose surviving prefix still starts at the original address.
            if m.entry_id == ANON_PURGEABLE || (lo <= m.lo && hi >= m.hi) {
                self.erase_slot_locked(iu);
            } else if lo <= m.lo {
                let delta = hi - m.lo;
                let slot = self.get_mut(iu);
                slot.lo = hi;
                slot.file_off += delta;
            } else if hi >= m.hi {
                self.get_mut(iu).hi = lo;
            } else {
                let mut right = m;
                right.lo = hi;
                right.file_off += hi - m.lo;
                self.get_mut(iu).hi = lo;
                if !self.insert_slot_locked(right) && right.cow_ro && (right.orig_prot & PROT_WRITE) != 0 {
                    mprotect(right.lo, right.hi - right.lo, right.orig_prot);
                }
            }
        }
    }

    fn find_guard_slot(&self, addr: u64, len: u64) -> Option<usize> {
        self.maps().iter().position(|m| m.lo == addr && m.hi == addr + len && m.entry_id == 0 && m.cow_ro)
    }
}
impl Drop for LocalGuard {
    fn drop(&mut self) {
        g_local_lock.store(false, Ordering::Release);
    }
}

// Per-process record of recently realized remote mappings. Allows a peer thread whose first-access
// SIGSEGV arrived before realization completed to retry once even after the pending slot is freed,
// while still letting genuine protection faults report SIGSEGV on the immediate second fault.
#[derive(Clone, Copy, Default)]
struct CompletedRemote {
    lo: u64,
    hi: u64,
    gen: u64, // 0 = empty
}

const kCompletedRemote: usize = 64;
static g_completed: Global<[CompletedRemote; kCompletedRemote]> =
    Global::new([CompletedRemote { lo: 0, hi: 0, gen: 0 }; kCompletedRemote]);
static g_completed_next: Global<u32> = Global::new(0);
static g_completed_gen: Global<u64> = Global::new(0);
static g_completed_lock: AtomicBool = AtomicBool::new(false);
static g_completed_count: AtomicU32 = AtomicU32::new(0);

struct CompletedGuard;
impl CompletedGuard {
    fn new() -> Self {
        while g_completed_lock.swap(true, Ordering::Acquire) {}
        CompletedGuard
    }
}
impl Drop for CompletedGuard {
    fn drop(&mut self) {
        g_completed_lock.store(false, Ordering::Release);
    }
}

/// (g_completed, g_completed_next, g_completed_gen), g_completed_lock held.
#[inline]
fn completed() -> (&'static mut [CompletedRemote; kCompletedRemote], &'static mut u32, &'static mut u64) {
    // SAFETY: under g_completed_lock, or single-threaded at exec and fork.
    unsafe { (&mut *g_completed.get(), &mut *g_completed_next.get(), &mut *g_completed_gen.get()) }
}

fn record_completed_remote(lo: u64, hi: u64) {
    let _cg = CompletedGuard::new();
    let (c, next, gen_) = completed();
    *gen_ = gen_.wrapping_add(1);
    let gen = *gen_;
    let idx = (*next % kCompletedRemote as u32) as usize;
    *next = next.wrapping_add(1);
    let slot = &mut c[idx];
    if slot.gen == 0 {
        g_completed_count.fetch_add(1, Ordering::Relaxed);
    }
    *slot = CompletedRemote { lo, hi, gen };
}

fn invalidate_completed_remote(u0: u64, u1: u64) {
    if g_completed_count.load(Ordering::Relaxed) == 0 {
        return;
    }
    let _cg = CompletedGuard::new();
    let (c, next, _) = completed();
    for i in 0..kCompletedRemote {
        let s = c[i];
        if s.gen == 0 || s.hi <= u0 || s.lo >= u1 {
            continue;
        }
        if u0 <= s.lo && u1 >= s.hi {
            c[i] = CompletedRemote::default();
            g_completed_count.fetch_sub(1, Ordering::Relaxed);
        } else if u0 <= s.lo {
            c[i].lo = u1;
        } else if u1 >= s.hi {
            c[i].hi = u0;
        } else {
            let right_hi = s.hi;
            let gen = s.gen;
            c[i].hi = u0;
            let mut idx = (*next % kCompletedRemote as u32) as usize;
            *next = next.wrapping_add(1);
            if idx == i {
                idx = (*next % kCompletedRemote as u32) as usize;
                *next = next.wrapping_add(1);
            }
            let right = &mut c[idx];
            if right.gen == 0 {
                g_completed_count.fetch_add(1, Ordering::Relaxed);
            }
            *right = CompletedRemote { lo: u1, hi: right_hi, gen };
        }
    }
}

thread_local! {
    static tls_retry_page: Cell<u64> = const { Cell::new(0) };
    static tls_retry_gen: Cell<u64> = const { Cell::new(0) };
}

fn retry_completed_remote(fault_addr: u64) -> bool {
    if g_completed_count.load(Ordering::Relaxed) == 0 {
        return false;
    }
    let mut best_gen = 0u64;
    {
        let _cg = CompletedGuard::new();
        let (c, _, _) = completed();
        for s in c.iter() {
            if s.gen > best_gen && fault_addr >= s.lo && fault_addr < s.hi {
                best_gen = s.gen;
            }
        }
    }
    if best_gen == 0 {
        return false;
    }
    let page = fault_addr & !(vm::kPage - 1);
    if tls_retry_page.get() == page && tls_retry_gen.get() == best_gen {
        return false;
    }
    tls_retry_page.set(page);
    tls_retry_gen.set(best_gen);
    true
}

/// Async-signal-safe bounded wait for a peer thread realizing or trimming a pending remote slot.
fn wait_remote_slot(state: &AtomicU32) -> bool {
    let ts = libc::timespec { tv_sec: 0, tv_nsec: 100000 }; // 100 us
    for _ in 0..2000 {
        if state.load(Ordering::Acquire) != 2 {
            return true;
        }
        // SAFETY: plain system call.
        unsafe { libc::nanosleep(&ts, ptr::null_mut()) };
    }
    state.load(Ordering::Acquire) != 2
}

fn mprotect(lo: u64, len: u64, prot: c_int) -> c_int {
    // SAFETY: changes the protection of guest range pages, as the C++ does.
    unsafe { libc::mprotect(lo as *mut c_void, len as usize, prot) }
}

static ensure_done: AtomicBool = AtomicBool::new(false);

fn ensure_table() {
    // The first use happens in the first process (launchd) before any fork that needs it;
    // creating it later in a child would not be seen by the others.
    if ensure_done.load(Ordering::Relaxed) {
        return;
    }
    ensure_done.store(true, Ordering::Relaxed);
    if g_ptr().is_null() {
        // SAFETY: first process, before any fork.
        unsafe { *g.get() = shm::make::<Table>(1) };
        let t = counters();
        t.collect_at.store(kCollectMin, Ordering::Relaxed);
        t.dead_collect_at.store(kDeadCollectStep, Ordering::Relaxed);
        t.dead_bytes_collect_at.store(kDeadBytesCollectStep, Ordering::Relaxed);
    }
}

type PathBuf = [u8; path::kMax + 64];

// Entries live in files beside the guest root, so every process can open them by name
// (another process's memfd cannot be reopened through /proc under Android's policy).
fn file_of(i: c_int, out: &mut PathBuf) {
    // SAFETY: snprintf into a buffer of the stated size.
    unsafe {
        libc::snprintf(out.as_mut_ptr().cast(), out.len(), c"%s/mem-%d".as_ptr(), path::shm_dir().as_ptr(), i);
    }
}

fn cstr(p: &[u8]) -> *const c_char {
    p.as_ptr().cast()
}

fn strerror() -> *const c_char {
    // SAFETY: strerror returns a static string.
    unsafe { libc::strerror(errno()) }
}

// An fd for entry i in this process.
fn fd_for(i: c_int, rdonly: bool) -> c_int {
    let e = {
        let _h = shm::Hold::new(table_lock());
        // SAFETY: g->lock held; i is a valid entry index.
        unsafe { (*g_ptr()).entries[i as usize] }
    };
    if !e.used {
        return -1;
    }
    let mut p: PathBuf = [0; path::kMax + 64];
    file_of(i, &mut p);
    // SAFETY: a NUL-terminated path.
    let fd = unsafe { libc::open(cstr(&p), (if rdonly { libc::O_RDONLY } else { libc::O_RDWR }) | libc::O_CLOEXEC) };
    if fd < 0 {
        logf!("ikernel: memory entry %d: open %s: %s", i, cstr(&p), strerror());
    }
    fd
}

// Frees entry i: its file goes; pages still mapped somewhere stay with those mappings.
// Lock held.
fn free_entry(i: usize) {
    let mut p: PathBuf = [0; path::kMax + 64];
    file_of(i as c_int, &mut p);
    let table = counters();
    if ports(i) == 0 {
        table.dead_bytes.fetch_sub(file_size(i).load(Ordering::Relaxed) as i64, Ordering::AcqRel);
        table.dead_entries.fetch_sub(1, Ordering::AcqRel);
    }
    // SAFETY: g->lock held; p is NUL-terminated.
    unsafe {
        libc::unlink(cstr(&p));
        let e = ptr::addr_of_mut!((*g_ptr()).entries[i]);
        (*e).used = false;
        (*e).gen = (*e).gen.wrapping_add(1);
    }
    file_size(i).store(0, Ordering::Relaxed);
    refs(i).store(0, Ordering::Relaxed);
    table.used.fetch_sub(1, Ordering::Relaxed);
}

/// Takes back an entry that no port was made for and nothing has mapped.
fn discard_new_entry(i: c_int) {
    let _h = shm::Hold::new(table_lock());
    free_entry(i as usize);
}

fn collect_due() -> bool {
    let t = counters();
    t.used.load(Ordering::Relaxed) >= t.collect_at.load(Ordering::Relaxed)
        || t.dead_entries.load(Ordering::Relaxed) >= t.dead_collect_at.load(Ordering::Relaxed)
        || t.dead_bytes.load(Ordering::Relaxed) >= t.dead_bytes_collect_at.load(Ordering::Relaxed)
}

const kMemTag: &[u8] = b"/.ikernel-shm/mem-";

/// atoi of the digits at the start of s.
fn atoi(s: &[u8]) -> i64 {
    let mut neg = false;
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t') {
        i += 1;
    }
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut v: i64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v.wrapping_mul(10).wrapping_add((s[i] - b'0') as i64);
        i += 1;
    }
    if neg {
        -v
    } else {
        v
    }
}

/// What one collection works with. Too large for a guest thread's stack, so it is mapped for the collection.
struct Scan {
    cand: [bool; kEntries],     // entries no port names, until a mapping of one is seen
    examined: [bool; kEntries], // the same, as they were at the start
    gen: [u32; kEntries],
    remaining: usize,
    pids: [i32; 1024],
    chunk: [u8; 64 << 10],
    line: [u8; 1024],
}

impl Scan {
    fn note_mapped_line(&mut self, len: usize) {
        if let Some(m) = find(&self.line[..len], kMemTag) {
            let id = atoi(&self.line[m + kMemTag.len()..len]);
            if id > 0 && id < kEntries as i64 && self.cand[id as usize] {
                self.cand[id as usize] = false;
                self.remaining -= 1;
            }
        }
    }

    /// Takes the candidates some process has mapped off the list. False: a process could not be read.
    fn drop_mapped(&mut self) -> bool {
        let n = proc::host_pids(&mut self.pids) as usize;
        if n == self.pids.len() {
            return false;
        }
        for k in 0..n {
            // Once every candidate has a mapping, no other process can change what may go.
            if self.remaining == 0 {
                break;
            }
            let mut p = [0u8; 64];
            // SAFETY: snprintf/open/read/close on buffers of the stated sizes.
            unsafe {
                libc::snprintf(p.as_mut_ptr().cast(), p.len(), c"/proc/%d/maps".as_ptr(), self.pids[k]);
                let fd = libc::open(cstr(&p), libc::O_RDONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    // Gone is fine; a process that cannot be looked at may map anything.
                    let e = errno();
                    if e != libc::ENOENT && e != libc::ESRCH {
                        return false;
                    }
                    continue;
                }
                let mut ll = 0usize;
                loop {
                    let got = libc::read(fd, self.chunk.as_mut_ptr().cast(), self.chunk.len());
                    if got < 0 {
                        let e = errno();
                        if e == libc::EINTR {
                            continue;
                        }
                        if e != libc::ESRCH {
                            libc::close(fd);
                            return false;
                        }
                    }
                    if got <= 0 {
                        break;
                    }
                    for i in 0..got as usize {
                        let ch = self.chunk[i];
                        if ch != b'\n' {
                            if ll < self.line.len() - 1 {
                                self.line[ll] = ch;
                                ll += 1;
                            }
                            continue;
                        }
                        self.note_mapped_line(ll);
                        ll = 0;
                    }
                }
                if ll > 0 {
                    self.note_mapped_line(ll);
                }
                libc::close(fd);
            }
        }
        true
    }
}

fn monotonic_ns() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a local timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec * 1_000_000_000 + ts.tv_nsec
}

/// The token of the one collection a threshold starts, or 0 where none is due or another process is at it.
fn claim_collect() -> u64 {
    let now = monotonic_ns();
    let _h = shm::Hold::new(table_lock());
    if !collect_due() {
        return 0;
    }
    // SAFETY: g->lock held; kill with signal 0 only asks whether the process is there.
    unsafe {
        let t = g_ptr();
        let owner = (*t).collect_owner_pid;
        if owner != 0
            && (libc::kill(owner, 0) == 0 || errno() == libc::EPERM)
            && now - (*t).collect_started_ns < kCollectClaimNs
        {
            return 0;
        }
        (*t).collect_owner_pid = libc::getpid();
        (*t).collect_started_ns = now;
        (*t).collect_token = (*t).collect_token.wrapping_add(1).max(1);
        (*t).collect_token
    }
}

/// Sets when the next collection is due, and ends the claim. Lock held.
fn finish_collect_locked(token: u64, complete: bool, scan: Option<&Scan>) -> i32 {
    let t = counters();
    let (mut dead, mut bytes) = (0, 0);
    // After a complete scan, wait for more than the candidates it found mapped: entries that lost their last port
    // meanwhile were not looked for, and still count toward the next one.
    if !complete || scan.is_some() {
        for i in 1..kEntries {
            // SAFETY: g->lock held.
            let (used, gen) = unsafe { ((*g_ptr()).entries[i].used, (*g_ptr()).entries[i].gen) };
            if !used || ports(i) != 0 || (complete && scan.is_some_and(|s| !s.examined[i] || s.gen[i] != gen)) {
                continue;
            }
            dead += 1;
            bytes += file_size(i).load(Ordering::Relaxed) as i64;
        }
    }
    let used = t.used.load(Ordering::Relaxed);
    // Or when as many again have been made (a scan reads every process's maps).
    t.collect_at.store((used * 2).clamp(kCollectMin, kEntries as i32 - 64), Ordering::Relaxed);
    t.dead_collect_at.store(dead + kDeadCollectStep, Ordering::Relaxed);
    t.dead_bytes_collect_at.store(bytes + kDeadBytesCollectStep, Ordering::Relaxed);
    // SAFETY: g->lock held.
    unsafe {
        if token != 0 && (*g_ptr()).collect_token == token {
            (*g_ptr()).collect_owner_pid = 0;
        }
    }
    used
}

// Frees the entries that no port names and no process maps. The processes' maps are read without the table lock: an
// entry taken up again meanwhile has another generation and stays. `token` is claim_collect()'s, 0 for a collection
// that did not wait for a threshold.
fn collect(token: u64) {
    // SAFETY: a zeroed mapping is a valid Scan (bools, integers and bytes); unmapped at the end.
    let map = unsafe {
        libc::mmap(
            ptr::null_mut(),
            size_of::<Scan>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if map == libc::MAP_FAILED {
        let _h = shm::Hold::new(table_lock());
        finish_collect_locked(token, false, None);
        return;
    }
    // SAFETY: as above, and this call's alone.
    let scan = unsafe { &mut *map.cast::<Scan>() };
    {
        let _h = shm::Hold::new(table_lock());
        for i in 1..kEntries {
            // SAFETY: g->lock held.
            let (used, gen) = unsafe { ((*g_ptr()).entries[i].used, (*g_ptr()).entries[i].gen) };
            if used && ports(i) == 0 {
                scan.cand[i] = true;
                scan.examined[i] = true;
                scan.gen[i] = gen;
                scan.remaining += 1;
            }
        }
    }
    let complete = scan.drop_mapped();
    let mut freed = 0;
    let used;
    {
        let _h = shm::Hold::new(table_lock());
        for i in 1..kEntries {
            // SAFETY: g->lock held.
            let (live, gen) = unsafe { ((*g_ptr()).entries[i].used, (*g_ptr()).entries[i].gen) };
            if complete && scan.cand[i] && live && gen == scan.gen[i] && ports(i) == 0 {
                free_entry(i);
                freed += 1;
            }
        }
        used = finish_collect_locked(token, complete, Some(scan));
    }
    // SAFETY: the mapping made above.
    unsafe { libc::munmap(map, size_of::<Scan>()) };
    ilog!(
        kVm,
        "memory entries: %d freed, %d in use%s",
        freed as c_int,
        used,
        if complete { c"".as_ptr() } else { c" (a process could not be read)".as_ptr() }
    );
}

// Takes a reference to an object. None: it is gone, or not of the kind asked for.
fn retain_object(i: c_int, require_immutable: Option<bool>) -> Option<(bool, u64)> {
    let _h = shm::Hold::new(table_lock());
    let tb = g_ptr();
    // SAFETY: g->lock held.
    if i <= 0 || i >= kEntries as c_int || !unsafe { (*tb).entries[i as usize].used } {
        return None;
    }
    // SAFETY: g->lock held and index checked above.
    let (immutable, size) = unsafe { ((*tb).entries[i as usize].immutable, (*tb).entries[i as usize].size) };
    if require_immutable.is_some_and(|required| required != immutable) {
        return None;
    }
    add_ref_locked(i as usize);
    Some((immutable, size))
}

fn port_for(entry: u64, prot: c_int) -> u32 {
    ipc::kobject_port(Kobj::kMemEntry, entry | ((!prot & 7) as u64) << REFUSED_PROT)
}

/// A port for the pages [offset, offset + len) of the object or view `data` names. None where they are not all in it.
fn port_for_range(data: u64, offset: u64, len: u64, require_immutable: Option<bool>, prot: c_int) -> Option<u32> {
    let id = entry_index(data);
    let (base, view_len) = entry_view(data);
    let inside = |size: u64, at: u64| at.checked_add(len).is_some_and(|end| end <= size);
    if len == 0 || view_len.is_some_and(|size| !inside(size, offset)) {
        return None;
    }
    let at = base.checked_add(offset)?;
    let (_, size) = retain_object(id as c_int, require_immutable)?;
    let entry = if at == 0 && size == len { Some(id) } else { view_of(id, at, len) };
    let Some(entry) = entry.filter(|_| inside(size, at)) else {
        drop_ref(id as usize);
        return None;
    };
    Some(port_for(entry, prot))
}

fn reclaim_dead_remote() {
    if g_ptr().is_null() {
        return;
    }
    for i in 0..kRemoteMaps {
        let rm = remote_slot(i);
        // SAFETY: remote slots live in the shared table; atomics are accessed without &mut aliasing,
        // and plain fields (entry_id) are read only while we hold state == 2.
        unsafe {
            if (*rm).state.load(Ordering::Acquire) != 1 {
                continue;
            }
            let target = (*rm).target_task.load(Ordering::Relaxed);
            if ipc::pid_of_task(target) >= 0 {
                continue;
            }
            if (*rm).state.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                if (*rm).target_task.load(Ordering::Relaxed) == target {
                    let eid = (*rm).entry_id;
                    (*rm).state.store(0, Ordering::Release);
                    if eid > 0 && (eid as usize) < kEntries {
                        drop_ref(eid as usize);
                    }
                } else {
                    (*rm).state.store(1, Ordering::Release);
                }
            }
        }
    }
}

fn realize_remote_map(eid: i32, addr: u64, len: u64, offset: u64, prot: c_int, use_private: bool) -> bool {
    let mut p: PathBuf = [0; path::kMax + 64];
    file_of(eid, &mut p);
    // SAFETY: open/mmap/close of an entry file at a guest range address.
    unsafe {
        let mut fd = libc::open(
            cstr(&p),
            if use_private { libc::O_RDONLY | libc::O_CLOEXEC } else { libc::O_RDWR | libc::O_CLOEXEC },
        );
        if fd < 0 && !use_private {
            fd = libc::open(cstr(&p), libc::O_RDONLY | libc::O_CLOEXEC);
        }
        if fd < 0 {
            return false;
        }
        let r = libc::mmap(
            addr as *mut c_void,
            len as usize,
            prot,
            (if use_private { libc::MAP_PRIVATE } else { libc::MAP_SHARED }) | libc::MAP_FIXED,
            fd,
            offset as libc::off_t,
        );
        let refused = r == libc::MAP_FAILED && use_private && prot & PROT_EXEC != 0 && exec_denied(errno());
        let ok = r != libc::MAP_FAILED || (refused && map_private_from_fd(fd, addr, len, offset, prot));
        libc::close(fd);
        if !ok {
            return false;
        }
    }
    if prot & PROT_EXEC != 0 {
        vm::clear_cache(addr, addr + len);
    }
    vm::mark(addr, len, true);
    true
}

/// The bytes [offset, offset + len) of an entry file as private anonymous memory with protection `prot`.
fn stage_private_from_fd(fd: c_int, len: u64, offset: u64, prot: c_int) -> vm::Prepared {
    stage(len, prot, |to| {
        let mut done = 0u64;
        while done < len {
            // SAFETY: reads into the staging memory of `len` bytes.
            let got = unsafe {
                libc::pread(fd, to.byte_add(done as usize), (len - done) as usize, (offset + done) as libc::off_t)
            };
            if got <= 0 {
                if got < 0 && errno() == libc::EINTR {
                    continue;
                }
                return kKernResourceShortage;
            }
            done += got as u64;
        }
        0
    })
}

/// Private anonymous memory that `fill` writes, then with protection `prot`.
fn stage(len: u64, prot: c_int, fill: impl FnOnce(*mut c_void) -> c_int) -> vm::Prepared {
    // SAFETY: mmap of fresh memory, which is unmapped again where it is not handed on.
    unsafe {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let p = libc::mmap(ptr::null_mut(), len as usize, PROT_READ | PROT_WRITE, flags, -1, 0);
        if p == libc::MAP_FAILED {
            return Err(kKernResourceShortage);
        }
        let mut kr = fill(p);
        if kr == 0 && prot & PROT_EXEC != 0 {
            vm::clear_cache(p as u64, p as u64 + len);
        }
        if kr == 0 && mprotect(p as u64, len, prot) != 0 {
            kr = kKernProtectionFailure;
        }
        if kr != 0 {
            libc::munmap(p, len as usize);
            return Err(kr);
        }
        Ok(p)
    }
}

/// Puts a copy of the file's bytes over a range that is already this mapping's: in place of a private mapping of the
/// file where SELinux does not let it be executable.
fn map_private_from_fd(fd: c_int, addr: u64, len: u64, offset: u64, prot: c_int) -> bool {
    let Ok(p) = stage_private_from_fd(fd, len, offset, prot) else { return false };
    if !vm::move_mapping(p, len, addr) {
        // SAFETY: the staged mapping, which did not move.
        unsafe { libc::munmap(p, len as usize) };
        return false;
    }
    LocalGuard::new().remove_overlap_locked(addr, addr + len);
    true
}

/// Whether the mount and SELinux let this file be mapped with `prot`, asked before a mapping is replaced or promised
/// to another task.
fn probe_exec(fd: c_int, prot: c_int, use_private: bool) -> c_int {
    // SAFETY: a page of our fd at an address the host picks.
    unsafe {
        let flags = if use_private { libc::MAP_PRIVATE } else { libc::MAP_SHARED };
        let p = libc::mmap(ptr::null_mut(), vm::kPage as usize, prot, flags, fd, 0);
        if p == libc::MAP_FAILED {
            return if exec_denied(errno()) { kKernProtectionFailure } else { 3 };
        }
        libc::munmap(p, vm::kPage as usize);
    }
    0
}

/// A new immutable entry with the bytes [offset, offset + len) of entry `file`. Another task maps its copy on its
/// first access, which may be long after the original has changed.
fn snapshot_entry(file: c_int, offset: u64, len: u64) -> Option<c_int> {
    let src = fd_for(file, true);
    if src < 0 {
        return None;
    }
    let mut i = 0;
    let dst = new_backing(len, &mut i, true, Ledger::kNone);
    let mut left = len;
    // SAFETY: sendfile/close on our fds and a local offset.
    unsafe {
        if dst >= 0 {
            let mut at = offset as libc::off_t;
            while left > 0 {
                let n = libc::sendfile(dst, src, &mut at, left as usize);
                if n < 0 && errno() == libc::EINTR {
                    continue;
                }
                if n <= 0 {
                    break;
                }
                left -= n as u64;
            }
            libc::close(dst);
            if left > 0 {
                discard_new_entry(i);
            }
        }
        libc::close(src);
    }
    (dst >= 0 && left == 0).then_some(i)
}

/// Fills a free remote slot (g->lock held): state 3 while its fields are written, then 1.
#[allow(clippy::too_many_arguments)]
unsafe fn fill_remote(
    rm: *mut RemoteMap,
    target_task: c_int,
    eid: i32,
    prot: i32,
    addr: u64,
    len: u64,
    offset: u64,
    imm: bool,
) {
    // SAFETY: caller holds g->lock and verified state == 0; state 3 keeps readers away until release to 1.
    unsafe {
        (*rm).state.store(3, Ordering::Relaxed);
        (*rm).target_task.store(target_task, Ordering::Relaxed);
        (*rm).entry_id = eid;
        (*rm).prot = prot;
        (*rm).addr.store(addr, Ordering::Relaxed);
        (*rm).end.store(addr + len, Ordering::Relaxed);
        (*rm).offset = offset;
        (*rm).immutable = imm;
        (*rm).state.store(1, Ordering::Release);
    }
}

// Publishes a new pending slot for the right surviving half of a split remote mapping, retaining
// +1 reference on eid under g->lock (caller holds state == 2 on the original slot so eid is live).
#[allow(clippy::too_many_arguments)]
fn publish_split_remote(target_task: c_int, eid: i32, prot: i32, addr: u64, len: u64, offset: u64, imm: bool) -> bool {
    let tb = g_ptr();
    for pass in 0..2 {
        if pass == 1 {
            reclaim_dead_remote();
        }
        let _h = shm::Hold::new(table_lock());
        // SAFETY: g->lock held.
        let mut start_idx = unsafe { (*tb).remote_hint } % kRemoteMaps as i32;
        if start_idx < 0 {
            start_idx = 0;
        }
        for j in 0..kRemoteMaps {
            let cand = (start_idx as usize + j) % kRemoteMaps;
            let rm = remote_slot(cand);
            // SAFETY: g->lock held; remote slot state read atomically.
            if unsafe { (*rm).state.load(Ordering::Acquire) } != 0 {
                continue;
            }
            // SAFETY: g->lock held; slot state == 0.
            unsafe {
                (*tb).remote_hint = ((cand + 1) % kRemoteMaps) as i32;
                add_ref_locked(eid as usize);
                fill_remote(rm, target_task, eid, prot, addr, len, offset, imm);
            }
            return true;
        }
    }
    false
}

fn new_backing(len: u64, index: &mut c_int, immutable: bool, ledger: Ledger) -> c_int {
    new_file(len, index, immutable, false, ledger)
}

/// A new entry and an fd of its file, -1 with errno where there is none.
fn threshold_collect() {
    if !collect_due() {
        return;
    }
    let token = claim_collect();
    if token != 0 {
        reclaim_dead_remote();
        collect(token);
    }
}

// One host thread in the first process handles requests from all forked guests.
// Keep the request set throughout the scan so a burst of allocations coalesces.
extern "C" fn collector_main(_: *mut c_void) -> *mut c_void {
    let state = &counters().collector;
    loop {
        if state.load(Ordering::Acquire) == 2 {
            threshold_collect();
            state.store(1, Ordering::Release);
        } else {
            shm::wait(state, 1, -1, None);
        }
    }
}

pub fn start_collector() {
    let state = &counters().collector;
    if state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    let mut thread = 0;
    if crate::signals::create_host_thread(&mut thread, ptr::null(), collector_main, ptr::null_mut()) != 0 {
        state.store(0, Ordering::Release);
    }
}

fn request_collection() {
    if !collect_due() {
        return;
    }
    let state = &counters().collector;
    match state.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => shm::futex_wake_one(state),
        Err(0) => threshold_collect(),
        Err(_) => (),
    }
}

fn new_file(len: u64, index: &mut c_int, immutable: bool, reserved: bool, ledger: Ledger) -> c_int {
    // Resolve the creator before taking the memory-object lock. IPC can call
    // port_gone while holding its own lock.
    let charged_pid = if ledger == Ledger::kNone { 0 } else { ipc::pid_of_task(ipc::current_task()) };
    // Reading every guest's /proc/maps can take hundreds of milliseconds.
    // Only table exhaustion or storage pressure needs synchronous reclamation.
    request_collection();
    let mut idx: c_int = -1;
    for pass in 0..2 {
        if pass == 1 {
            reclaim_dead_remote();
            collect(0);
        }
        let _h = shm::Hold::new(table_lock());
        // SAFETY: g->lock held; a free slot has no reader of its references.
        unsafe {
            let tb = g_ptr();
            let Some(i) = (1..kEntries).find(|&i| !(*tb).entries[i].used) else { continue };
            let gen = (*tb).entries[i].gen.wrapping_add(1);
            (*tb).entries[i] = Entry {
                used: true,
                reserved,
                immutable,
                owner: libc::getpid(),
                gen,
                refs: 1,
                size: len,
                file_size: len,
                ledger,
                charged_pid,
                ledger_tag: i32::from(ledger == Ledger::kTagged),
                ledger_flags: 0,
            };
            counters().used.fetch_add(1, Ordering::Relaxed);
            idx = i as c_int;
        }
        break;
    }
    if idx < 0 {
        logf!("ikernel: out of memory entries");
        set_errno(libc::ENOMEM);
        return -1;
    }
    let mut p: PathBuf = [0; path::kMax + 64];
    // SAFETY: mkdir on NUL-terminated path.
    unsafe { libc::mkdir(path::shm_dir().as_ptr(), 0o777) };
    file_of(idx, &mut p);
    // SAFETY: open/ftruncate on NUL-terminated path.
    let fd = unsafe { libc::open(cstr(&p), libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC, 0o600) };
    if fd < 0 || unsafe { libc::ftruncate(fd, len as libc::off_t) } != 0 {
        let err = errno();
        logf!("ikernel: memory entry %d of %llu bytes: %s", idx, len as c_ulonglong, strerror());
        if fd >= 0 {
            // SAFETY: our fd.
            unsafe { libc::close(fd) };
        }
        discard_new_entry(idx);
        set_errno(err);
        return -1;
    }
    *index = idx;
    fd
}

fn process_vm_readv(pid: libc::pid_t, local: &libc::iovec, remote: &libc::iovec) -> isize {
    // SAFETY: process_vm_readv(2) on this process: reads remote into local without faulting.
    unsafe {
        libc::syscall(
            libc::SYS_process_vm_readv,
            pid as libc::c_long,
            local as *const libc::iovec,
            1 as libc::c_ulong,
            remote as *const libc::iovec,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
        ) as isize
    }
}

// Copy readable spans in bulk. The caller decides which faults leave zero-filled pages: the
// rest of the page src + off is in (src need not be page-aligned) is then zeros in dst.
fn read_guest_bytes<F: FnMut(u64, c_int) -> c_int>(dst: *mut c_void, src: u64, len: u64, mut fault: F) -> c_int {
    // SAFETY: getpid has no precondition.
    let self_pid = unsafe { libc::getpid() };
    let mut off = 0u64;
    while off < len {
        let rem = len - off;
        // SAFETY: dst has len bytes.
        let local =
            libc::iovec { iov_base: unsafe { dst.cast::<u8>().add(off as usize) }.cast(), iov_len: rem as usize };
        let remote = libc::iovec { iov_base: (src + off) as *mut c_void, iov_len: rem as usize };
        let got = process_vm_readv(self_pid, &local, &remote);
        if got > 0 {
            off += got as u64;
            continue;
        }
        let kr = fault(src + off, if got < 0 { errno() } else { libc::EFAULT });
        if kr != 0 {
            return kr;
        }
        let skip = (len - off).min(kHostPage - ((src + off) & (kHostPage - 1)));
        // SAFETY: within dst's len bytes.
        unsafe { ptr::write_bytes(dst.cast::<u8>().add(off as usize), 0, skip as usize) };
        off += skip;
    }
    0
}

fn safe_copy_from_guest(dst: *mut c_void, src: u64, len: u64, log_idx: c_int) {
    read_guest_bytes(dst, src, len, |addr, _| {
        ilog!(kVm, "memory entry %d: page %#llx unreadable, left zero", log_idx, addr as c_ulonglong);
        0
    });
}

// One line of /proc/self/maps: the host mapping containing an address.
struct MapInfo {
    lo: u64,
    hi: u64,
    offset: u64,
    prot: c_int,
    shared: bool,
    path: [u8; path::kMax],
}

impl MapInfo {
    fn new() -> Self {
        MapInfo { lo: 0, hi: 0, offset: 0, prot: 0, shared: false, path: [0; path::kMax] }
    }
}

thread_local! {
    static g_maps_chunk: UnsafeCell<[u8; 64 << 10]> = const { UnsafeCell::new([0; 64 << 10]) };
    static g_maps_line: UnsafeCell<[u8; 1024]> = const { UnsafeCell::new([0; 1024]) };
}

fn parse_hex(s: &[u8], i: &mut usize) -> Option<u64> {
    let start = *i;
    let mut v = 0u64;
    while *i < s.len() {
        let d = match s[*i] {
            c @ b'0'..=b'9' => c - b'0',
            c @ b'a'..=b'f' => c - b'a' + 10,
            c @ b'A'..=b'F' => c - b'A' + 10,
            _ => break,
        };
        v = v.wrapping_mul(16).wrapping_add(d as u64);
        *i += 1;
    }
    if *i > start {
        Some(v)
    } else {
        None
    }
}

fn skip_ws(s: &[u8], i: &mut usize) {
    while *i < s.len() && s[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

/// A word (%s / %*s): skips white space, then the non-space bytes.
fn word<'a>(s: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    skip_ws(s, i);
    let start = *i;
    while *i < s.len() && !s[*i].is_ascii_whitespace() {
        *i += 1;
    }
    if *i > start {
        Some(&s[start..*i])
    } else {
        None
    }
}

/// sscanf(line, "%llx-%llx %7s %llx %*s %*s%n", ...): lo, hi, perms, offset and the rest of the line.
fn parse_maps_line(s: &[u8]) -> Option<(u64, u64, [u8; 8], u64, &[u8])> {
    let mut i = 0;
    skip_ws(s, &mut i);
    let lo = parse_hex(s, &mut i)?;
    if s.get(i) != Some(&b'-') {
        return None;
    }
    i += 1;
    let hi = parse_hex(s, &mut i)?;
    let pw = word(s, &mut i)?;
    let mut perms = [0u8; 8];
    let n = pw.len().min(7);
    perms[..n].copy_from_slice(&pw[..n]);
    skip_ws(s, &mut i);
    let off = parse_hex(s, &mut i)?;
    // %*s %*s: when they fail, %n is not reached, and pos stays 0 (the whole line).
    let save = i;
    if word(s, &mut i).is_none() || word(s, &mut i).is_none() {
        let _ = save;
        return Some((lo, hi, perms, off, s));
    }
    Some((lo, hi, perms, off, &s[i..]))
}

// Linux emits VMAs in address order. In a buffer of complete lines, discard
// everything through the last VMA ending at or before addr. Most reads before
// the requested mapping need just one address check. No VMA survives this read.
fn maps_suffix(lines: &[u8], addr: u64) -> &[u8] {
    let mut start = 0;
    let mut end = lines.len();
    let mut pivot = end;
    while start < end {
        // pivot is immediately after a newline. Find the start of its record.
        let before = &lines[start..pivot - 1];
        let row = before.iter().rposition(|&b| b == b'\n').map_or(start, |i| start + i + 1);
        let Some((_, hi, ..)) = parse_maps_line(&lines[row..pivot - 1]) else { break };
        if hi <= addr {
            start = pivot;
        } else {
            end = row;
        }
        if start == end {
            break;
        }
        let mid = start + (end - start) / 2;
        pivot = lines[mid..end].iter().position(|&b| b == b'\n').map_or(end, |i| mid + i + 1);
    }
    &lines[start..]
}

/// Streams host mappings from the first one intersecting or following addr.
/// Return false to stop. Callbacks can query logical_prot, but must not
/// recursively walk maps while the thread's read buffer is borrowed.
pub(crate) fn visit_maps<V: FnMut(u64, u64, u64, c_int, bool, &[u8]) -> bool>(addr: u64, visit: V) {
    visit_maps_in(c"/proc/self/maps", addr, visit);
}

/// visit_maps of the process whose maps file this is. False where the file cannot be opened.
pub(crate) fn visit_maps_in<V>(maps: &CStr, addr: u64, mut visit: V) -> bool
where
    V: FnMut(u64, u64, u64, c_int, bool, &[u8]) -> bool,
{
    // SAFETY: a NUL-terminated path.
    let fd = unsafe { libc::open(maps.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return false;
    }
    g_maps_chunk.with(|chunk| {
        g_maps_line.with(|line| {
            // SAFETY: this thread's buffers; visit_maps does not nest.
            let (chunk, line) = unsafe { (&mut *chunk.get(), &mut *line.get()) };
            let mut ll = 0usize;
            let mut done = false;
            let mut parse_line = |line: &[u8], done: &mut bool| {
                let Some((lo, hi, perms, off, rest)) = parse_maps_line(line) else { return };
                if hi <= addr {
                    return;
                }
                let prot = (if perms[0] == b'r' { PROT_READ } else { 0 })
                    | (if perms[1] == b'w' { PROT_WRITE } else { 0 })
                    | (if perms[2] == b'x' { PROT_EXEC } else { 0 });
                *done = !visit(lo, hi, off, prot, perms[3] == b's', rest);
            };
            while !done {
                // SAFETY: read into this thread's chunk.
                let got = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
                if got <= 0 {
                    break;
                }
                let bytes = &chunk[..got as usize];
                if ll == 0 && bytes.ends_with(b"\n") {
                    // Parse whole records in place. Retain the original limit on long paths.
                    for row in maps_suffix(bytes, addr).split(|&b| b == b'\n') {
                        parse_line(&row[..row.len().min(line.len() - 1)], &mut done);
                        if done {
                            break;
                        }
                    }
                    continue;
                }
                // Short reads can split a record at any byte. Reassemble as before.
                for &ch in bytes {
                    if done {
                        break;
                    }
                    if ch != b'\n' {
                        if ll < line.len() - 1 {
                            line[ll] = ch;
                            ll += 1;
                        }
                        continue;
                    }
                    parse_line(&line[..ll], &mut done);
                    ll = 0;
                }
            }
            if !done && ll > 0 {
                parse_line(&line[..ll], &mut done);
            }
        })
    });
    // SAFETY: our fd.
    unsafe { libc::close(fd) };
    true
}

/// A mapping as the guest made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Region {
    pub lo: u64,
    pub hi: u64,
    pub offset: u64,
    pub prot: c_int,
    pub shared: bool,
    /// The host's path, empty for anonymous memory.
    pub path: Vec<u8>,
}

/// Where a mapping of a file that ends inside a 16 KiB page goes on: do_mmap puts zeroes after the host's last page of
/// the file, so the host has up to three mappings for it.
#[derive(PartialEq)]
enum Grows {
    Zeroes,
    Rest,
    No,
}

/// The first region that ends above `want` among the host mappings from `from` on.
fn region_from(
    maps: &CStr,
    from: u64,
    want: u64,
    accept: &mut impl FnMut(&Region) -> bool,
) -> Option<Option<(Region, bool)>> {
    let mut current: Option<(Region, Grows, bool)> = None;
    let mut found = None;
    let mut first = true;
    let opened = visit_maps_in(maps, from, |lo, hi, offset, prot, shared, path| {
        let path = trim_spaces(path);
        let path = if path.starts_with(b"/") { path } else { b"" };
        let mut next = Region { lo, hi, offset, prot, shared, path: path.to_vec() };
        let is_first = core::mem::take(&mut first);
        if let Some((mut r, grows, r_first)) = current.take() {
            let joins = !next.shared && next.lo == r.hi && next.prot == r.prot;
            let end = vm::round_up(r.hi);
            match grows {
                Grows::Zeroes if joins && next.path.is_empty() && next.hi >= end => {
                    r.hi = end;
                    if next.hi == end {
                        current = Some((r, Grows::Rest, r_first));
                        return true;
                    }
                    next.lo = end; // the host joined the zeroes with the anonymous mapping after them
                }
                Grows::Rest
                    if joins
                        && next.path == r.path
                        && next.hi & (vm::kPage - 1) == 0
                        && next.offset == r.offset + (next.lo - r.lo) =>
                {
                    r.hi = next.hi;
                    if r.hi > want {
                        found = Some((r, r_first));
                        return false;
                    }
                    return true;
                }
                _ => {}
            }
            if r.hi > want {
                found = Some((r, r_first));
                return false;
            }
        }
        if accept(&next) {
            let split = !next.shared && !next.path.is_empty() && next.hi & (vm::kPage - 1) != 0;
            if !split && next.hi > want {
                found = Some((next, is_first));
                return false;
            }
            current = Some((next, if split { Grows::Zeroes } else { Grows::No }, is_first));
        }
        true
    });
    if found.is_none() {
        found = current.filter(|(r, ..)| r.hi > want).map(|(r, _, f)| (r, f));
    }
    opened.then_some(found)
}

/// The first mapping that ends above `want` and that `accept` takes, whole, as the guest made it. None: the maps file
/// cannot be opened. `accept` sees the host's mappings.
pub(crate) fn guest_region(maps: &CStr, want: u64, mut accept: impl FnMut(&Region) -> bool) -> Option<Option<Region>> {
    let (region, first) = match region_from(maps, vm::round_down(want), want, &mut accept)? {
        Some(found) => found,
        None => return Some(None),
    };
    // What was seen first may be the zeroes after a file's end, or the rest of the file after those.
    let past_end = region.path.is_empty() && region.lo & (vm::kPage - 1) != 0;
    let rest = region.offset >= vm::kPage && !region.path.is_empty() && !is_shared_cache(&region.path);
    if first && !region.shared && region.lo != 0 && (past_end || rest) {
        let from = vm::round_down(region.lo - 1);
        if let Some(Some((whole, _))) = region_from(maps, from, want, &mut accept) {
            if whole.lo != region.lo && whole.hi >= region.hi || whole.lo > region.lo {
                return Some(Some(whole));
            }
        }
    }
    Some(Some(region))
}

/// The shared cache's files are mapped in whole pages, and there are hundreds of their mappings to ask about.
fn is_shared_cache(path: &[u8]) -> bool {
    path.windows(b"/dyld_shared_cache".len()).any(|w| w == b"/dyld_shared_cache") || crate::loader::tsd::is_run(path)
}

pub(crate) fn trim_spaces(mut p: &[u8]) -> &[u8] {
    while let [b' ', rest @ ..] = p {
        p = rest;
    }
    p
}

fn map_info(addr: u64, out: &mut MapInfo) -> bool {
    let mut found = false;
    visit_maps(addr, |lo, hi, off, prot, shared, p| {
        if lo <= addr {
            out.lo = lo;
            out.hi = hi;
            out.offset = off;
            out.prot = prot;
            out.shared = shared;
            crate::global::copy_cstr(&mut out.path, trim_spaces(p));
            found = true;
        }
        false
    });
    found
}

// Fast lookup of a local memory-entry mapping covering [addr, addr + len).
fn find_local_covering(addr: u64, len: u64, out: &mut LocalMap) -> bool {
    if g_local_count.load(Ordering::Relaxed) == 0 {
        return false;
    }
    let lg = LocalGuard::new();
    for m in lg.maps() {
        if m.entry_id != 0 && m.lo <= addr && addr + len <= m.hi {
            *out = *m;
            return true;
        }
    }
    false
}

// A host VMA can cover multiple adjacent CoW records. Every byte must be logically writable.
fn writable_cow_range(mut addr: u64, end: u64) -> bool {
    if g_cow_count.load(Ordering::Relaxed) == 0 {
        return false;
    }
    let lg = LocalGuard::new();
    while addr < end {
        let mut next = addr;
        for m in lg.maps() {
            if m.cow_ro && (m.orig_prot & PROT_WRITE) != 0 && m.lo <= addr && m.hi > addr {
                next = m.hi;
                break;
            }
        }
        if next == addr {
            return false;
        }
        addr = next;
    }
    true
}

// What mach_vm_copy returns (kern_return_t).
const kKernInvalidAddress: c_int = 1;
const kKernProtectionFailure: c_int = 2;
const kKernResourceShortage: c_int = 6;
const kKernNoAccess: c_int = 8;

// kSnapshot: one private mapping, readable and writable, covers the destination, which a
// CoW snapshot may replace. kBytes: the bytes are copied into the mappings that are there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyTarget {
    kBytes,
    kSnapshot,
}

fn mapping_access_failure(addr: u64, prot: c_int) -> c_int {
    // Free guest pages appear in the host's reserved range as PROT_NONE.
    if prot == PROT_NONE && vm::is_free(vm::round_down(addr), vm::kPage) {
        return kKernInvalidAddress;
    }
    kKernProtectionFailure
}

// A snapshot is a read-only private mapping of a memory entry's file until it is written:
// not for memory that cannot be read, nor code (a file in the app's data cannot be mapped
// executable there).
fn snapshot_prot(prot: c_int) -> bool {
    (prot & PROT_READ) != 0 && (prot & PROT_EXEC) == 0
}

// Checks that every byte of the destination is mapped and writable (as XNU does before it
// overwrites any of it), and picks how a large aligned copy takes the bytes. *prot is the
// guest's protection of a kSnapshot destination.
fn classify_copy_target(dst: u64, size: u64, target: &mut CopyTarget, prot: &mut c_int) -> c_int {
    let mut local_ = LocalMap::default();
    if find_local_covering(dst, size, &mut local_) {
        if (local_.orig_prot & PROT_WRITE) == 0 {
            return kKernProtectionFailure;
        }
        *target =
            if local_.shared || !snapshot_prot(local_.orig_prot) { CopyTarget::kBytes } else { CopyTarget::kSnapshot };
        *prot = local_.orig_prot;
        return 0;
    }

    let end = dst + size;
    let mut attempt = 0;
    loop {
        let mut addr = dst;
        let mut denied = 0u64;
        let mut kr = kKernInvalidAddress; // if no mapping covers the next byte
        visit_maps(dst, |lo, hi, _, host_prot, shared, _| {
            if lo > addr {
                return false;
            }
            let next = hi.min(end);
            // A CoW snapshot keeps its pages read-only until they are written.
            let writable = (host_prot & PROT_WRITE) != 0 || writable_cow_range(addr, next);
            if !writable {
                denied = addr;
                kr = mapping_access_failure(addr, host_prot);
                return false;
            }
            if next < end {
                addr = next;
                return true;
            }
            // Only a whole private mapping, with its protection on the host, takes a snapshot.
            let whole = addr == dst && !shared && (host_prot & PROT_WRITE) != 0 && snapshot_prot(host_prot);
            *target = if whole { CopyTarget::kSnapshot } else { CopyTarget::kBytes };
            *prot = host_prot;
            kr = 0;
            false
        });
        // make_shareable holds its range read-only while it moves the bytes: wait, then look again.
        if kr == kKernProtectionFailure && attempt < 2 && vm::write_held(denied) {
            attempt += 1;
            continue;
        }
        return kr;
    }
}

// Reads the guest's [src, src + size) into bytes. Pages of a readable file mapping that lie
// past the file's end read as zeros; any other fault fails the copy.
fn stage_source(bytes: *mut c_void, src: u64, size: u64) -> c_int {
    // Reuse the mapping lookup for repeated page faults in the same file-backed VMA.
    let mut file_end = 0u64;
    read_guest_bytes(bytes, src, size, |addr, error| {
        if error != libc::EFAULT {
            return if error == libc::ENOMEM { kKernResourceShortage } else { kKernInvalidAddress };
        }
        if addr < file_end {
            return 0;
        }
        let mut mi = MapInfo::new();
        if !map_info(addr, &mut mi) {
            return kKernInvalidAddress;
        }
        if (mi.prot & PROT_READ) == 0 {
            return mapping_access_failure(addr, mi.prot);
        }
        // Retain the existing zero-fill for faults within readable file mappings, including EOF.
        if mi.path[0] != b'/' {
            return kKernInvalidAddress;
        }
        file_end = mi.hi;
        0
    })
}

// Why a write at addr faulted, as mach_vm_copy reports it.
fn write_fault_reason(addr: u64) -> c_int {
    let mut mi = MapInfo::new();
    if !map_info(addr, &mut mi) || mi.lo > addr {
        return kKernInvalidAddress;
    }
    // A writable mapping faults where its file no longer covers it.
    if (logical_prot(addr, mi.prot) & PROT_WRITE) != 0 {
        return kKernInvalidAddress;
    }
    mapping_access_failure(addr, mi.prot)
}

// Writes [from, from + size) of ikernel's memory at the guest's dst, without faulting the
// host: a page that cannot be written ends it with the reason.
fn write_guest_bytes(dst: u64, from: *const c_void, size: u64) -> c_int {
    // SAFETY: getpid has no precondition.
    let self_pid = unsafe { libc::getpid() };
    let mut off = 0u64;
    let mut retries = 0;
    while off < size {
        let target = libc::iovec { iov_base: (dst + off) as *mut c_void, iov_len: (size - off) as usize };
        // SAFETY: from has size bytes.
        let source = libc::iovec {
            iov_base: unsafe { from.cast::<u8>().add(off as usize) } as *mut c_void,
            iov_len: (size - off) as usize,
        };
        let got = process_vm_readv(self_pid, &target, &source);
        if got > 0 {
            off += got as u64;
            retries = 0;
            continue;
        }
        if got < 0 && errno() == libc::ENOMEM {
            return kKernResourceShortage;
        }
        // Where a guest store would have faulted into on_write_fault or make_shareable's wait:
        // a CoW guard taken since prepare_write, or a range make_shareable holds read-only.
        if retries < 3 && (prepare_write(dst + off, size - off) || vm::write_held(dst + off)) {
            retries += 1;
            continue;
        }
        return write_fault_reason(dst + off);
    }
    0
}

// Whether a store to every page of [addr, addr + len) would succeed now, asked of the host
// without storing anything: it faults the pages in for writing (Linux 5.14), which changes
// no byte and needs no read access. False where the host cannot say (an older kernel), or a
// page cannot be written: the mappings then tell which, and why.
fn writable_now(addr: u64, len: u64) -> bool {
    const kMadvPopulateWrite: c_int = 23;
    let lo = addr & !(kHostPage - 1);
    let hi = (addr + len + kHostPage - 1) & !(kHostPage - 1);
    let saved_errno = errno();
    // SAFETY: madvise on a guest range; errno is put back as it was.
    let ok = unsafe { libc::madvise(lo as *mut c_void, (hi - lo) as usize, kMadvPopulateWrite) == 0 };
    set_errno(saved_errno);
    ok
}

#[cfg(target_arch = "aarch64")]
unsafe fn guest_cas32(word: *mut u32, expected: *mut u32, desired: u32) -> c_int {
    // SAFETY: the fault-contained CAS of entry.S: a fault returns -1 instead of a signal.
    unsafe { crate::signals::idroid_guest_cas32(word, expected, desired) }
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn guest_cas32(word: *mut u32, expected: *mut u32, desired: u32) -> c_int {
    let _ = (expected, desired);
    // Host-only fallback (entry.S is aarch64-only): probe writability without modifying memory or faulting.
    if writable_now(word as u64, 4) {
        1
    } else {
        -1
    }
}

// Whether a store at addr would succeed now: the word there is put back as it is, in one step
// with reading it, so no byte changes and another thread's store is not undone. A write that
// on_write_fault or make_shareable's wait answers is one that succeeds.
fn can_store(addr: u64) -> bool {
    let word = addr as *mut u32;
    let mut seen: u32 = 0;
    let mut faults = 0;
    loop {
        // SAFETY: the fault-contained CAS of entry.S: a fault returns -1 instead of a signal.
        let r = unsafe { guest_cas32(word, &mut seen, seen) };
        if r > 0 {
            return true;
        }
        // Once more: another thread may have made it writable right before our fault was looked at.
        if r < 0 {
            faults += 1;
            if faults >= 2 {
                return false;
            }
        }
    }
}

// The first byte of [lo, hi) that is in a copy nobody has written to yet; hi if none is.
fn unwritten_copy(lo: u64, mut hi: u64) -> u64 {
    if g_cow_count.load(Ordering::Relaxed) == 0 {
        return hi;
    }
    let lg = LocalGuard::new();
    for m in lg.maps() {
        if m.cow_ro && (m.orig_prot & PROT_WRITE) != 0 && m.lo < hi && m.hi > lo {
            hi = m.lo.max(lo);
        }
    }
    hi
}

// Why XNU does not zero the mapping at addr (a kern_return_t), or 0 if it does: it leaves a
// file as it is, whether the mapping is shared with it or private.
fn zero_refusal(addr: u64, prot: c_int, shared: bool, path: &[u8]) -> c_int {
    if (logical_prot(addr, prot) & PROT_WRITE) == 0 {
        return mapping_access_failure(addr, prot);
    }
    let path = trim_spaces(path);
    let path = &path[..crate::global::cstrlen(path)];
    if path.first() != Some(&b'/') {
        return 0; // anonymous
    }
    // What is a file on the host only: shared anonymous memory, memory mapped twice, surfaces,
    // shared memory objects and memory entries (a copy too, once it is written to).
    if path.starts_with(b"/dev/")
        || (path.starts_with(b"/memfd:") && !crate::loader::tsd::is_run(path))
        || path.starts_with(b"/dmabuf")
        || find(path, b"/.ikernel-shm/").is_some()
    {
        return 0;
    }
    if shared {
        kKernProtectionFailure
    } else {
        kKernNoAccess
    }
}

fn zero_refused_at(addr: u64) -> c_int {
    let mut mi = MapInfo::new();
    if !map_info(addr, &mut mi) {
        return kKernInvalidAddress;
    }
    let kr = zero_refusal(addr, mi.prot, mi.shared, &mi.path);
    if kr != 0 {
        kr
    } else {
        kKernInvalidAddress // writable, and past the end of what it maps
    }
}

static zeroes: [u8; vm::kPage as usize] = [0; vm::kPage as usize];

// zero() for the writable pages [lo, hi) of whatever mappings are there, in order: each is
// written over, up to the first that is not to be zeroed.
fn zero_mappings(lo: u64, hi: u64) -> c_int {
    let mut at = lo;
    let mut kr = kKernInvalidAddress;
    visit_maps(lo, |map_lo, map_hi, _, prot, shared, path| {
        kr = if map_lo > at { kKernInvalidAddress } else { zero_refusal(at, prot, shared, path) };
        let end = map_hi.min(hi);
        while kr == 0 && at < end {
            let n = (vm::round_down(at) + vm::kPage).min(end) - at;
            // All of the guest page or none of it: what it maps may end inside.
            let mut o = 0;
            while kr == 0 && o < n {
                if !can_store(at + o) {
                    kr = kKernInvalidAddress;
                }
                o += kHostPage;
            }
            if kr == 0 {
                kr = write_guest_bytes(at, zeroes.as_ptr().cast(), n);
            }
            at += n;
        }
        kr == 0 && at < hi
    });
    kr
}

// Reuse faulted-in pages for common image copies. Contention and larger
// transfers get a private mapping, so no copy waits on another thread.
const COPY_STAGE_SIZE: usize = 512 << 10;
#[repr(C, align(4096))]
struct CopyStage([u8; COPY_STAGE_SIZE]);
static COPY_STAGE: Global<CopyStage> = Global::new(CopyStage([0; COPY_STAGE_SIZE]));
static COPY_BUSY: AtomicBool = AtomicBool::new(false);

// Copies through a staging buffer: the whole source is read before any destination byte is
// written, since it may overlap or alias the destination, or fault. A destination the caller
// has not checked is checked here once the source is known to be good, unless it lies in one
// host page: a write there is whole or not at all. So a copy that cannot finish writes nothing.
fn copy_bytes(src: u64, size: u64, dst: u64, dst_checked: bool) -> c_int {
    // A small copy stages on the stack: a mapping made and unmade per call costs more than it.
    const kStackStage: u64 = 16 << 10;
    #[repr(C, align(16))]
    struct Stage([u8; kStackStage as usize]);
    // stage_source initializes every byte before a successful copy.
    let mut on_stack = core::mem::MaybeUninit::<Stage>::uninit();
    let bytes: *mut u8;
    if size <= kStackStage {
        bytes = on_stack.as_mut_ptr().cast();
    } else if size <= COPY_STAGE_SIZE as u64
        && COPY_BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok()
    {
        bytes = COPY_STAGE.get().cast();
    } else {
        // SAFETY: a fresh private mapping.
        let m = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if m == libc::MAP_FAILED {
            return kKernResourceShortage;
        }
        bytes = m.cast();
    }
    let mut kr = stage_source(bytes.cast(), src, size);
    let one_page = ((dst ^ (dst + size - 1)) & !(kHostPage - 1)) == 0;
    if kr == 0 {
        prepare_write(dst, size);
    }
    if kr == 0 && !dst_checked && !one_page && !writable_now(dst, size) {
        let mut target = CopyTarget::kBytes;
        let mut prot = 0;
        kr = classify_copy_target(dst, size, &mut target, &mut prot);
    }
    if kr == 0 {
        kr = write_guest_bytes(dst, bytes.cast(), size);
    }
    if bytes == COPY_STAGE.get().cast() {
        COPY_BUSY.store(false, Ordering::Release);
    } else if size > kStackStage {
        // SAFETY: the mapping made above.
        unsafe { libc::munmap(bytes.cast(), size as usize) };
    }
    kr
}

// Atomically registers a transient write-guard for [addr, addr + len) so any concurrent
// write while snapshotting flips the guard off (via on_write_fault). Returns true if the
// guard was installed and the range is now read-only.
fn begin_cow_guard(addr: u64, len: u64, orig_prot: c_int) -> bool {
    let mut lg = LocalGuard::new();
    lg.remove_overlap_locked(addr, addr + len);
    let m = lm(addr, addr + len, 0, 0, orig_prot, true, false, true);
    if !lg.insert_slot_locked(m) {
        return false;
    }
    if (orig_prot & PROT_WRITE) != 0 && mprotect(addr, len, orig_prot & !PROT_WRITE) != 0 {
        lg.remove_overlap_locked(addr, addr + len);
        return false;
    }
    true
}

// Finalizes a cow_guard into a real MAP_PRIVATE | PROT_READ mapping on mem-<idx> if no
// concurrent write invalidated the guard during the snapshot copy. True: the source maps it now.
fn commit_cow_guard(addr: u64, len: u64, idx: c_int, fd: c_int, orig_prot: c_int) -> bool {
    let mut lg = LocalGuard::new();
    let Some(slot) = lg.find_guard_slot(addr, len) else {
        return false; // Concurrent writer already dirtied and unprotected the range.
    };
    let ro_prot = orig_prot & !PROT_WRITE;
    // SAFETY: maps the entry file over the guarded guest range.
    let r =
        unsafe { libc::mmap(addr as *mut c_void, len as usize, ro_prot, libc::MAP_PRIVATE | libc::MAP_FIXED, fd, 0) };
    if r == libc::MAP_FAILED {
        if !lg.restore_writes(slot, false) {
            lg.erase_slot_locked(slot);
        }
        return false;
    }
    let entry = lg.get_mut(slot);
    entry.entry_id = idx;
    entry.file_off = 0;
    entry.immutable = true;
    true
}

/// Copies a guarded private range, leaving holes for the pages that were never written. False: all of it is to be copied,
/// as the mapping is not anonymous, changed meanwhile or was written to.
fn copy_sparse(to: *mut c_void, src: u64, len: u64, idx: c_int, mi: &MapInfo) -> bool {
    let anonymous = |m: &MapInfo| !m.shared && (m.path[0] == 0 || m.path.starts_with(b"[anon:"));
    if !anonymous(mi) {
        return false;
    }
    let mut copied = 0;
    let whole = vm::populated_runs(src, len, |off, n| {
        // SAFETY: inside the caller's mapping of `len` bytes.
        safe_copy_from_guest(unsafe { to.byte_add(off as usize) }, src + off, n, idx);
        copied += n;
        true
    });
    if whole != Some(true) {
        return false;
    }
    if copied == len {
        return true;
    }
    let mut now = MapInfo::new();
    map_info(src, &mut now)
        && now.lo <= src
        && src + len <= now.hi
        && anonymous(&now)
        && now.prot & PROT_WRITE == 0
        && LocalGuard::new().find_guard_slot(src, len).is_some()
}

fn abort_cow_guard(addr: u64, len: u64) {
    let mut lg = LocalGuard::new();
    if let Some(i) = lg.find_guard_slot(addr, len) {
        if !lg.restore_writes(i, false) {
            lg.erase_slot_locked(i);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ShareSlice {
    lo: u64,
    hi: u64,
    prot: c_int,
}

/// What lies in a range an entry is to share.
#[derive(Default)]
struct ShareSource {
    entry: Option<(c_int, u64)>, // one entry's file backs all of it, in order, from this offset
    covered: bool,               // no hole in it
    slices: Vec<ShareSlice>,     // its parts, with the protection each gets when it is mapped again
}

fn share_source(addr: u64, len: u64) -> ShareSource {
    let end = addr + len;
    let mut out = ShareSource::default();
    let (mut cursor, mut same) = (addr, true);
    visit_maps(addr, |lo, hi, off, host_prot, shared, path| {
        if lo > cursor {
            return false;
        }
        if hi <= cursor {
            return true;
        }
        let to = hi.min(end);
        let id = find(path, kMemTag).filter(|&m| shared && find(&path[m..], b"(deleted)").is_none());
        let id = id.map_or(0, |m| atoi(&path[m + kMemTag.len()..]) as c_int);
        let at = off + (cursor - lo);
        same &= id > 0 && out.entry.is_none_or(|(first, base)| id == first && at == base + (cursor - addr));
        out.entry = out.entry.or((id > 0).then_some((id, at)));
        // Free guest memory is mapped without access by the host's reservation.
        if host_prot == PROT_NONE && (cursor..to).step_by(vm::kPage as usize).any(|p| vm::is_free(p, vm::kPage)) {
            return false;
        }
        let prot = logical_prot(cursor, host_prot);
        let prot = if prot & PROT_EXEC != 0 { prot | PROT_READ } else { PROT_READ | PROT_WRITE };
        match out.slices.last_mut() {
            Some(last) if last.prot == prot => last.hi = to,
            _ => out.slices.push(ShareSlice { lo: cursor, hi: to, prot }),
        }
        cursor = to;
        cursor < end
    });
    out.covered = cursor >= end;
    if !same || !out.covered {
        out.entry = None;
    }
    out
}

/// SELinux may refuse to map a file executable with EACCES, a noexec mount with EPERM.
fn exec_denied(err: c_int) -> bool {
    err == libc::EACCES || err == libc::EPERM
}

/// Whether the entry file may be mapped with the protections the executable parts need, asked before any of them is
/// replaced. Parts that may not be both writable and executable stay executable.
fn allow_shared_exec(fd: c_int, slices: &mut [ShareSlice]) -> Result<(), c_int> {
    if slices.iter().all(|s| s.prot & PROT_EXEC == 0) {
        return Ok(());
    }
    let probe = |prot: c_int| {
        // SAFETY: a page of our fd at an address the host picks.
        unsafe {
            let p = libc::mmap(ptr::null_mut(), vm::kPage as usize, prot, libc::MAP_SHARED, fd, 0);
            p != libc::MAP_FAILED && libc::munmap(p, vm::kPage as usize) == 0
        }
    };
    let wanted = slices.iter().any(|s| s.prot & (PROT_EXEC | PROT_WRITE) == PROT_EXEC | PROT_WRITE);
    if wanted && probe(PROT_READ | PROT_WRITE | PROT_EXEC) {
        return Ok(());
    }
    if !probe(PROT_READ | PROT_EXEC) {
        return Err(if exec_denied(errno()) { kKernProtectionFailure } else { kKernInvalidAddress });
    }
    for s in slices.iter_mut().filter(|s| s.prot & PROT_EXEC != 0) {
        s.prot &= !PROT_WRITE;
    }
    Ok(())
}

/// Creates the shared table (first process, before any fork).
pub fn init() {
    ensure_table();
}

/// A port naming entry `index` is gone (its last send right was released).
/// Called with the IPC lock held: takes no lock of its own (an entry a port names is not
/// freed under it, so the count is all that changes).
pub fn port_gone(index: u64) {
    let index = entry_index(index);
    if g_ptr().is_null() || index == 0 || index >= kEntries as u64 {
        return;
    }
    drop_ref(index as usize);
}

/// Keep anonymous pages private until they are actually shared. The local map
/// cache already invalidates on unmap, overwrite and exec. Losing a cache record
/// cannot grant ownership to a different allocation.
pub fn note_purgeable_allocation(addr: u64, len: u64, prot: c_int) {
    let mut lg = LocalGuard::new();
    let generation = PURGEABLE_GENERATION.fetch_add(1, Ordering::Relaxed);
    lg.insert_slot_locked(lm(addr, addr + len, ANON_PURGEABLE, generation, prot, false, false, false));
}

/// Async-signal-safe SIGSEGV (SEGV_ACCERR) handler hook: if `addr` lies in a write-protected
/// CoW snapshot range whose logical protection includes PROT_WRITE, restores writable
/// protection (letting Linux MAP_PRIVATE CoW duplicate only touched pages) and returns true.
pub fn on_write_fault(addr: u64) -> bool {
    let mut lg = LocalGuard::new();
    for i in 0..lg.used() {
        let m = lg.get(i);
        if m.cow_ro && addr >= m.lo && addr < m.hi {
            return lg.restore_writes(i, true);
        }
    }
    lg.retry_restored(addr)
}

/// Unprotects any write-protected CoW snapshot range overlapping [addr, addr + len) before
/// host kernel syscalls (read/pread/recv/madvise) write into it. Returns true if any range
/// was unprotected.
pub fn prepare_write(addr: u64, len: u64) -> bool {
    if len == 0 || g_cow_count.load(Ordering::Relaxed) == 0 {
        return false;
    }
    let hi = addr.wrapping_add(len);
    if hi < addr {
        return false;
    }
    let mut changed = false;
    let mut lg = LocalGuard::new();
    let mut i = lg.used() as isize - 1;
    while i >= 0 {
        let m = lg.get(i as usize);
        if m.cow_ro && (m.orig_prot & PROT_WRITE) != 0 && m.lo < hi && m.hi > addr {
            changed |= lg.restore_writes(i as usize, false);
        }
        i -= 1;
    }
    changed
}

/// Keeps the per-process VMA cache in sync with unmaps, overwrites, mprotect, fork, and exec.
pub fn on_unmap(addr: u64, len: u64) {
    if len == 0 {
        return;
    }
    crate::isa_compat::forget(addr, len);
    let u0 = addr;
    let u1 = addr.wrapping_add(len);
    if !g_ptr().is_null() && u0 < kRemoteHi && u1 > kRemoteLo {
        let self_task = ipc::current_task();
        let mut waited_slot: isize = -1;
        let mut i: isize = 0;
        while (i as usize) < kRemoteMaps {
            let iu = i as usize;
            i += 1;
            let rm = remote_slot(iu);
            // SAFETY: remote slots live in the shared table; atomics are accessed without &mut aliasing,
            // and plain fields are touched only while we hold state == 2.
            unsafe {
                let st = (*rm).state.load(Ordering::Acquire);
                if st != 1 && st != 2 {
                    continue;
                }
                if (*rm).target_task.load(Ordering::Relaxed) != self_task {
                    continue;
                }
                let mut m0 = (*rm).addr.load(Ordering::Relaxed);
                let mut m1 = (*rm).end.load(Ordering::Relaxed);
                if m1 <= u0 || m0 >= u1 {
                    continue;
                }
                if st == 2 {
                    if wait_remote_slot(&(*rm).state) && waited_slot != iu as isize {
                        waited_slot = iu as isize;
                        i -= 1;
                    }
                    continue;
                }
                if let Err(exp) = (*rm).state.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire) {
                    if exp == 2 && wait_remote_slot(&(*rm).state) && waited_slot != iu as isize {
                        waited_slot = iu as isize;
                        i -= 1;
                    }
                    continue;
                }
                m0 = (*rm).addr.load(Ordering::Relaxed);
                m1 = (*rm).end.load(Ordering::Relaxed);
                if (*rm).target_task.load(Ordering::Relaxed) != self_task || m1 <= u0 || m0 >= u1 {
                    (*rm).state.store(1, Ordering::Release);
                    continue;
                }
                let eid = (*rm).entry_id;
                let offset = (*rm).offset;
                let prot = (*rm).prot;
                let imm = (*rm).immutable;
                if u0 <= m0 && u1 >= m1 {
                    // Unmap covers the entire pending range.
                    (*rm).state.store(0, Ordering::Release);
                    port_gone(eid as u64);
                } else if u0 <= m0 {
                    // Prefix unmap: trim leading pages and advance backing offset (end stays constant).
                    (*rm).addr.store(u1, Ordering::Relaxed);
                    (*rm).offset = offset + (u1 - m0);
                    (*rm).state.store(1, Ordering::Release);
                } else if u1 >= m1 {
                    // Suffix unmap: shrink upper bound, keeping leading addr and offset unchanged.
                    (*rm).end.store(u0, Ordering::Relaxed);
                    (*rm).state.store(1, Ordering::Release);
                } else {
                    // Interior hole: split into [m0, u0) and [u1, m1) preserving both backing offsets.
                    // If the pending table is full, realize [m0, m1) now so the caller's subsequent
                    // PROT_NONE/MAP_FIXED overwrite leaves both surviving halves mapped at exact offsets.
                    if publish_split_remote(self_task, eid, prot, u1, m1 - u1, offset + (u1 - m0), imm) {
                        (*rm).end.store(u0, Ordering::Relaxed);
                        (*rm).state.store(1, Ordering::Release);
                    } else {
                        if realize_remote_map(eid, m0, m1 - m0, offset, prot, imm) {
                            record_completed_remote(m0, m1);
                        }
                        (*rm).state.store(0, Ordering::Release);
                        port_gone(eid as u64);
                    }
                }
            }
        }
        invalidate_completed_remote(u0, u1);
    }
    if g_local_count.load(Ordering::Relaxed) == 0 && !g_has_restored.load(Ordering::Relaxed) {
        return;
    }
    let mut lg = LocalGuard::new();
    lg.remove_overlap_locked(u0, u1);
}

pub fn on_protect(addr: u64, len: u64, new_prot: c_int) {
    if len == 0 {
        return;
    }
    // write_code restores RX. Stop rewriting as soon as a mapping requests anything else.
    if new_prot != (PROT_READ | PROT_EXEC) {
        crate::isa_compat::forget(addr, len);
    }
    let lo = addr;
    let hi = addr.wrapping_add(len);
    if (new_prot & PROT_READ) == 0 && lo < kRemoteHi && hi > kRemoteLo {
        invalidate_completed_remote(lo, hi);
    }
    if g_local_count.load(Ordering::Relaxed) == 0 && !g_has_restored.load(Ordering::Relaxed) {
        return;
    }
    let mut lg = LocalGuard::new();
    if (new_prot & PROT_WRITE) != 0 || (new_prot & PROT_READ) == 0 {
        // Becoming writable (may be dirtied without faulting) or unreadable: drop CoW/shared tracking.
        lg.remove_overlap_locked(lo, hi);
        return;
    }
    lg.invalidate_restored(lo, hi);
    // Remaining read-only (PROT_READ or PROT_READ|PROT_EXEC): keep cow_ro clean, update orig_prot.
    let mut i = lg.used() as isize - 1;
    while i >= 0 {
        let iu = i as usize;
        i -= 1;
        if iu >= lg.used() {
            continue;
        }
        let orig = lg.get(iu);
        if orig.hi <= lo || orig.lo >= hi {
            continue;
        }
        if orig.entry_id == ANON_PURGEABLE && (lo > orig.lo || hi < orig.hi) {
            lg.erase_slot_locked(iu);
            continue;
        }
        if lo <= orig.lo && hi >= orig.hi {
            lg.get_mut(iu).orig_prot = new_prot;
        } else {
            // Partial protect: remove and re-insert split pieces with updated orig_prot.
            lg.erase_slot_locked(iu);
            if orig.lo < lo {
                let mut left = orig;
                left.hi = lo;
                if !lg.insert_slot_locked(left) && left.cow_ro && (left.orig_prot & PROT_WRITE) != 0 {
                    mprotect(left.lo, left.hi - left.lo, left.orig_prot);
                }
            }
            let mut mid = orig;
            mid.lo = orig.lo.max(lo);
            mid.hi = orig.hi.min(hi);
            mid.file_off += mid.lo - orig.lo;
            mid.orig_prot = new_prot;
            lg.insert_slot_locked(mid);
            if hi < orig.hi {
                let mut right = orig;
                right.lo = hi;
                right.file_off += hi - orig.lo;
                if !lg.insert_slot_locked(right) && right.cow_ro && (right.orig_prot & PROT_WRITE) != 0 {
                    mprotect(right.lo, right.hi - right.lo, right.orig_prot);
                }
            }
        }
    }
}

fn clear_completed() {
    // SAFETY: single-threaded fork/exec. Keep the generation monotonic across TLS reuse.
    unsafe { (*g_restored.get()).fill(EMPTY_RESTORED) };
    g_has_restored.store(false, Ordering::Relaxed);
    let (c, next, gen) = completed();
    c.fill(CompletedRemote::default());
    *next = 0;
    *gen = 0;
    g_completed_count.store(0, Ordering::Relaxed);
}

pub fn reset_local() {
    // Called during exec (single-threaded after fork): clear the spinlocks directly in case
    // another parent thread held them at the moment of fork(), matching vm::reset().
    COPY_BUSY.store(false, Ordering::Relaxed);
    g_local_lock.store(false, Ordering::Relaxed);
    // SAFETY: single-threaded at exec (and tests).
    unsafe {
        (*g_local.get()).fill(LocalMap::default());
        *g_local_used.get() = 0;
    }
    g_local_count.store(0, Ordering::Relaxed);
    g_cow_count.store(0, Ordering::Relaxed);
    g_completed_lock.store(false, Ordering::Relaxed);
    clear_completed();
    crate::isa_compat::forget_all();
}

pub fn reset_lock_after_fork() {
    COPY_BUSY.store(false, Ordering::Relaxed);
    g_local_lock.store(false, Ordering::Relaxed);
    g_completed_lock.store(false, Ordering::Relaxed);
    clear_completed();
    crate::isa_compat::reset_after_fork();
}

/// Returns the logical guest protection for `addr` (restoring PROT_WRITE if `addr` is
/// temporarily write-protected for CoW). O(1) fast exit when no CoW mappings exist.
pub fn logical_prot(addr: u64, host_prot: c_int) -> c_int {
    if g_cow_count.load(Ordering::Relaxed) == 0 {
        return host_prot;
    }
    let lg = LocalGuard::new();
    for m in lg.maps() {
        if m.cow_ro && addr >= m.lo && addr < m.hi {
            return m.orig_prot;
        }
    }
    host_prot
}

/// madvise(MADV_ZERO) within this task: the whole guest pages [addr, addr + size) read as zeroes
/// after. Whatever the memory is, ikernel does not fault on it. It ends at a page that XNU does
/// not zero, with the reason (a kern_return_t): one that cannot be written (1 if nothing is
/// mapped there, else 2), one of a file (2 if shared, 8 if private), or of a copy not written to
/// yet (8). The pages before it are zeroed, it and those after it are left as they were.
pub fn zero(addr: u64, size: u64) -> c_int {
    // In steps: can_store brings memory in that nobody touched yet, and the step gives it back.
    const kStep: u64 = 256 * vm::kPage;
    let end = addr + size;
    let mut at = addr;
    while at < end {
        let stop = end.min(at + kStep);
        let copy = unwritten_copy(at, stop);
        let mut good = at;
        while good < copy && can_store(good) {
            good += vm::kPage;
        }
        // Private anonymous memory gives its pages back and reads as zeroes. The host refuses
        // MADV_FREE on any other, changing nothing of it: what that is decides.
        if good > at {
            // SAFETY: madvise on a guest range.
            let refused = unsafe {
                libc::madvise(at as *mut c_void, (good - at) as usize, MADV_FREE) != 0
                    || libc::madvise(at as *mut c_void, (good - at) as usize, libc::MADV_DONTNEED) != 0
            };
            if refused {
                let kr = zero_mappings(at, good);
                if kr != 0 {
                    return kr;
                }
            }
        }
        if good < stop {
            return if good == copy { kKernNoAccess } else { zero_refused_at(good) };
        }
        at = good;
    }
    0
}

/// Maps entry `fd` over [dst, dst + size) as a write-protected CoW snapshot, tracked in LocalMap.
#[allow(clippy::too_many_arguments)]
fn map_snapshot_at(dst: u64, size: u64, idx: c_int, foff: u64, dst_prot: c_int, snap_prot: c_int, fd: c_int) -> bool {
    let mut lg = LocalGuard::new();
    lg.remove_overlap_locked(dst, dst + size);
    let dm = lm(dst, dst + size, idx, foff, dst_prot, true, false, true);
    if !lg.insert_slot_locked(dm) {
        return false;
    }
    vm::note_ro_cache_write(dst, size);
    // SAFETY: maps the entry file over the checked guest destination.
    let r = unsafe {
        libc::mmap(
            dst as *mut c_void,
            size as usize,
            snap_prot,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            fd,
            foff as libc::off_t,
        )
    };
    if r != libc::MAP_FAILED {
        true
    } else {
        lg.remove_overlap_locked(dst, dst + size);
        false
    }
}

/// mach_vm_copy within this task: large aligned, non-overlapping copies use CoW for one
/// private destination mapping and stage the source before copying across writable mappings.
pub fn vm_copy(src: u64, size: u64, dst: u64) -> c_int {
    if size == 0 {
        return 0;
    }
    if !vm::range_in_guest(src, size) || !vm::range_in_guest(dst, size) {
        return kKernInvalidAddress;
    }

    // Small, unaligned, or overlapping copies take the bytes.
    if size < kCowMinSize || ((src | dst | size) & (vm::kPage - 1)) != 0 || (src < dst + size && dst < src + size) {
        return copy_bytes(src, size, dst, false);
    }

    let mut target = CopyTarget::kBytes;
    let mut dst_prot = 0;
    let kr = classify_copy_target(dst, size, &mut target, &mut dst_prot);
    if kr != 0 {
        return kr;
    }
    if target == CopyTarget::kBytes {
        return copy_bytes(src, size, dst, true);
    }
    // The snapshot keeps the destination's protection, write-protected until it is written.
    let snap_prot = dst_prot & !PROT_WRITE;

    ensure_table();

    // Fast path 1: src is already backed by a clean immutable CoW snapshot in LocalMap.
    let mut sm = LocalMap::default();
    if find_local_covering(src, size, &mut sm) && sm.cow_ro && sm.immutable {
        if retain_object(sm.entry_id, Some(true)).is_some() {
            let fd = fd_for(sm.entry_id, true);
            if fd >= 0 {
                let foff = sm.file_off + (src - sm.lo);
                let mapped_ok = map_snapshot_at(dst, size, sm.entry_id, foff, dst_prot, snap_prot, fd);
                // SAFETY: our fd.
                unsafe { libc::close(fd) };
                port_gone(sm.entry_id as u64);
                if mapped_ok {
                    ilog!(
                        kVm,
                        "vm_copy zero-copy %#llx+%#llx -> %#llx (entry %d)",
                        src as c_ulonglong,
                        size as c_ulonglong,
                        dst as c_ulonglong,
                        sm.entry_id
                    );
                    return 0;
                }
            } else {
                port_gone(sm.entry_id as u64);
            }
        }
    }

    // Fast path 2: first large copy of a private readable mapping -> create ONE immutable
    // snapshot entry, remap both src (if private) and dst as MAP_PRIVATE|PROT_READ CoW.
    let mut mi = MapInfo::new();
    if map_info(src, &mut mi) && mi.lo <= src && src + size <= mi.hi && (mi.prot & PROT_READ) != 0 {
        let mut idx: c_int = -1;
        let fd = new_backing(size, &mut idx, true, Ledger::kNone);
        if fd >= 0 {
            let guarded = !mi.shared && begin_cow_guard(src, size, mi.prot);
            // SAFETY: a shared mapping of the new entry file.
            let tmp = unsafe {
                libc::mmap(ptr::null_mut(), size as usize, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd, 0)
            };
            if tmp != libc::MAP_FAILED {
                if !guarded || !copy_sparse(tmp, src, size, idx, &mi) {
                    safe_copy_from_guest(tmp, src, size, idx);
                }
                // SAFETY: the mapping made above.
                unsafe { libc::munmap(tmp, size as usize) };

                let src_mapped = guarded && commit_cow_guard(src, size, idx, fd, mi.prot);

                let dst_ok = map_snapshot_at(dst, size, idx, 0, dst_prot, snap_prot, fd);
                // SAFETY: our fd.
                unsafe { libc::close(fd) };
                if src_mapped || dst_ok {
                    port_gone(idx as u64);
                } else {
                    discard_new_entry(idx);
                }
                if dst_ok {
                    ilog!(
                        kVm,
                        "vm_copy snapshot %#llx+%#llx -> %#llx (new entry %d)",
                        src as c_ulonglong,
                        size as c_ulonglong,
                        dst as c_ulonglong,
                        idx
                    );
                    return 0;
                }
            } else {
                if guarded {
                    abort_cow_guard(src, size);
                }
                // SAFETY: our fd.
                unsafe { libc::close(fd) };
                discard_new_entry(idx);
            }
        }
    }

    copy_bytes(src, size, dst, true)
}

/// mach_make_memory_entry_64. *size in/out; returns a kern_return_t and the new entry's
/// send right name in *name. Its protection is permission's; a view of a parent may not have
/// more than the parent's (KERN_PROTECTION_FAILURE).
pub fn make_entry(size: &mut u64, offset: u64, permission: u32, parent: u32, name: &mut u32) -> c_int {
    ensure_table();
    let len = vm::round_up(*size);
    if len == 0 {
        return 4;
    }
    let mut prot = permission as c_int & 7;
    if parent != 0 {
        let mut pidx = 0u64;
        if ipc::kobject_of(parent, Some(&mut pidx)) != Kobj::kMemEntry {
            return 4;
        }
        // VM_PROT_IS_MASK asks for as much of it as the parent gives; more than it gives is refused otherwise.
        if permission & VM_PROT_IS_MASK != 0 {
            prot &= entry_prot(pidx);
        }
        if prot & !entry_prot(pidx) != 0 {
            return kKernProtectionFailure;
        }
        // A sub-range of an existing entry: a view of its object.
        let Some(port) = port_for_range(pidx, vm::round_down(offset), len, None, prot) else { return 4 };
        *size = len;
        *name = port;
        return 0;
    }

    let named_create = (permission & 0x020000/*NAMED_CREATE*/) != 0;
    let want_copy = (permission & 0x200000/*VM_COPY*/) != 0;
    let mut addr = 0u64;
    let mut purgeable = None;
    let mut slices = Vec::new();

    if !named_create {
        addr = vm::round_down(offset);
        if !vm::range_in_guest(addr, len) {
            return 1;
        }
        // Reuse a known local mapping without scanning /proc/self/maps.
        let mut l = LocalMap::default();
        let local = find_local_covering(addr, len, &mut l);
        if local && l.entry_id == ANON_PURGEABLE {
            // VM_SHARE must export the complete object. A share flag alone,
            // a prefix of a purgeable allocation or a VM_COPY cannot confer it.
            if !want_copy && permission & 0x400000 != 0 && offset == addr && l.lo == addr && l.hi == addr + len {
                if l.orig_prot & PROT_READ == 0 || (permission as c_int & 7) & !l.orig_prot != 0 {
                    return kKernProtectionFailure;
                }
                purgeable = Some(l);
            }
        } else if local && (if want_copy { l.cow_ro && l.immutable } else { l.shared && !l.immutable }) {
            let at = l.file_off + (addr - l.lo);
            if let Some(port) = port_for_range(l.entry_id as u64, at, len, Some(want_copy), prot) {
                *size = len;
                *name = port;
                ilog!(
                    kVm,
                    "memory entry from %#llx: shares entry %d (+%#llx)",
                    offset as c_ulonglong,
                    l.entry_id,
                    at as c_ulonglong
                );
                return 0;
            }
        }

        // One look at the mappings for an entry that shares the memory: whether one entry's file already backs all of
        // it, and the parts to map again where none does.
        if !want_copy {
            if purgeable.is_none() {
                prepare_write(addr, len);
            }
            let source = share_source(addr, len);
            if let Some((id, at)) = source.entry {
                if let Some(port) = port_for_range(id as u64, at, len, Some(false), prot) {
                    *size = len;
                    *name = port;
                    ilog!(
                        kVm,
                        "memory entry from %#llx: shares mapped entry %d (+%#llx)",
                        offset as c_ulonglong,
                        id,
                        at as c_ulonglong
                    );
                    return 0;
                }
            }
            if !source.covered {
                return kKernInvalidAddress;
            }
            slices = source.slices;
            if let Some(source) = purgeable {
                slices = vec![ShareSlice { lo: addr, hi: addr + len, prot: source.orig_prot }];
            }
        }
    }

    let mut idx: c_int = -1;
    let ledger = if purgeable.is_some() {
        Ledger::kPurgeable
    } else if !named_create {
        Ledger::kNone
    } else if (permission & 0x040000/*PURGABLE*/) != 0 {
        Ledger::kPurgeable
    } else if (permission & 0x002000/*LEDGER_TAGGED*/) != 0 {
        Ledger::kTagged
    } else {
        Ledger::kNone
    };
    let fd = new_backing(len, &mut idx, !named_create && want_copy, ledger);
    if fd < 0 {
        return 6; // KERN_RESOURCE_SHORTAGE
    }

    if !named_create {
        if let Err(kr) = allow_shared_exec(fd, &mut slices) {
            // SAFETY: our fd.
            unsafe { libc::close(fd) };
            discard_new_entry(idx);
            return kr;
        }
        // If making a large VM_COPY snapshot from a private mapping, also CoW-guard src so any
        // repeat VM_COPY on the same unmodified buffer hits zero-copy too.
        let mut guarded = false;
        let mut mi = MapInfo::new();
        let mut orig_prot = PROT_READ | PROT_WRITE;
        if want_copy && len >= kCowMinSize {
            if map_info(addr, &mut mi)
                && mi.lo <= addr
                && addr + len <= mi.hi
                && !mi.shared
                && (mi.prot & PROT_READ) != 0
            {
                orig_prot = mi.prot;
                guarded = begin_cow_guard(addr, len, orig_prot);
            }
        }

        // SAFETY: a shared mapping of the new entry file.
        let tmp = unsafe {
            libc::mmap(ptr::null_mut(), len as usize, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd, 0)
        };
        if tmp == libc::MAP_FAILED {
            if guarded {
                abort_cow_guard(addr, len);
            }
            // SAFETY: our fd.
            unsafe { libc::close(fd) };
            discard_new_entry(idx);
            return 6;
        }
        let copy_error = if purgeable.is_some() {
            read_guest_bytes(tmp, addr, len, |_, _| kKernProtectionFailure)
        } else if want_copy {
            if guarded && copy_sparse(tmp, addr, len, idx, &mi) {
                0
            } else {
                stage_source(tmp, addr, len)
            }
        } else {
            safe_copy_from_guest(tmp, addr, len, idx);
            0
        };
        // SAFETY: the mapping made above.
        unsafe { libc::munmap(tmp, len as usize) };
        if copy_error != 0 {
            if guarded {
                abort_cow_guard(addr, len);
            }
            // SAFETY: the backing has not been published.
            unsafe { libc::close(fd) };
            discard_new_entry(idx);
            return copy_error;
        }

        if want_copy {
            if guarded {
                commit_cow_guard(addr, len, idx, fd, orig_prot);
            }
        } else {
            // Shared extract (VM_SHARE or plain named entry): replace each part of the owner's range with the same
            // pages of the file, so both sides see them, and record it in LocalMap.
            vm::note_ro_cache_write(addr, len);
            let mut lg = LocalGuard::new();
            // No lock was held across the guest copy. A concurrent unmap,
            // overwrite or protection change invalidates this extraction.
            if purgeable.is_some_and(|source| {
                !lg.maps().iter().any(|m| {
                    m.entry_id == ANON_PURGEABLE && m.file_off == source.file_off && m.orig_prot == source.orig_prot
                })
            }) {
                drop(lg);
                // SAFETY: this call owns the unpublished file.
                unsafe { libc::close(fd) };
                discard_new_entry(idx);
                return kKernInvalidAddress;
            }
            lg.remove_overlap_locked(addr, addr + len);
            for (i, s) in slices.iter().enumerate() {
                let n = (s.hi - s.lo) as usize;
                // SAFETY: maps the entry file over the part of the guest range it was copied from.
                let failed = unsafe {
                    let flags = libc::MAP_SHARED | libc::MAP_FIXED;
                    let at = (s.lo - addr) as libc::off_t;
                    libc::mmap(s.lo as *mut c_void, n, s.prot, flags, fd, at) == libc::MAP_FAILED
                };
                if failed {
                    let kr = if exec_denied(errno()) { kKernProtectionFailure } else { kKernInvalidAddress };
                    drop(lg);
                    // SAFETY: our fd.
                    unsafe { libc::close(fd) };
                    if i == 0 {
                        discard_new_entry(idx);
                    } else {
                        port_gone(idx as u64);
                    }
                    return kr;
                }
                if s.prot & PROT_EXEC != 0 {
                    vm::clear_cache(s.lo, s.hi);
                }
            }
            for s in &slices {
                lg.insert_slot_locked(lm(s.lo, s.hi, idx, s.lo - addr, s.prot, false, true, false));
            }
        }
    }

    // SAFETY: our fd.
    unsafe { libc::close(fd) };
    *size = len;
    *name = port_for(idx as u64, prot); // takes over the reference the entry was made with
    ilog!(
        kVm,
        "memory entry %d: %#llx bytes (flags %#x) from %#llx",
        idx,
        len as c_ulonglong,
        permission,
        offset as c_ulonglong
    );
    0
}

/// Assign the single object charge under the same lock that guards entry reuse.
/// Physical residency is still managed by the host.
pub fn assign_ownership(index: u64, target_pid: Option<i32>, tag: i32, flags: i32) -> bool {
    let index = entry_range(index);
    if index == 0 || index >= kEntries as u64 || !(-1..=5).contains(&tag) || flags & !3 != 0 {
        return false;
    }
    ensure_table();
    let _h = shm::Hold::new(table_lock());
    if ports(index as usize) == 0 {
        return false;
    }
    // SAFETY: index checked, object metadata protected by the shared lock.
    let entry = unsafe { &mut (*g_ptr()).entries[index as usize] };
    if !entry.used
        || entry.immutable
        || entry.ledger == Ledger::kNone
        || (tag == 0 && entry.ledger != Ledger::kPurgeable)
    {
        return false;
    }
    if let Some(pid) = target_pid {
        entry.charged_pid = pid;
    }
    if tag != -1 {
        entry.ledger_tag = tag;
    }
    entry.ledger_flags = flags;
    true
}

#[cfg(test)]
pub(crate) fn charge_for_test(index: u64) -> (i32, i32, i32, u64) {
    let _h = shm::Hold::new(table_lock());
    // SAFETY: tests pass a live, full entry id.
    let entry = unsafe { (*g_ptr()).entries[entry_range(index) as usize] };
    (entry.charged_pid, entry.ledger_tag, entry.ledger_flags, entry.size)
}

#[cfg(test)]
pub fn ledger_of(index: u64) -> Ledger {
    ensure_table();
    let _h = shm::Hold::new(table_lock());
    let tb = g_ptr();
    if index == 0 || index >= kEntries as u64 {
        return Ledger::kNone;
    }
    // SAFETY: g->lock held and index in 1..kEntries.
    unsafe {
        if !(*tb).entries[index as usize].used {
            return Ledger::kNone;
        }
        (*tb).entries[index as usize].ledger
    }
}

#[cfg(test)]
pub(crate) fn set_entry_ledger_for_test(index: usize, used: bool, ledger: Ledger) {
    ensure_table();
    let _h = shm::Hold::new(table_lock());
    // SAFETY: g->lock held; caller passes index in 1..kEntries.
    unsafe {
        let tb = g_ptr();
        (*tb).entries[index] = Entry { used, refs: u64::from(used), ledger, ..Default::default() };
    }
}

/// Grows entry i's file so a mapping that reaches past the object's end reads zeros there instead of raising SIGBUS.
/// Under the lock, so that of two growing it at once the shorter does not cut the longer. The caller holds a
/// reference. False: the file is still too short.
fn grow_file(fd: c_int, i: usize, want: u64) -> bool {
    if want > i64::MAX as u64 {
        return false;
    }
    let _h = shm::Hold::new(table_lock());
    if want <= file_size(i).load(Ordering::Relaxed) {
        return true;
    }
    let had = file_size(i).load(Ordering::Relaxed);
    // SAFETY: the entry's fields under the lock; ftruncate and fallocate on our fd. Only this function changes the
    // length of a live entry's file.
    while unsafe {
        if (*g_ptr()).entries[i].reserved {
            libc::fallocate(fd, 0, had as libc::off_t, (want - had) as libc::off_t)
        } else {
            libc::ftruncate(fd, want as libc::off_t)
        }
    } != 0
    {
        if errno() != libc::EINTR {
            return false;
        }
    }
    file_size(i).store(want, Ordering::Release);
    refs(i).fetch_add(kSizeSeqStep, Ordering::AcqRel);
    true
}

/// A reference held while an entry is mapped, so that a collection neither unlinks its file before it is opened nor
/// misses the mapping it has not made yet.
struct Pin(usize);

impl Drop for Pin {
    fn drop(&mut self) {
        drop_ref(self.0);
    }
}

/// The pages of the entry's file that [offset, offset + size) of a port's object is: where they start, their length
/// and their end. A view is not mapped past its end; a whole object is, and grows.
fn file_range(base: u64, view_len: Option<u64>, offset: u64, size: u64) -> Option<(u64, u64, u64)> {
    let len = size.checked_add(vm::kPage - 1)? & !(vm::kPage - 1);
    let end = offset.checked_add(len)?;
    if len == 0 || view_len.is_some_and(|view| end > view) {
        return None;
    }
    Some((base.checked_add(offset)?, len, base.checked_add(end)?))
}

/// mach_vm_map of a memory entry (by its index, the kobject data). Returns a kern_return_t.
#[allow(clippy::too_many_arguments)]
pub fn map_entry(
    index: u64,
    addr_io: &mut u64,
    mut size: u64,
    mask: u64,
    flags: u32,
    offset: u64,
    copy: bool,
    cur_prot: c_int,
) -> c_int {
    let (base, view_len) = entry_view(index);
    let index = entry_index(index);
    ensure_table();
    if index == 0 {
        return 4;
    }
    let (e, _pin) = {
        let _h = shm::Hold::new(table_lock());
        // SAFETY: g->lock held; index in 1..kEntries.
        let e = unsafe { (*g_ptr()).entries[index as usize] };
        if !e.used {
            return 4;
        }
        add_ref_locked(index as usize);
        (e, Pin(index as usize))
    };
    if size == 0 {
        size = view_len.unwrap_or(e.size).saturating_sub(offset);
    }
    let Some((offset, len, end)) = file_range(base, view_len, offset, size) else { return 4 };

    let use_private = copy || e.immutable;
    let need_grow = end > e.file_size;
    let fd = fd_for(index as c_int, use_private && !need_grow);
    if fd < 0 {
        return 4;
    }
    // The mapping may reach past the object's end (rounded sizes, offsets into it): grow
    // the file so those pages read as zeros instead of raising SIGBUS.
    if need_grow && !grow_file(fd, index as usize, end) {
        // SAFETY: our fd.
        unsafe { libc::close(fd) };
        return kKernResourceShortage;
    }
    let prot = wanted_prot(cur_prot, PROT_READ);
    // A private mapping shows what is written through a shared one until it is written itself, so a copy of an object
    // that can change is a copy of its bytes.
    let mut snapshot = copy && !e.immutable;
    if !snapshot && prot & PROT_EXEC != 0 && flags & 0x4000 != 0 {
        let kr = probe_exec(fd, prot, use_private);
        if kr != 0 && !(use_private && kr == kKernProtectionFailure) {
            // SAFETY: our fd.
            unsafe { libc::close(fd) };
            return kr;
        }
        snapshot = kr != 0;
    }
    let flags = flags & !vm::VM_FLAGS_PURGABLE;
    if snapshot {
        let mut bytes = || stage_private_from_fd(fd, len, offset, prot);
        let kr = vm::map_prepared(addr_io, len, mask, flags, prot, &mut bytes);
        // SAFETY: our fd.
        unsafe { libc::close(fd) };
        if kr == 0 && prot & PROT_EXEC != 0 {
            vm::clear_cache(*addr_io, *addr_io + len);
        }
        return kr;
    }
    let mut addr = *addr_io;
    // Reserve the range like an anonymous allocation, then put the object there.
    let kr = vm::map_anon(&mut addr, len, mask, flags, PROT_NONE);
    if kr != 0 {
        // SAFETY: our fd.
        unsafe { libc::close(fd) };
        return kr;
    }
    // For immutable CoW snapshots >= kCowMinSize, map write-protected initially and track in
    // LocalMap so immediate client `mach_vm_copy` (e.g. CSStore moving into a tagged heap
    // range) stays zero-copy; any guest write transparently unprotects via on_write_fault().
    let track_cow = e.immutable && len >= kCowMinSize && (prot & PROT_READ) != 0;
    let mut map_prot = if track_cow { prot & !PROT_WRITE } else { prot };
    let mut tracked = false;
    if track_cow {
        let mut lg = LocalGuard::new();
        lg.remove_overlap_locked(addr, addr + len);
        tracked = lg.insert_slot_locked(lm(addr, addr + len, index as c_int, offset, prot, true, false, true));
        if !tracked {
            map_prot = prot;
        }
    }
    // SAFETY: maps the entry file over the range just reserved.
    let (r, err) = unsafe {
        let r = libc::mmap(
            addr as *mut c_void,
            len as usize,
            map_prot,
            (if use_private { libc::MAP_PRIVATE } else { libc::MAP_SHARED }) | libc::MAP_FIXED,
            fd,
            offset as libc::off_t,
        );
        (r, errno())
    };
    if r == libc::MAP_FAILED {
        if tracked {
            on_unmap(addr, len);
        }
        let refused = prot & PROT_EXEC != 0 && exec_denied(err);
        let copied = refused && use_private && map_private_from_fd(fd, addr, len, offset, prot);
        // SAFETY: our fd.
        unsafe { libc::close(fd) };
        if copied {
            *addr_io = addr;
            return 0;
        }
        vm::release(addr, len);
        return if refused { kKernProtectionFailure } else { 3 };
    }
    // SAFETY: our fd.
    unsafe { libc::close(fd) };
    if prot & PROT_EXEC != 0 {
        vm::clear_cache(addr, addr + len);
    }
    if !tracked {
        let mut lg = LocalGuard::new();
        lg.remove_overlap_locked(addr, addr + len);
        if !use_private {
            lg.insert_slot_locked(lm(addr, addr + len, index as c_int, offset, prot, false, true, false));
        } else if e.immutable && (prot & PROT_WRITE) == 0 {
            lg.insert_slot_locked(lm(addr, addr + len, index as c_int, offset, prot, true, false, true));
        }
    }
    *addr_io = addr;
    ilog!(kVm, "map memory entry %llu at %#llx+%#llx", index as c_ulonglong, addr as c_ulonglong, len as c_ulonglong);
    0
}

/// Moves private anonymous memory into an entry's file before it gets a second address. An entry made of it later
/// (mach_make_memory_entry_64) names that file: were only the exported address moved to a new one, a writer at the other
/// would no longer be seen (launchservicesd's shared seeds, read by WindowServer).
fn make_exportable(addr: u64, len: u64, prot: c_int) -> bool {
    if !crate::features::on(crate::features::Feature::ExportRemap) {
        return false;
    }
    ensure_table();
    for last in [false, true] {
        let mut i = 0;
        let fd = new_file(len, &mut i, false, true, Ledger::kNone);
        let ok = fd >= 0 && vm::make_shareable(addr, len, prot, Some(fd));
        let err = errno();
        if fd >= 0 {
            // SAFETY: our fd.
            unsafe { libc::close(fd) };
        }
        if ok {
            port_gone(i as u64); // the mapping keeps the file now
            return true;
        }
        if fd >= 0 {
            discard_new_entry(i);
        }
        if last || (err != libc::ENOSPC && err != libc::EDQUOT) {
            break;
        }
        reclaim_dead_remote();
        collect(0);
    }
    false
}

// mach_vm_remap without copy: the pages at [start, start + len) at dst too, so that a
// write at either address is read at the other (AttributeGraph grows its table so and keeps
// using pointers into the old one: with a copy, every SwiftUI program stopped at
// "attribute failed to set an initial value" once its table had grown). Shared memory is
// mapped again; private anonymous memory first becomes shared memory of this process. False,
// with dst to be filled another way, where part of the range is neither.
fn share_range(start: u64, len: u64, dst: u64, first_mi: Option<&MapInfo>) -> bool {
    let mut p = start;
    while p < start + len {
        let mut mi_own = MapInfo::new();
        let mi: &MapInfo = match first_mi {
            Some(f) if p == start => f,
            _ => {
                if !map_info(p, &mut mi_own) {
                    return false;
                }
                &mi_own
            }
        };
        let n = (if mi.hi < start + len { mi.hi } else { start + len }) - p;
        if !mi.shared {
            let anonymous = mi.path[0] == 0 || mi.path[0] == b'[';
            if !anonymous || (mi.prot & PROT_EXEC) != 0 {
                return false;
            }
            // Without room on the disk the pages are shared within this process, by a memory file.
            if !make_exportable(p, n, mi.prot) && !vm::make_shareable(p, n, mi.prot, None) {
                return false;
            }
        }
        if !vm::share_at(p, n, dst + (p - start)) {
            return false;
        }
        p += n;
    }
    true
}

/// The same pages as [start, start + len), one mapping `mi`, at a host address.
fn share_staged(start: u64, len: u64, mi: &MapInfo, prot: c_int) -> vm::Prepared {
    // SAFETY: a reservation that share_range maps over, unmapped again where it fails.
    unsafe {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let p = libc::mmap(ptr::null_mut(), len as usize, PROT_NONE, flags, -1, 0);
        if p == libc::MAP_FAILED {
            return Err(kKernResourceShortage);
        }
        if !share_range(start, len, p as u64, Some(mi)) {
            libc::munmap(p, len as usize);
            return Err(kKernInvalidAddress);
        }
        if mprotect(p as u64, len, prot) != 0 {
            libc::munmap(p, len as usize);
            return Err(kKernProtectionFailure);
        }
        Ok(p)
    }
}

/// What mach_vm_remap_new asks of its source: it is all there, and may be read for a copy, or used as the new mapping
/// will be. The protections are the caller's, now and at most.
fn check_remap(start: u64, len: u64, copy: bool, (cur, max): (c_int, c_int)) -> c_int {
    if (cur | max) & !7 != 0 || cur & !max != 0 {
        return 4;
    }
    if max & (PROT_WRITE | PROT_EXEC) == PROT_WRITE | PROT_EXEC {
        return kKernProtectionFailure;
    }
    let (end, mut at, mut kr) = (start + len, start, 0);
    visit_maps(start, |lo, hi, _, host_prot, _, _| {
        if lo > at {
            return false;
        }
        let to = hi.min(end);
        while at < to && kr == 0 {
            // Free guest memory is mapped without access by the host's reservation.
            if host_prot == PROT_NONE && vm::is_free(at, vm::kPage) {
                kr = kKernInvalidAddress;
                break;
            }
            let has = logical_prot(at, host_prot);
            if if copy { has & PROT_READ == 0 } else { has & cur != cur } {
                kr = kKernProtectionFailure;
            }
            // With no write-protected snapshot here the host's protection is the whole mapping's.
            at = if host_prot != PROT_NONE && g_cow_count.load(Ordering::Relaxed) == 0 { to } else { at + vm::kPage };
        }
        kr == 0 && at < end
    });
    if kr == 0 && at < end {
        kKernInvalidAddress
    } else {
        kr
    }
}

/// mach_vm_remap within this task: maps the pages at src again at *addr (file-backed
/// ranges map the same file; others are copied). A copy does not follow later writes, and a fixed destination may
/// overlap the source. `want` is mach_vm_remap_new's protections, now and at most. Returns a kern_return_t.
#[allow(clippy::too_many_arguments)]
pub fn remap(
    addr_io: &mut u64,
    size: u64,
    mask: u64,
    flags: u32,
    src: u64,
    copy: bool,
    want: Option<(c_int, c_int)>,
    cur: &mut c_int,
    max: &mut c_int,
) -> c_int {
    let off_in_page = src & (vm::kPage - 1);
    let start = vm::round_down(src);
    if size == 0 {
        return 4;
    }
    let Some(len) = size.checked_add(off_in_page + vm::kPage - 1).map(vm::round_down) else { return 1 };
    if !vm::range_in_guest(start, len) {
        return 1;
    }
    if let Some(want) = want {
        let kr = check_remap(start, len, copy, want);
        if kr != 0 {
            return kr;
        }
    }
    // Unprotect CoW src before shared remap so share_range sees the real private/shared state,
    // and preserve logical guest protection for both copy and shared paths.
    if !copy {
        prepare_write(start, len);
    }
    let mut mi = MapInfo::new();
    if !map_info(start, &mut mi) {
        return 1;
    }
    mi.prot = logical_prot(start, mi.prot);
    let dst_prot = want.map_or(mi.prot, |(cur, _)| cur);
    let dst_max = want.map_or(7, |(_, max)| max);
    let mut addr = *addr_io;
    let flags = flags & !vm::VM_FLAGS_PURGABLE;
    let whole = start + len <= mi.hi;
    let overlap =
        flags & (1 | 0x4000) == 0x4000 && vm::range_in_guest(addr, len) && addr < start + len && start < addr + len;
    // Clean pages of a private mapping follow what is written through a shared one, so only the copy of a private
    // mapping nothing writes maps the file again (the shared cache's code).
    let reuse_file = whole && !mi.shared && mi.path[0] == b'/' && mi.prot & (PROT_READ | PROT_WRITE) == PROT_READ;
    if overlap || (copy && !reuse_file) {
        // The source is read or given its second address before an overwrite can unmap any of it.
        let mut source = || {
            if copy {
                return stage(len, dst_prot, |to| stage_source(to, start, len));
            }
            // mremap moves one mapping at a time.
            if !whole {
                return Err(kKernInvalidAddress);
            }
            share_staged(start, len, &mi, dst_prot)
        };
        let kr = vm::map_prepared(&mut addr, len, mask, flags, dst_prot, &mut source);
        if kr != 0 {
            return kr;
        }
        if dst_prot & PROT_EXEC != 0 {
            vm::clear_cache(addr, addr + len);
        }
        *addr_io = addr + off_in_page;
        *cur = dst_prot;
        *max = dst_max;
        return 0;
    }
    let kr = vm::map_anon(&mut addr, len, mask, flags, PROT_NONE);
    if kr != 0 {
        return kr;
    }
    let mut done = false;
    let shared = !copy && share_range(start, len, addr, Some(&mi));
    if shared {
        if want.is_some() && mprotect(addr, len, dst_prot) != 0 {
            vm::release(addr, len);
            return kKernProtectionFailure;
        }
        done = true;
    } else if whole && mi.path[0] == b'/' {
        // File-backed (shared cache, a memory entry): map the same file pages, shared for a
        // memory entry without copy, private otherwise; code stays executable.
        // SAFETY: open/mmap/close of the file behind the source mapping, over the range just reserved.
        unsafe {
            let fd = libc::open(
                cstr(&mi.path),
                if (dst_prot & PROT_WRITE) != 0 && mi.shared {
                    libc::O_RDWR | libc::O_CLOEXEC
                } else {
                    libc::O_RDONLY | libc::O_CLOEXEC
                },
            );
            if fd >= 0 {
                let mf = (if mi.shared && !copy { libc::MAP_SHARED } else { libc::MAP_PRIVATE }) | libc::MAP_FIXED;
                // Private writable data may differ from the file: copy the current bytes.
                let rewrite = !mi.shared && (mi.prot & PROT_WRITE) != 0;
                let prot = dst_prot | if rewrite { PROT_WRITE } else { 0 };
                let r = libc::mmap(
                    addr as *mut c_void,
                    len as usize,
                    prot,
                    mf,
                    fd,
                    (mi.offset + (start - mi.lo)) as libc::off_t,
                );
                libc::close(fd);
                done = r != libc::MAP_FAILED;
                if done && rewrite {
                    safe_copy_from_guest(addr as *mut c_void, start, len, -1);
                    done = prot == dst_prot || mprotect(addr, len, dst_prot) == 0;
                }
            }
        }
    }
    if !done {
        // Anonymous memory: a copy (sharing would need the source moved into a file).
        if !copy {
            ilog!(kMissing, "mach_vm_remap %#llx: shared remap of anonymous memory done as a copy", src as c_ulonglong);
        }
        // SAFETY: anonymous memory over the range just reserved.
        let r = unsafe {
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;
            libc::mmap(addr as *mut c_void, len as usize, PROT_READ | PROT_WRITE, flags, -1, 0)
        };
        if r == libc::MAP_FAILED {
            vm::release(addr, len);
            return 3; // KERN_NO_SPACE
        }
        safe_copy_from_guest(addr as *mut c_void, start, len, -1);
        if mprotect(addr, len, dst_prot) != 0 {
            vm::release(addr, len);
            return kKernProtectionFailure;
        }
    }
    if dst_prot & PROT_EXEC != 0 {
        vm::clear_cache(addr, addr + len);
    }
    *addr_io = addr + off_in_page;
    *cur = dst_prot;
    *max = dst_max;
    ilog!(
        kVm,
        "remap %#llx+%#llx -> %#llx (%s)",
        src as c_ulonglong,
        size as c_ulonglong,
        *addr_io as c_ulonglong,
        if shared {
            c"the same pages".as_ptr()
        } else if done {
            cstr(&mi.path)
        } else {
            c"copy".as_ptr()
        }
    );
    0
}

/// Releases any pending cross-task mappings owned by a dying task.
pub fn task_gone(task: c_int) {
    if g_ptr().is_null() || task < 0 {
        return;
    }
    for i in 0..kRemoteMaps {
        let rm = remote_slot(i);
        // SAFETY: remote slots live in the shared table; atomics are accessed without &mut aliasing,
        // and plain fields (entry_id) are read only while we hold state == 2.
        unsafe {
            if (*rm).state.load(Ordering::Acquire) != 1 || (*rm).target_task.load(Ordering::Relaxed) != task {
                continue;
            }
            if (*rm).state.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                if (*rm).target_task.load(Ordering::Relaxed) == task {
                    let eid = (*rm).entry_id;
                    (*rm).state.store(0, Ordering::Release);
                    port_gone(eid as u64);
                } else {
                    (*rm).state.store(1, Ordering::Release);
                }
            }
        }
    }
}

/// Cross-task mach_vm_map / mach_vm_remap into another guest task (mapped lazily on first access).
#[allow(clippy::too_many_arguments)]
pub fn map_entry_remote(
    target_task: c_int,
    index: u64,
    addr_io: &mut u64,
    mut size: u64,
    mask: u64,
    flags: u32,
    offset: u64,
    copy: bool,
    cur_prot: c_int,
) -> c_int {
    let (base, view_len) = entry_view(index);
    let index = entry_index(index);
    ensure_table();
    if ipc::pid_of_task(target_task) < 0 {
        return 4;
    }
    if index == 0 {
        return 4;
    }
    let Some((imm, _)) = retain_object(index as c_int, None) else { return 4 };
    let e = {
        let _h = shm::Hold::new(table_lock());
        // SAFETY: g->lock held; index in 1..kEntries.
        unsafe { (*g_ptr()).entries[index as usize] }
    };
    if size == 0 {
        size = view_len.unwrap_or(e.size).saturating_sub(offset);
    }
    let Some((offset, len, end)) = file_range(base, view_len, offset, size) else {
        port_gone(index);
        return 4;
    };
    if end > e.file_size {
        let fd = fd_for(index as c_int, false);
        let grown = fd >= 0 && grow_file(fd, index as usize, end);
        if fd >= 0 {
            // SAFETY: our fd.
            unsafe { libc::close(fd) };
        }
        if !grown {
            port_gone(index);
            return kKernResourceShortage;
        }
    }
    if len > kRemoteHi - kRemoteLo {
        port_gone(index);
        return 3; // KERN_NO_SPACE
    }
    let prot = wanted_prot(cur_prot, PROT_READ | PROT_WRITE);
    if !copy && !imm && prot & PROT_EXEC != 0 {
        // The other task cannot be told later that the host refuses.
        let fd = fd_for(index as c_int, prot & PROT_WRITE == 0);
        let kr = if fd < 0 { 4 } else { probe_exec(fd, prot, false) };
        if fd >= 0 {
            // SAFETY: our fd.
            unsafe { libc::close(fd) };
        }
        if kr != 0 {
            port_gone(index);
            return kr;
        }
    }
    let (index, offset, imm) = if copy && !imm {
        let taken = snapshot_entry(index as c_int, offset, len);
        port_gone(index);
        let Some(taken) = taken else { return kKernResourceShortage };
        (taken as u64, 0, true)
    } else {
        (index, offset, imm)
    };
    let mut align = vm::kPage;
    let next_mask = mask.wrapping_add(1);
    if mask != 0 && (mask & next_mask) == 0 && next_mask > align {
        align = next_mask;
    }
    let mut addr = 0u64;
    let mut slot: isize = -1;
    let mut pass = 0;
    let tb = g_ptr();
    while pass < 2 && slot < 0 {
        if pass == 1 {
            reclaim_dead_remote();
        }
        pass += 1;
        let _h = shm::Hold::new(table_lock());
        // SAFETY: g->lock held.
        unsafe {
            let mut start_idx = (*tb).remote_hint % kRemoteMaps as i32;
            if start_idx < 0 {
                start_idx = 0;
            }
            for j in 0..kRemoteMaps {
                let cand = (start_idx as usize + j) % kRemoteMaps;
                if (*remote_slot(cand)).state.load(Ordering::Acquire) == 0 {
                    slot = cand as isize;
                    (*tb).remote_hint = ((cand + 1) % kRemoteMaps) as i32;
                    break;
                }
            }
            if slot < 0 {
                continue;
            }
            if (*tb).remote_cursor < kRemoteLo || (*tb).remote_cursor >= kRemoteHi {
                (*tb).remote_cursor = kRemoteLo;
            }
            let mut cur = ((*tb).remote_cursor + align - 1) & !(align - 1);
            if cur + len > kRemoteHi {
                cur = kRemoteLo;
            }
            addr = cur;
            (*tb).remote_cursor = cur + len;
            fill_remote(remote_slot(slot as usize), target_task, index as i32, prot, addr, len, offset, imm);
        }
    }
    if slot < 0 {
        port_gone(index);
        ilog!(kVm, "remote map entry %llu into task %d failed: pending table full", index as c_ulonglong, target_task);
        return 3; // KERN_NO_SPACE
    }
    // If the target exited while we were setting up the slot, cancel its pending mappings now.
    if ipc::pid_of_task(target_task) < 0 {
        task_gone(target_task);
        return 4;
    }
    let _ = flags;
    *addr_io = addr;
    ilog!(
        kVm,
        "remote map entry %llu into task %d -> %#llx+%#llx prot %d copy %d",
        index as c_ulonglong,
        target_task,
        addr as c_ulonglong,
        len as c_ulonglong,
        cur_prot,
        if copy { 1 } else { 0 } as c_int
    );
    0
}

#[allow(clippy::too_many_arguments)]
pub fn remap_remote(
    target_task: c_int,
    addr_io: &mut u64,
    size: u64,
    mask: u64,
    flags: u32,
    src: u64,
    copy: bool,
    want: Option<(c_int, c_int)>,
    cur: &mut c_int,
    max: &mut c_int,
) -> c_int {
    let off_in_page = src & (vm::kPage - 1);
    let start = vm::round_down(src);
    if size == 0 {
        return 4;
    }
    let Some(len) = size.checked_add(off_in_page + vm::kPage - 1).map(vm::round_down) else { return 1 };
    if !vm::range_in_guest(start, len) {
        return 1;
    }
    if let Some(want) = want {
        let kr = check_remap(start, len, copy, want);
        if kr != 0 {
            return kr;
        }
    }
    if !copy {
        prepare_write(start, len);
    }
    let mut mi = MapInfo::new();
    if !map_info(start, &mut mi) {
        return 1;
    }
    let prot = logical_prot(start, mi.prot);
    // Promote source range to a shared/copy memobj backing entry, then publish into target_task.
    let mut msz = len;
    let perm = (prot & 7) as u32
        | if copy {
            0x200000u32 /*VM_COPY*/
        } else {
            0
        };
    let mut mport = 0u32;
    let kr = make_entry(&mut msz, start, perm, 0, &mut mport);
    if kr != 0 {
        return kr;
    }
    let mut idx = 0u64;
    if ipc::kobject_of(mport, Some(&mut idx)) != Kobj::kMemEntry {
        ipc::port_deallocate(mport);
        return 4;
    }
    let mut addr = *addr_io;
    let dst_prot = want.map_or(prot, |(cur, _)| cur | kExactProt);
    let kr = map_entry_remote(target_task, idx, &mut addr, len, mask, flags, 0, copy, dst_prot);
    // Release our temporary port (map_entry_remote retained idx for the pending slot).
    ipc::port_deallocate(mport);
    if kr != 0 {
        return kr;
    }
    *addr_io = addr + off_in_page;
    *cur = dst_prot & 7;
    *max = want.map_or(7, |(_, max)| max);
    0
}

/// Async-signal-safe SIGSEGV hook for lazily realizing cross-task mappings.
pub fn on_remote_fault(fault_addr: u64) -> bool {
    if g_ptr().is_null() || !(kRemoteLo..kRemoteHi).contains(&fault_addr) {
        return false;
    }
    let self_task = ipc::current_task();
    for _pass in 0..2 {
        let mut waited = false;
        for i in 0..kRemoteMaps {
            let rm = remote_slot(i);
            // SAFETY: remote slots live in the shared table; atomics are accessed without &mut aliasing,
            // and plain fields are read only while we hold state == 2.
            unsafe {
                let st = (*rm).state.load(Ordering::Acquire);
                if st != 1 && st != 2 {
                    continue;
                }
                if (*rm).target_task.load(Ordering::Relaxed) != self_task {
                    continue;
                }
                let mut m0 = (*rm).addr.load(Ordering::Relaxed);
                let mut m1 = (*rm).end.load(Ordering::Relaxed);
                if fault_addr < m0 || fault_addr >= m1 {
                    continue;
                }
                if st == 2 {
                    // Another thread in this task is realizing or trimming this exact mapping.
                    if !wait_remote_slot(&(*rm).state) {
                        return false;
                    }
                    waited = true;
                    break;
                }
                if let Err(exp) = (*rm).state.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire) {
                    if exp == 2 {
                        if !wait_remote_slot(&(*rm).state) {
                            return false;
                        }
                        waited = true;
                        break;
                    }
                    continue;
                }
                // Re-verify ownership and range after winning state == 2 (slot may have been trimmed
                // or reused between our initial load and the CAS).
                m0 = (*rm).addr.load(Ordering::Relaxed);
                m1 = (*rm).end.load(Ordering::Relaxed);
                if (*rm).target_task.load(Ordering::Relaxed) != self_task || fault_addr < m0 || fault_addr >= m1 {
                    (*rm).state.store(1, Ordering::Release);
                    continue;
                }
                let eid = (*rm).entry_id;
                let len = m1 - m0;
                let offset = (*rm).offset;
                let prot = (*rm).prot;
                let use_private = (*rm).immutable;
                let ok = realize_remote_map(eid, m0, len, offset, prot, use_private);
                if ok {
                    record_completed_remote(m0, m1);
                }
                // Release the pending slot's reference now that the live VMA (or failure) owns the outcome.
                (*rm).state.store(0, Ordering::Release);
                port_gone(eid as u64);
                return ok;
            }
        }
        if !waited {
            break;
        }
    }
    // A peer thread may have finished realizing the mapping and cleared its pending slot before
    // we entered this handler. Allow a single retry for that completed mapping generation; a second
    // fault on the same page and generation is a genuine protection fault and returns false.
    retry_completed_remote(fault_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Tests share the process-global LocalMap and CompletedRemote tables; serialize them under default `cargo test`.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn staging_handles_overlap_faults_and_concurrent_copies() {
        let _t = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let overlap = |len: usize, seed: u8| {
            let mut data: Vec<u8> = (0..len + 31).map(|i| seed.wrapping_add(i as u8)).collect();
            let mut expected = data.clone();
            expected.copy_within(..len, 31);
            let p = data.as_mut_ptr() as u64;
            assert_eq!(copy_bytes(p, len as u64, p + 31, true), 0);
            assert_eq!(data, expected);
        };
        overlap(16 << 10, 1);
        overlap(COPY_STAGE_SIZE, 2);
        overlap(COPY_STAGE_SIZE + 1, 3);
        let mut dst = vec![42u8; 32 << 10];
        assert_eq!(copy_bytes(0, dst.len() as u64, dst.as_mut_ptr() as u64, true), kKernInvalidAddress);
        assert!(dst.iter().all(|&v| v == 42));
        assert!(!COPY_BUSY.swap(true, Ordering::Acquire));
        // A contending copy must leave the original caller's buffer claimed.
        overlap(32 << 10, 4);
        assert!(COPY_BUSY.load(Ordering::Relaxed));
        reset_lock_after_fork();
        assert!(!COPY_BUSY.load(Ordering::Relaxed));
        std::thread::scope(|scope| {
            scope.spawn(|| overlap(COPY_STAGE_SIZE, 5));
            overlap(COPY_STAGE_SIZE, 6);
        });
        assert!(!COPY_BUSY.load(Ordering::Relaxed));
    }

    #[test]
    fn a_file_mapping_with_zeroes_after_its_end_is_one_region() {
        const K: u64 = vm::kPage;
        // SAFETY: the test maps an address range of its own, whose ends are guest page boundaries.
        unsafe {
            let anon = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            let raw = libc::mmap(ptr::null_mut(), 8 * K as usize, 0, anon, -1, 0);
            assert_ne!(raw, libc::MAP_FAILED);
            let base = vm::round_up(raw as u64) + K;
            let fd = libc::memfd_create(c"/tail".as_ptr(), 0);
            let bytes = [0x5au8; 8192];
            assert_eq!(libc::write(fd, bytes.as_ptr().cast(), bytes.len()), 8192);
            let map = |at: u64, len: u64, prot: c_int, flags: c_int, fd: c_int, off: u64| {
                let p = libc::mmap(at as *mut c_void, len as usize, prot, flags | libc::MAP_FIXED, fd, off as i64);
                assert_eq!(p as u64, at);
            };
            if vm::host_page() >= K {
                return;
            }
            // Three pages of an 8 KiB file, as do_mmap lays them out.
            map(base, 3 * K, PROT_READ, libc::MAP_PRIVATE, fd, 0);
            let (lo, hi) = vm::private_file_tail(8192, 3 * K, vm::host_page()).unwrap();
            assert_eq!((lo, hi), (0x2000, K));
            map(base + lo, hi - lo, PROT_READ, anon, -1, 0);
            assert_eq!(*((base + 8191) as *const u8), 0x5a);
            assert_eq!(*((base + 8192) as *const u8), 0);
            assert_eq!(*((base + K - 1) as *const u8), 0);
            let at = |want: u64| {
                let r = guest_region(c"/proc/self/maps", want, |r| r.prot != 0).unwrap().unwrap();
                (r.lo - base, r.hi - base, r.offset, r.path.is_empty())
            };
            // Wherever one asks: before it, in the file, in the zeroes, in the pages after the file's end.
            for want in [base - 1, base, base + 8192, base + K, base + 2 * K + 5] {
                assert_eq!(at(want), (0, 3 * K, 0, false), "{:#x}", want - base);
            }
            // An anonymous mapping right after the zeroes, which the host joins with them, stays apart.
            map(base + K, K, PROT_READ, anon, -1, 0);
            map(base + 2 * K, K, 0, anon, -1, 0);
            for want in [base, base + 8192] {
                assert_eq!(at(want), (0, K, 0, false));
            }
            for want in [base + K, base + K + 9] {
                assert_eq!(at(want).0, K);
                assert_eq!(at(want).1, 2 * K);
                assert!(at(want).3);
            }
            libc::close(fd);
            libc::munmap(raw, 8 * K as usize);
        }
    }

    #[test]
    fn maps_suffix_boundaries_and_holes() {
        let mut bytes = Vec::new();
        let mut ends = Vec::new();
        for i in 1..=350 {
            let lo = 0x100000000u64 + i * 8192;
            let hi = lo + 4096;
            bytes.extend_from_slice(
                format!("{lo:x}-{hi:x} r--p 00000000 00:00 0  /{}\n", "x".repeat(i as usize % 71)).as_bytes(),
            );
            ends.push((hi, bytes.len()));
        }
        let mut offset = 0;
        for (hi, next) in ends {
            for addr in [hi - 4097, hi - 4096, hi - 1] {
                assert_eq!(maps_suffix(&bytes, addr).len(), bytes.len() - offset);
            }
            assert_eq!(maps_suffix(&bytes, hi).len(), bytes.len() - next);
            offset = next;
        }
        assert_eq!(maps_suffix(&bytes, u64::MAX), b"");
        bytes.extend_from_slice(b"malformed\n");
        assert_eq!(maps_suffix(&bytes, u64::MAX), &bytes);
    }

    #[test]
    fn maps_line() {
        let l = b"7f0000000-7f0004000 rw-s 00002000 00:05 1234     /data/x/.ikernel-shm/mem-42";
        let (lo, hi, perms, off, rest) = parse_maps_line(l).unwrap();
        assert_eq!((lo, hi, off), (0x7f0000000, 0x7f0004000, 0x2000));
        assert_eq!(&perms[..4], b"rw-s");
        assert_eq!(trim_spaces(rest), b"/data/x/.ikernel-shm/mem-42");
        // SAFETY: a zeroed Scan is valid (bools, integers and bytes).
        let mut scan: Box<Scan> = unsafe { Box::new_zeroed().assume_init() };
        (scan.cand[42], scan.cand[43], scan.remaining) = (true, true, 2);
        scan.line[..l.len()].copy_from_slice(l);
        scan.note_mapped_line(l.len());
        scan.note_mapped_line(l.len());
        assert_eq!((scan.cand[42], scan.cand[43], scan.remaining), (false, true, 1));
        let (_, _, _, _, rest) = parse_maps_line(b"1000-2000 r--p 00000000 00:00 0").unwrap();
        assert!(rest.is_empty());
    }

    /// Runs the calling test alone in a process of its own, as the table, the process list and the directory of the
    /// entries' files are the whole process's. True: this is that process.
    fn alone(test: &str) -> bool {
        const CHILD: &str = "IKERNEL_TEST_MEMOBJ";
        if std::env::var(CHILD).as_deref() == Ok(test) {
            let scratch = std::env::temp_dir().join(format!("ikernel-memobj-{}", std::process::id()));
            std::fs::create_dir(&scratch).unwrap();
            crate::path::set_shm_parent(&std::ffi::CString::new(scratch.as_os_str().as_encoded_bytes()).unwrap());
            shm::init();
            ipc::init(1);
            proc::init_first(1);
            init();
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("memobj::tests::{test}")])
            .env(CHILD, test)
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&text);
        assert!(output.status.success() && text.contains("1 passed"), "{text}");
        false
    }

    fn scratch_gone() {
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join(format!("ikernel-memobj-{}", std::process::id())));
    }

    fn dead() -> (i32, i64) {
        (counters().dead_entries.load(Ordering::Acquire), counters().dead_bytes.load(Ordering::Acquire))
    }

    fn live(i: c_int) -> bool {
        let _h = shm::Hold::new(table_lock());
        // SAFETY: g->lock held.
        unsafe { (*g_ptr()).entries[i as usize].used }
    }

    fn backing(len: u64) -> (c_int, c_int) {
        let mut i = 0;
        let fd = new_backing(len, &mut i, false, Ledger::kNone);
        assert!(fd >= 0 && i > 0);
        (i, fd)
    }

    fn object(name: u32) -> u64 {
        let mut data = 0;
        assert_eq!(ipc::kobject_of(name, Some(&mut data)), Kobj::kMemEntry);
        entry_range(data)
    }

    fn guest(pages: u64, flags: u32, at: u64) -> u64 {
        let mut addr = at;
        assert_eq!(vm::map_anon(&mut addr, pages * vm::kPage, 0, flags, 3), 0);
        addr
    }

    fn at(addr: u64) -> &'static AtomicU32 {
        // SAFETY: the tests pass guest memory they have mapped readable.
        unsafe { &*(addr as *const AtomicU32) }
    }

    #[test]
    fn a_view_keeps_its_place_in_the_object() {
        if !alone("a_view_keeps_its_place_in_the_object") {
            return;
        }
        let page = vm::kPage;
        assert_eq!(view_of(7, 1 << 34, page), None);
        assert_eq!(entry_view(view_of(7, 3 * page, 5 * page).unwrap()), (3 * page, Some(5 * page)));
        // Two mappings side by side, one of them not writable: one object, its parts mapped from one file.
        let addr = guest(2, 1, 0);
        guest(2, 0x4000, addr + 2 * page);
        (0..4).for_each(|i| at(addr + i * page).store(10 + i as u32, Ordering::Relaxed));
        let (mut size, mut name) = (4 * page, 0);
        assert_eq!(make_entry(&mut size, addr, 0x400003, 0, &mut name), 0);
        let whole = object(name);
        assert_eq!(whole, entry_index(whole));
        // Its last two pages again: the same object, whether the cache knows it or only the host's maps.
        for cached in [true, false] {
            if !cached {
                reset_local();
            }
            let (mut part, mut view) = (2 * page, 0);
            assert_eq!(make_entry(&mut part, addr + 2 * page, 0x400003, 0, &mut view), 0);
            assert_eq!(object(view), view_of(whole, 2 * page, 2 * page).unwrap());
            // A view of that view, by its place in it.
            let (mut one, mut last) = (page, 0);
            assert_eq!(make_entry(&mut one, page, 3, view, &mut last), 0);
            assert_eq!(object(last), view_of(whole, 3 * page, page).unwrap());
            assert_eq!(make_entry(&mut one, 2 * page, 3, view, &mut last), 4);
            let mut there = 0;
            assert_eq!(map_entry(object(last), &mut there, 0, 0, 1, 0, false, 3), 0);
            assert_eq!(at(there).load(Ordering::Relaxed), 13);
            at(there).store(99, Ordering::Relaxed);
            assert_eq!(at(addr + 3 * page).swap(13, Ordering::Relaxed), 99);
            assert_eq!(map_entry(object(last), &mut there, 2 * page, 0, 1, 0, false, 3), 4);
            assert_eq!(vm::deallocate(there, page), 0);
            assert_eq!((ipc::port_deallocate(last), ipc::port_deallocate(view)), (0, 0));
        }
        assert_eq!(ports(whole as usize), 1);
        // A hole is no object.
        assert_eq!(vm::deallocate(addr + page, page), 0);
        let (mut holed, mut none) = (3 * page, 0);
        assert_eq!(make_entry(&mut holed, addr, 0x400003, 0, &mut none), kKernInvalidAddress);
        scratch_gone();
    }

    fn blocks_of(i: u64) -> i64 {
        let fd = fd_for(i as c_int, true);
        // SAFETY: fstat and close on the test's fd.
        unsafe {
            let mut st: libc::stat = core::mem::zeroed();
            assert_eq!((libc::fstat(fd, &mut st), libc::close(fd)), (0, 0));
            st.st_blocks * 512
        }
    }

    #[test]
    fn a_copy_does_not_follow_later_writes() {
        if !alone("a_copy_does_not_follow_later_writes") {
            return;
        }
        let page = vm::kPage;
        let (mut size, mut name) = (2 * page, 0);
        assert_eq!(make_entry(&mut size, 0, 0x020003, 0, &mut name), 0);
        let entry = object(name);
        let (mut shared, mut copied) = (0, 0);
        assert_eq!(map_entry(entry, &mut shared, size, 0, 1, 0, false, 3), 0);
        at(shared + page).store(1, Ordering::Relaxed);
        assert_eq!(map_entry(entry, &mut copied, size, 0, 1, 0, true, 3), 0);
        let taken = snapshot_entry(entry as c_int, page, page).unwrap() as u64;
        // The same from the mapping, which is shared memory of a file.
        let (mut again, mut cur, mut max) = (0, 0, 0);
        assert_eq!(remap(&mut again, size, 0, 1, shared, true, None, &mut cur, &mut max), 0);
        at(shared + page).store(2, Ordering::Relaxed);
        let mut remote = 0;
        assert_eq!(map_entry(taken, &mut remote, page, 0, 1, 0, false, 1), 0);
        assert_eq!([copied + page, again + page, remote].map(|a| at(a).load(Ordering::Relaxed)), [1, 1, 1]);
        // A copy of nothing readable is refused, and the destination of an overwrite is as it was.
        at(copied).store(5, Ordering::Relaxed);
        let mut over = copied;
        let gone = guest(1, 1, 0);
        assert_eq!(vm::deallocate(gone, page), 0);
        assert_ne!(remap(&mut over, page, 0, 0x4000, gone, true, None, &mut cur, &mut max), 0);
        assert_eq!(at(copied).load(Ordering::Relaxed), 5);
        // Over itself, one page further.
        (0..2).for_each(|i| at(copied + i * page).store(20 + i as u32, Ordering::Relaxed));
        let mut next = copied + page;
        guest(1, 0x4000, copied + 2 * page);
        assert_eq!(remap(&mut next, 2 * page, 0, 0x4000, copied, true, None, &mut cur, &mut max), 0);
        assert_eq!([0, 1, 2].map(|i| at(copied + i * page).load(Ordering::Relaxed)), [20, 20, 21]);
        scratch_gone();
    }

    #[test]
    fn an_entry_of_remapped_memory_reaches_both_addresses() {
        if !alone("an_entry_of_remapped_memory_reaches_both_addresses") {
            return;
        }
        let page = vm::kPage;
        let addr = guest(2, 1, 0);
        at(addr + page).store(7, Ordering::Relaxed);
        let (mut twin, mut cur, mut max) = (0, 0, 0);
        assert_eq!(remap(&mut twin, 2 * page, 0, 1, addr, false, None, &mut cur, &mut max), 0);
        // Another task's view of the second page of either is the page both write.
        for from in [addr, twin] {
            let (mut size, mut name, mut there) = (page, 0, 0);
            assert_eq!(make_entry(&mut size, from + page, 0x400003, 0, &mut name), 0);
            assert_eq!(map_entry(object(name), &mut there, 0, 0, 1, 0, false, 3), 0);
            at(there).fetch_add(1, Ordering::Relaxed);
            assert_eq!(ipc::port_deallocate(name), 0);
            assert_eq!(vm::deallocate(there, page), 0);
        }
        assert_eq!((at(addr + page).load(Ordering::Relaxed), at(twin + page).load(Ordering::Relaxed)), (9, 9));
        scratch_gone();
    }

    #[test]
    fn a_new_remap_has_the_protections_it_asked_for() {
        if !alone("a_new_remap_has_the_protections_it_asked_for") {
            return;
        }
        let page = vm::kPage;
        let addr = guest(2, 1, 0);
        at(addr).store(3, Ordering::Relaxed);
        let again = |len, copy, want| {
            let (mut to, mut cur, mut max) = (0, -1, -1);
            let kr = remap(&mut to, len, 0, 1, addr, copy, Some(want), &mut cur, &mut max);
            let mut mi = MapInfo::new();
            let host = if kr == 0 && map_info(to, &mut mi) { mi.prot } else { -1 };
            (kr, to, (cur, max), host)
        };
        let (kr, to, given, host) = again(2 * page, false, (1, 3));
        assert_eq!((kr, given, host), (0, (1, 3), 1));
        at(addr).store(4, Ordering::Relaxed);
        assert_eq!(at(to).load(Ordering::Relaxed), 4);
        let (kr, to, given, host) = again(2 * page, true, (1, 1));
        assert_eq!((kr, given, host, at(to).load(Ordering::Relaxed)), (0, (1, 1), 1, 4));
        // More now than at most, writable and executable at most, and a length of nothing.
        assert_eq!(again(page, false, (3, 1)).0, 4);
        assert_eq!(again(page, false, (1, 7)).0, kKernProtectionFailure);
        assert_eq!(again(0, false, (1, 1)).0, 4);
        // More than the source gives now; a page that is not there.
        on_protect(addr + page, page, PROT_READ);
        assert_eq!(mprotect(addr + page, page, PROT_READ), 0);
        assert_eq!(again(2 * page, false, (3, 3)).0, kKernProtectionFailure);
        assert_eq!(again(2 * page, true, (3, 3)).0, 0);
        assert_eq!(vm::deallocate(addr + page, page), 0);
        assert_eq!(again(2 * page, false, (1, 1)).0, kKernInvalidAddress);
        scratch_gone();
    }

    #[test]
    fn pages_never_written_take_no_room_in_a_snapshot() {
        if !alone("pages_never_written_take_no_room_in_a_snapshot") {
            return;
        }
        let page = vm::kPage;
        let addr = guest(16, 1, 0);
        for i in [2, 3, 15] {
            at(addr + i * page).store(i as u32, Ordering::Relaxed);
        }
        let (mut size, mut name, mut there) = (16 * page, 0, 0);
        assert_eq!(make_entry(&mut size, addr, 0x200003, 0, &mut name), 0);
        assert!(blocks_of(object(name)) <= 3 * page as i64, "{}", blocks_of(object(name)));
        assert_eq!(map_entry(object(name), &mut there, 0, 0, 1, 0, false, 3), 0);
        let seen: Vec<u32> = (0..16).map(|i| at(there + i * page).load(Ordering::Relaxed)).collect();
        assert_eq!(seen, [0, 0, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15]);
        scratch_gone();
    }

    #[test]
    fn threshold_requests_coalesce_without_scanning_on_allocating_thread() {
        if !alone("threshold_requests_coalesce_without_scanning_on_allocating_thread") {
            return;
        }
        let (big, fd) = backing(kDeadBytesCollectStep as u64);
        // SAFETY: the test owns fd.
        unsafe { libc::close(fd) };
        port_gone(big as u64);
        let state = &counters().collector;
        state.store(1, Ordering::Release);
        let (next, fd) = backing(vm::kPage);
        unsafe { libc::close(fd) };
        assert_ne!(big, next);
        assert_eq!(state.load(Ordering::Acquire), 2);
        request_collection();
        assert!(live(big));
        assert_eq!(state.load(Ordering::Acquire), 2);
        threshold_collect();
        assert!(!live(big));
        assert!(live(next));
        discard_new_entry(next);
        scratch_gone();
    }

    #[test]
    fn unmapped_files_are_taken_back_by_their_size_and_number() {
        if !alone("unmapped_files_are_taken_back_by_their_size_and_number") {
            return;
        }
        let close = |fd| {
            // SAFETY: the test's fd.
            assert_eq!(unsafe { libc::close(fd) }, 0);
        };
        // One that stays mapped here, one that only takes space.
        let (kept, fd) = backing(vm::kPage);
        // SAFETY: a shared mapping of the test's file.
        let map = unsafe { libc::mmap(ptr::null_mut(), vm::kPage as usize, PROT_READ, libc::MAP_SHARED, fd, 0) };
        assert_ne!(map, libc::MAP_FAILED);
        close(fd);
        port_gone(kept as u64);
        assert_eq!(dead(), (1, vm::kPage as i64));
        // A file grown for a mapping counts with the length it has then, and is not cut by a shorter wish.
        let (big, fd) = backing(vm::kPage);
        let grown = kDeadBytesCollectStep as u64;
        assert!(grow_file(fd, big as usize, grown));
        assert!(grow_file(fd, big as usize, 2 * vm::kPage));
        // SAFETY: fstat on the test's fd.
        unsafe {
            let mut st: libc::stat = core::mem::zeroed();
            assert_eq!(libc::fstat(fd, &mut st), 0);
            assert_eq!(st.st_size as u64, grown);
        }
        close(fd);
        // Taken up again and let go: counted once.
        port_gone(big as u64);
        assert_eq!(dead(), (2, vm::kPage as i64 + grown as i64));
        assert!(retain_object(big, None).is_some());
        assert_eq!(dead(), (1, vm::kPage as i64));
        port_gone(big as u64);
        // 32 MiB that nothing maps: the next entry takes them back, long before 1024 entries are in use.
        assert!(collect_due());
        let (next, fd) = backing(vm::kPage);
        close(fd);
        assert_eq!(next, big); // its number is free for the next one
        assert!(live(kept));
        assert_eq!(counters().used.load(Ordering::Relaxed), 2);
        assert_eq!(dead(), (1, vm::kPage as i64));
        assert!(!collect_due());
        // The same after 64 small ones, above the one known to be mapped.
        let mut small = Vec::new();
        for _ in 0..kDeadCollectStep {
            let (i, fd) = backing(vm::kPage);
            close(fd);
            small.push(i);
        }
        small.iter().for_each(|&i| port_gone(i as u64));
        assert!(collect_due());
        discard_new_entry(next);
        let (last, fd) = backing(vm::kPage);
        close(fd);
        assert!(live(kept) && small.iter().all(|&i| i == last || !live(i)));
        assert_eq!(dead(), (1, vm::kPage as i64));
        assert_eq!(counters().used.load(Ordering::Relaxed), 2);
        // Unmapped, the first goes too. A collection another live process runs is not run twice.
        // SAFETY: the mapping made above; g->lock held for the claim.
        unsafe {
            libc::munmap(map, vm::kPage as usize);
            let _h = shm::Hold::new(table_lock());
            counters().dead_collect_at.store(1, Ordering::Relaxed);
            (*g_ptr()).collect_owner_pid = libc::getppid();
            (*g_ptr()).collect_started_ns = monotonic_ns();
        }
        assert_eq!(claim_collect(), 0);
        // SAFETY: as above.
        unsafe {
            let _h = shm::Hold::new(table_lock());
            (*g_ptr()).collect_started_ns -= kCollectClaimNs;
        }
        let token = claim_collect();
        assert_ne!(token, 0);
        collect(token);
        assert!(!live(kept));
        assert_eq!(dead(), (0, 0));
        scratch_gone();
    }

    #[test]
    fn references_dropped_at_once_leave_the_counters_right() {
        if !alone("references_dropped_at_once_leave_the_counters_right") {
            return;
        }
        let (i, fd) = backing(vm::kPage);
        std::thread::scope(|s| {
            for t in 0..8u64 {
                s.spawn(move || {
                    for k in 0..2000 {
                        assert!(retain_object(i, None).is_some());
                        if t == 0 && k % 50 == 0 {
                            assert!(grow_file(fd, i as usize, (k / 50 + 2) * vm::kPage));
                        }
                        port_gone(i as u64);
                    }
                });
            }
            port_gone(i as u64);
        });
        assert_eq!(ports(i as usize), 0);
        assert_eq!(dead(), (1, 41 * vm::kPage as i64));
        discard_new_entry(i);
        assert_eq!(dead(), (0, 0));
        scratch_gone();
    }

    #[test]
    fn local_map_split() {
        let _t = TEST_LOCK.lock().unwrap();
        reset_local();
        let mut lg = LocalGuard::new();
        assert!(lg.insert_slot_locked(lm(0x10000, 0x20000, 3, 0, PROT_READ, false, true, false)));
        lg.remove_overlap_locked(0x14000, 0x18000);
        assert_eq!(lg.used(), 2);
        let mut v: Vec<(u64, u64, u64)> = lg.maps().iter().map(|m| (m.lo, m.hi, m.file_off)).collect();
        v.sort();
        assert_eq!(v, vec![(0x10000, 0x14000, 0), (0x18000, 0x20000, 0x8000)]);
    }

    #[test]
    fn local_map_eviction_and_cow() {
        let _t = TEST_LOCK.lock().unwrap();
        reset_local();
        let mut lg = LocalGuard::new();
        // Fill all kLocalMaps slots: half shared (non-cow_ro), half cow_ro.
        for i in 0..kLocalMaps {
            let base = 0x100000 + (i as u64) * 0x10000;
            let is_cow = i >= kLocalMaps / 2;
            assert!(lg.insert_slot_locked(lm(
                base,
                base + 0x10000,
                (i + 1) as c_int,
                0,
                PROT_READ | PROT_WRITE,
                is_cow,
                !is_cow,
                is_cow,
            )));
        }
        assert_eq!(lg.used(), kLocalMaps);
        assert_eq!(g_cow_count.load(Ordering::Relaxed) as usize, kLocalMaps / 2);
        // Inserting one more evicts a non-cow_ro slot and keeps every cow_ro slot.
        assert!(lg.insert_slot_locked(lm(0x9000000, 0x9010000, 999, 0, PROT_READ | PROT_WRITE, true, false, true)));
        assert_eq!(lg.used(), kLocalMaps);
        assert_eq!(g_cow_count.load(Ordering::Relaxed) as usize, kLocalMaps / 2 + 1);
        drop(lg);

        // logical_prot restores PROT_WRITE on cow_ro slots, leaves others unchanged.
        assert_eq!(logical_prot(0x9004000, PROT_READ), PROT_READ | PROT_WRITE);
        assert_eq!(logical_prot(0x1000, PROT_READ), PROT_READ);
        // unwritten_copy returns the first byte in a cow_ro slot.
        assert_eq!(unwritten_copy(0x8ff0000, 0x9020000), 0x9000000);
        assert_eq!(unwritten_copy(0x9004000, 0x9008000), 0x9004000);
        assert_eq!(unwritten_copy(0x1000, 0x8000), 0x8000);
        // writable_cow_range covers adjacent cow_ro slots and rejects gaps.
        assert!(writable_cow_range(0x9000000, 0x9010000));
        assert!(!writable_cow_range(0x8ff0000, 0x9010000));
    }

    #[test]
    fn on_protect_splits_and_drops() {
        let _t = TEST_LOCK.lock().unwrap();
        reset_local();
        {
            let mut lg = LocalGuard::new();
            assert!(lg.insert_slot_locked(lm(0x20000, 0x50000, 7, 0x1000, PROT_READ | PROT_WRITE, true, false, true)));
        }
        // Partial read-only protect splits into 3 pieces, updating middle orig_prot to PROT_READ.
        on_protect(0x30000, 0x10000, PROT_READ);
        assert_eq!(logical_prot(0x24000, PROT_READ), PROT_READ | PROT_WRITE);
        assert_eq!(logical_prot(0x34000, PROT_READ), PROT_READ);
        assert_eq!(logical_prot(0x44000, PROT_READ), PROT_READ | PROT_WRITE);
        // Making the right piece writable drops its CoW tracking.
        on_protect(0x40000, 0x10000, PROT_READ | PROT_WRITE);
        assert_eq!(logical_prot(0x44000, PROT_READ), PROT_READ);
        // Making the left piece PROT_NONE drops its tracking too.
        on_protect(0x20000, 0x10000, PROT_NONE);
        assert_eq!(g_local_count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn completed_retry_and_split() {
        let _t = TEST_LOCK.lock().unwrap();
        reset_local();
        record_completed_remote(0x410000000, 0x410030000);
        assert!(retry_completed_remote(0x410004000));
        assert!(!retry_completed_remote(0x410004000));
        // Interior invalidate splits [0x410000000, 0x410030000) into [..10000) and [20000..30000).
        invalidate_completed_remote(0x410010000, 0x410020000);
        assert_eq!(g_completed_count.load(Ordering::Relaxed), 2);
        assert!(!retry_completed_remote(0x410014000));
        assert!(retry_completed_remote(0x410024000));
        invalidate_completed_remote(0x410000000, 0x410030000);
        assert_eq!(g_completed_count.load(Ordering::Relaxed), 0);
        assert!(!retry_completed_remote(0x410028000));
    }

    #[test]
    fn zero_refusal_rules() {
        let _t = TEST_LOCK.lock().unwrap();
        reset_local();
        let rw = PROT_READ | PROT_WRITE;
        assert_eq!(zero_refusal(0x10000, rw, false, b""), 0);
        assert_eq!(zero_refusal(0x10000, rw, false, b"   [anon:foo]"), 0);
        assert_eq!(zero_refusal(0x10000, rw, true, b" /dev/zero"), 0);
        assert_eq!(zero_refusal(0x10000, rw, true, b" /memfd:ikernel"), 0);
        assert_eq!(zero_refusal(0x10000, rw, true, b" /dmabuf"), 0);
        assert_eq!(zero_refusal(0x10000, rw, true, b" /data/local/tmp/.ikernel-shm/mem-5"), 0);
        assert_eq!(zero_refusal(0x10000, rw, true, b" /usr/lib/foo.dylib"), kKernProtectionFailure);
        assert_eq!(zero_refusal(0x10000, rw, false, b" /usr/lib/foo.dylib"), kKernNoAccess);
        assert_eq!(zero_refusal(0x10000, PROT_READ, false, b""), kKernProtectionFailure);
    }

    #[test]
    fn simultaneous_image_writers_retry_an_already_restored_snapshot_once() {
        let _t = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_local();
        // vImage applies eight rows per worker on the S24 Ultra's 1440-wide wallpaper.
        let band = 8 * 1440 * 4;
        let len = vm::round_up(4 * band);
        let rw = PROT_READ | PROT_WRITE;
        // SAFETY: create and then release only this test's private scratch mapping.
        let p =
            unsafe { libc::mmap(ptr::null_mut(), len as usize, rw, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
        assert_ne!(p, libc::MAP_FAILED);
        let addr = p as u64;
        assert!(begin_cow_guard(addr, len, rw));
        // The kernel has already delivered write faults to both workers. Run the
        // second handler after the first has returned and removed the guard.
        assert!(on_write_fault(addr));
        assert!(writable_now(addr, len));
        assert!(!on_write_fault(addr));
        std::thread::scope(|s| {
            s.spawn(|| {
                assert!(on_write_fault(addr + band));
                assert!(!on_write_fault(addr + band));
            });
        });
        assert!(!on_write_fault(addr + len));
        // A syscall can make the range writable before a waiting worker runs too.
        assert!(begin_cow_guard(addr, len, rw));
        assert!(prepare_write(addr, 1));
        assert!(on_write_fault(addr + 2 * band));
        assert!(!on_write_fault(addr + 2 * band));
        // A fresh guest protection or unmap must invalidate the previous completion.
        on_protect(addr, len, PROT_READ);
        assert_eq!(mprotect(addr, len, PROT_READ), 0);
        std::thread::scope(|s| {
            s.spawn(|| assert!(!on_write_fault(addr + band)));
        });
        assert!(!writable_now(addr, len));
        assert_eq!(mprotect(addr, len, rw), 0);
        assert!(begin_cow_guard(addr, len, rw));
        assert!(on_write_fault(addr));
        on_unmap(addr, len);
        std::thread::scope(|s| {
            s.spawn(|| assert!(!on_write_fault(addr)));
        });
        // SAFETY: p is the private scratch mapping allocated above.
        unsafe { libc::munmap(p, len as usize) };
    }

    #[test]
    fn map_info_and_writable_now() {
        let _t = TEST_LOCK.lock().unwrap();
        reset_local();
        // Map 2 anonymous pages, verify map_info, writable_now, read_guest_bytes, and write_guest_bytes.
        let len = 2 * vm::kPage;
        // SAFETY: private anonymous mapping for this test, unmapped before returning.
        let p = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len as usize,
                PROT_READ | PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        let addr = p as u64;
        let mut mi = MapInfo::new();
        assert!(map_info(addr, &mut mi));
        assert!(mi.lo <= addr && addr + len <= mi.hi);
        assert_eq!(mi.prot & (PROT_READ | PROT_WRITE), PROT_READ | PROT_WRITE);
        assert!(!mi.shared);
        assert!(writable_now(addr, len));
        let src_data = [0x5au8; 64];
        assert_eq!(write_guest_bytes(addr, src_data.as_ptr().cast(), src_data.len() as u64), 0);
        let mut dst_data = [0u8; 64];
        assert_eq!(read_guest_bytes(dst_data.as_mut_ptr().cast(), addr, dst_data.len() as u64, |_, _| 1), 0);
        assert_eq!(dst_data, src_data);
        // Zero the pages and verify they read back as zeros.
        assert_eq!(zero(addr, len), 0);
        assert_eq!(read_guest_bytes(dst_data.as_mut_ptr().cast(), addr, dst_data.len() as u64, |_, _| 1), 0);
        assert_eq!(dst_data, [0u8; 64]);
        // Protect read-only and verify zero() returns kKernProtectionFailure.
        assert_eq!(mprotect(addr, len, PROT_READ), 0);
        assert!(!writable_now(addr, len));
        assert_eq!(zero(addr, len), kKernProtectionFailure);
        // SAFETY: the mapping made above.
        unsafe { libc::munmap(p, len as usize) };
    }

    #[test]
    fn ledger_of_tracks_entry_ledger() {
        let _shm_guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _t = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init();
        assert_eq!(ledger_of(0), Ledger::kNone);
        assert_eq!(ledger_of(kEntries as u64), Ledger::kNone);
        assert_eq!(ledger_of(1), Ledger::kNone);
        {
            let _h = shm::Hold::new(table_lock());
            // SAFETY: g->lock held; entries[1..=3] are in bounds.
            unsafe {
                let tb = g_ptr();
                (*tb).entries[1] = Entry { used: true, refs: 1, ledger: Ledger::kNone, ..Default::default() };
                (*tb).entries[2] = Entry { used: true, refs: 1, ledger: Ledger::kTagged, ..Default::default() };
                (*tb).entries[3] = Entry { used: true, refs: 1, ledger: Ledger::kPurgeable, ..Default::default() };
            }
        }
        assert_eq!(ledger_of(1), Ledger::kNone);
        assert_eq!(ledger_of(2), Ledger::kTagged);
        assert_eq!(ledger_of(3), Ledger::kPurgeable);
        {
            let _h = shm::Hold::new(table_lock());
            // SAFETY: g->lock held; clear test entries.
            unsafe {
                let tb = g_ptr();
                (*tb).entries[1].used = false;
                (*tb).entries[2].used = false;
                (*tb).entries[3].used = false;
            }
        }
        assert_eq!(ledger_of(2), Ledger::kNone);
    }
}
