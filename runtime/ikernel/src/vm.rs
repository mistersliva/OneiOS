// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/vm.h, kernel/vm.cpp (G4). The guest's address space: the iOS user range, reserved in the host process at
//! start, at the addresses the guest knows. Guest pages are 16 KiB (iOS); the host may use 4 KiB.

use core::ffi::{c_int, c_ulonglong, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;

use crate::global::Global;
use crate::memobj;
use crate::shm;
use crate::sys::{errno, set_errno};

pub const kPage: u64 = 0x4000;
pub const VM_FLAGS_PURGABLE: u32 = 0x2;
pub const kGuestLo: u64 = 0x100000000; // 4 GiB: end of __PAGEZERO
                                       // WebKit needs a contiguous 32 GiB mmap for Gigacage. The fixed 34–50 GiB
                                       // reservation splits the address space below the commpages.
pub const kGuestHi: u64 = 0x1800000000; // 96 GiB
pub const kSharedRegionBase: u64 = 0x180000000;
pub const kCommpage: u64 = 0xFFFFFC000;
pub const kCommpageRo: u64 = 0xFFFFF4000;
pub const kNestingStart: u64 = 0xFC0000000;
pub const kNestingEnd: u64 = 0x1000000000;
// iOS user ranges (CONFIG_MAP_RANGES): allocations tagged with a heap VM tag
// (malloc's small/large/tiny/..., IOSurface, CoreGraphics, ...) go to the heap range;
// everything else to the default range. vm.malloc_ranges reports the holes.
pub const kDefaultRangeEnd: u64 = 0x400000000; // ~ARM64_MAX_OFFSET_DEVICE_LARGE
pub const kHeapRangeLo: u64 = 0x500000000; // 10 GiB data range, as XNU carves it
pub const kHeapRangeHi: u64 = 0x780000000;
pub const kAllocHint: u64 = 0x310000000; // default range, above the cache

#[inline]
pub fn round_up(v: u64) -> u64 {
    (v.wrapping_add(kPage - 1)) & !(kPage - 1)
}
#[inline]
pub fn round_down(v: u64) -> u64 {
    v & !(kPage - 1)
}
/// The part of a private file mapping's last guest page that the host does not back, as offsets: past the end of the
/// file XNU zeroes a page to its 16 KiB, a host with 4 KiB pages only to its own, and the rest is SIGBUS. The guest
/// pages after it are SIGBUS on both.
pub fn private_file_tail(in_file: u64, len: u64, host_page: u64) -> Option<(u64, u64)> {
    if in_file == 0 || in_file >= len || !host_page.is_power_of_two() || host_page >= kPage {
        return None;
    }
    let host_end = (in_file + host_page - 1) & !(host_page - 1);
    let guest_end = round_up(in_file).min(len);
    (host_end < guest_end).then_some((host_end, guest_end))
}

pub fn host_page() -> u64 {
    static PAGE: AtomicU64 = AtomicU64::new(0);
    match PAGE.load(Ordering::Relaxed) {
        0 => {
            // SAFETY: sysconf takes no pointers.
            let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
            PAGE.store(page, Ordering::Relaxed);
            page
        }
        page => page,
    }
}

#[inline]
pub fn in_guest(a: u64) -> bool {
    (kGuestLo..kGuestHi).contains(&a)
}
#[inline]
pub fn range_in_guest(a: u64, len: u64) -> bool {
    a >= kGuestLo && a <= kGuestHi && len <= kGuestHi - a
}

/// BSD mprotect(addr, size) bounds at the guest's 16 KiB page size (iDroid #2999). XNU refuses an unaligned start
/// and a size that wraps with EINVAL, and rounds a non-zero size at an aligned start up to kPage.
pub fn mprotect_range(addr: u64, size: u64) -> Option<u64> {
    if addr & (kPage - 1) != 0 || size > u64::MAX - (kPage - 1) {
        return None;
    }
    let len = round_up(size);
    range_in_guest(addr, len).then_some(len)
}

/// Page-aligned [lo, hi).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Range {
    pub lo: u64,
    pub hi: u64,
}

// <linux/mman.h> values the libc crate does not export for every target.
const MAP_FIXED_NOREPLACE: c_int = 0x100000;
const MREMAP_MAYMOVE: c_int = 1;
const MREMAP_FIXED: c_int = 2;

const kPages: u64 = (kGuestHi - kGuestLo) / kPage;
const kWords: usize = (kPages / 64) as usize;
static g_bits: Global<[u64; kWords]> = Global::new([0; kWords]); // 1 = used

// Only the bitmap writer updates this count. Mach queries avoid walking the bitmap.
static g_mapped_pages: AtomicU64 = AtomicU64::new(0);
// Match xnuhost's ram-session-reserve default when launched by an older runtime.
static RETURN_RESERVE: AtomicU64 = AtomicU64::new(1792 << 20);
static g_lock: AtomicBool = AtomicBool::new(false);
static g_alloc_cur: AtomicU64 = AtomicU64::new(0); // next-fit page cursor for kAllocHint
static g_heap_cur: AtomicU64 = AtomicU64::new(0); // next-fit page cursor for kHeapRangeLo

const kMaxRoRanges: usize = 512;
static g_ro_ranges: Global<[Range; kMaxRoRanges]> = Global::new([Range { lo: 0, hi: 0 }; kMaxRoRanges]);
static g_nro_ranges: Global<usize> = Global::new(0);
static g_ro_lo: AtomicU64 = AtomicU64::new(0);
static g_ro_hi: AtomicU64 = AtomicU64::new(0);
static g_ro_dirty: AtomicBool = AtomicBool::new(false);

/// The allocator bitmap. Callers hold g_lock (Guard), or run where the C++ touches it without (reset, reserve_all).
#[inline]
fn bits() -> &'static mut [u64; kWords] {
    // SAFETY: as the C++ global: under g_lock, or single-threaded at start-up and exec.
    unsafe { &mut *g_bits.get() }
}

fn overlaps_ro_cache(addr: u64, len: u64) -> bool {
    // SAFETY: set at exec before guest threads run (set_ro_cache_ranges), read after.
    let n = unsafe { *g_nro_ranges.get() };
    if n == 0 || len == 0 {
        return false;
    }
    let end = addr + len;
    if end <= g_ro_lo.load(Ordering::Relaxed) || addr >= g_ro_hi.load(Ordering::Relaxed) {
        return false;
    }
    // SAFETY: as above.
    let r = unsafe { &*g_ro_ranges.get() };
    let mut lo = 0usize;
    let mut hi = n;
    while lo < hi {
        let mid = (lo + hi) >> 1;
        if r[mid].hi <= addr {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo < n && r[lo].lo < end
}

fn any_used(lo_addr: u64, hi_addr: u64) -> bool {
    if hi_addr <= lo_addr {
        return false;
    }
    let b = bits();
    let p = (lo_addr - kGuestLo) / kPage;
    let end = (hi_addr - kGuestLo) / kPage;
    let mut w = (p >> 6) as usize;
    let w_end = (end >> 6) as usize;
    if w == w_end {
        let mask = ((1u64 << (end - p)) - 1) << (p & 63);
        return (b[w] & mask) != 0;
    }
    if (p & 63) != 0 {
        if (b[w] & (!0u64 << (p & 63))) != 0 {
            return true;
        }
        w += 1;
    }
    while w < w_end {
        if b[w] != 0 {
            return true;
        }
        w += 1;
    }
    if (end & 63) != 0 && (b[w_end] & ((1u64 << (end & 63)) - 1)) != 0 {
        return true;
    }
    false
}

struct Guard;
impl Guard {
    fn new() -> Self {
        while g_lock.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        Guard
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        g_lock.store(false, Ordering::Release);
    }
}

/// Returns the first used page index in [p, p + n), or u64::MAX if all n pages are free.
fn first_used_in_range(p: u64, n: u64) -> u64 {
    let b = bits();
    let end = p + n;
    let mut w = (p >> 6) as usize;
    let w_end = (end >> 6) as usize;
    if w == w_end {
        let mask = ((1u64 << n) - 1) << (p & 63);
        let v = b[w] & mask;
        return if v != 0 { ((w as u64) << 6) + v.trailing_zeros() as u64 } else { u64::MAX };
    }
    if (p & 63) != 0 {
        let mask = !0u64 << (p & 63);
        let v = b[w] & mask;
        if v != 0 {
            return ((w as u64) << 6) + v.trailing_zeros() as u64;
        }
        w += 1;
    }
    while w < w_end {
        if b[w] != 0 {
            return ((w as u64) << 6) + b[w].trailing_zeros() as u64;
        }
        w += 1;
    }
    if (end & 63) != 0 {
        let mask = (1u64 << (end & 63)) - 1;
        let v = b[w_end] & mask;
        if v != 0 {
            return ((w_end as u64) << 6) + v.trailing_zeros() as u64;
        }
    }
    u64::MAX
}

#[inline]
pub fn mapped_bytes() -> u64 {
    g_mapped_pages.load(Ordering::Relaxed) * kPage
}

pub fn return_reserve() -> u64 {
    RETURN_RESERVE.load(Ordering::Relaxed)
}

fn set_range(p: u64, n: u64, v: bool) {
    if n == 0 {
        return;
    }
    let b = bits();
    let mut changed = 0u64;
    let mut apply = |i: usize, mask: u64| {
        let old = b[i];
        let new = if v { old | mask } else { old & !mask };
        if old != new {
            // Leave untouched bitmap pages shared across forks. The word-aligned
            // commpage nesting reservation does not count as guest memory. Stored whole, for page_free_unlocked.
            // SAFETY: an aligned word of the bitmap.
            unsafe { AtomicU64::from_ptr(&mut b[i]) }.store(new, Ordering::Relaxed);
            let addr = kGuestLo + i as u64 * 64 * kPage;
            if !(kNestingStart..kNestingEnd).contains(&addr) {
                changed += (old ^ new).count_ones() as u64;
            }
        }
    };
    let end = p + n;
    let mut w = (p >> 6) as usize;
    let w_end = (end >> 6) as usize;
    if w == w_end {
        apply(w, ((1u64 << n) - 1) << (p & 63));
    } else {
        if p & 63 != 0 {
            apply(w, !0u64 << (p & 63));
            w += 1;
        }
        for i in w..w_end {
            apply(i, !0);
        }
        if end & 63 != 0 {
            apply(w_end, (1u64 << (end & 63)) - 1);
        }
    }
    if changed != 0 {
        let used = g_mapped_pages.load(Ordering::Relaxed);
        g_mapped_pages.store(if v { used + changed } else { used.saturating_sub(changed) }, Ordering::Relaxed);
    }
}

/// Clears allocator bits in [lo, hi) while leaving [kNestingStart, kNestingEnd) marked used,
/// keeping the nesting range's bitmap pages untouched and shared across forks.
fn clear_outside_nesting(lo: u64, hi: u64) {
    if lo < kNestingStart {
        let end = if hi < kNestingStart { hi } else { kNestingStart };
        set_range((lo - kGuestLo) / kPage, (end - lo) / kPage, false);
    }
    if hi > kNestingEnd {
        let start = if lo > kNestingEnd { lo } else { kNestingEnd };
        set_range((start - kGuestLo) / kPage, (hi - start) / kPage, false);
    }
}

fn map_none_fixed(addr: u64, len: u64) {
    // SAFETY: replaces guest range pages with a PROT_NONE reservation, as the C++ does.
    unsafe {
        libc::mmap(
            addr as *mut c_void,
            len as usize,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | libc::MAP_FIXED,
            -1,
            0,
        );
    }
}

fn mremap_fixed(old: *mut c_void, old_len: usize, new_len: usize, flags: c_int, new_addr: *mut c_void) -> *mut c_void {
    // SAFETY: mremap(2) with MREMAP_FIXED, as the C++ calls it.
    unsafe { libc::syscall(libc::SYS_mremap, old, old_len, new_len, flags, new_addr) as *mut c_void }
}

/// Moves a whole mapping of this call's caller over what is at `to`.
pub fn move_mapping(from: *mut c_void, len: u64, to: u64) -> bool {
    mremap_fixed(from, len as usize, len as usize, MREMAP_MAYMOVE | MREMAP_FIXED, to as *mut c_void) != libc::MAP_FAILED
}

/// Reserves the whole range PROT_NONE. Called once, before anything else maps.
pub fn reserve_all() {
    if let Some(bytes) = std::env::var("ONEIOS_RETURN_RESERVE_BYTES").ok().and_then(|s| s.parse().ok()) {
        RETURN_RESERVE.store(bytes, Ordering::Relaxed);
    }
    // SAFETY: reserves the fixed guest range; MAP_FIXED_NOREPLACE never replaces a host mapping.
    let r = unsafe {
        libc::mmap(
            kGuestLo as *mut c_void,
            (kGuestHi - kGuestLo) as usize,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    if r != kGuestLo as *mut c_void {
        fatal!(
            "cannot reserve the guest range %#llx..%#llx: %s",
            kGuestLo as c_ulonglong,
            kGuestHi as c_ulonglong,
            // SAFETY: strerror returns a static string.
            unsafe { libc::strerror(errno()) }
        );
    }
    // Keep the commpage nesting area out of the allocator.
    set_range((kNestingStart - kGuestLo) / kPage, (kNestingEnd - kNestingStart) / kPage, true);
}

/// Drops every guest mapping and starts over (exec).
pub fn reset() {
    memobj::reset_local();
    map_none_fixed(kGuestLo, kGuestHi - kGuestLo);
    // (Not memset: untouched pages of the map stay shared with the parent.)
    clear_outside_nesting(kGuestLo, kGuestHi);
    set_range((kNestingStart - kGuestLo) / kPage, (kNestingEnd - kNestingStart) / kPage, true);
    g_alloc_cur.store(0, Ordering::Relaxed);
    g_heap_cur.store(0, Ordering::Relaxed);
    g_lock.store(false, Ordering::Relaxed);
}

/// Drops every guest mapping except the sorted, non-overlapping `kept` ranges (inherited
/// read-only shared cache segments) and starts over.
pub fn reset_keeping(kept: &[Range]) {
    memobj::reset_local();
    let mut cur = kGuestLo;
    for k in kept {
        if k.lo > cur {
            if any_used(cur, k.lo) {
                map_none_fixed(cur, k.lo - cur);
            }
            clear_outside_nesting(cur, k.lo);
        }
        if k.hi > cur {
            cur = k.hi;
        }
    }
    if cur < kGuestHi {
        if any_used(cur, kGuestHi) {
            map_none_fixed(cur, kGuestHi - cur);
        }
        clear_outside_nesting(cur, kGuestHi);
    }
    g_alloc_cur.store(0, Ordering::Relaxed);
    g_heap_cur.store(0, Ordering::Relaxed);
    g_lock.store(false, Ordering::Relaxed);
    set_range((kNestingStart - kGuestLo) / kPage, (kNestingEnd - kNestingStart) / kPage, true);
    for k in kept {
        set_range((k.lo - kGuestLo) / kPage, (k.hi - k.lo) / kPage, true);
    }
}

/// Registers the immutable read-only shared cache ranges so any subsequent write/unmap
/// overlapping them forces a full remap on the next exec.
pub fn set_ro_cache_ranges(ranges: &[Range]) {
    let n = if ranges.len() > kMaxRoRanges { 0 } else { ranges.len() };
    // SAFETY: called at exec, before guest threads run.
    unsafe {
        *g_nro_ranges.get() = n;
        let r = &mut *g_ro_ranges.get();
        r[..n].copy_from_slice(&ranges[..n]);
        g_ro_lo.store(if n != 0 { r[0].lo } else { 0 }, Ordering::Relaxed);
        g_ro_hi.store(if n != 0 { r[n - 1].hi } else { 0 }, Ordering::Relaxed);
    }
    g_ro_dirty.store(false, Ordering::Relaxed);
}

pub fn note_ro_cache_write(addr: u64, len: u64) {
    if overlaps_ro_cache(addr, len) {
        g_ro_dirty.store(true, Ordering::Relaxed);
    }
}

pub fn ro_cache_dirty() -> bool {
    g_ro_dirty.load(Ordering::Relaxed)
}
pub fn clear_ro_cache_dirty() {
    g_ro_dirty.store(false, Ordering::Relaxed);
}

/// Marks [addr, addr+len) used or free in the allocator (no host mapping change).
pub fn mark(addr: u64, len: u64, v: bool) {
    let _g = Guard::new();
    let p = (addr - kGuestLo) / kPage;
    let n = round_up(len) / kPage;
    set_range(p, n, v);
    if !v {
        if g_alloc_cur.load(Ordering::Relaxed) == p + n {
            g_alloc_cur.store(p, Ordering::Relaxed);
        }
        if g_heap_cur.load(Ordering::Relaxed) == p + n {
            g_heap_cur.store(p, Ordering::Relaxed);
        }
    }
}

pub fn is_free(addr: u64, len: u64) -> bool {
    if !range_in_guest(addr, len) {
        return false;
    }
    let _g = Guard::new();
    let p = (addr - kGuestLo) / kPage;
    let n = round_up(len) / kPage;
    n == 0 || first_used_in_range(p, n) == u64::MAX
}

/// Whether a host SIGSEGV of `si_code` at `addr` is a protection failure (XNU's SIGBUS): one the host raised (above 0)
/// on an allocated guest page, whatever its code. A free page is kept reserved (PROT_NONE) by the host, so the code
/// cannot tell. For a signal handler: without the lock, whose holder it may have interrupted; a page being mapped or
/// released meanwhile reads either way.
pub fn fault_is_protection(si_code: c_int, addr: u64) -> bool {
    if si_code <= 0 || !in_guest(addr) {
        return false;
    }
    let p = (addr - kGuestLo) / kPage;
    // SAFETY: an aligned word of the bitmap, which is only written whole.
    let word = unsafe { AtomicU64::from_ptr((&raw mut (*g_bits.get())[(p >> 6) as usize]).cast()) };
    word.load(Ordering::Relaxed) & (1 << (p & 63)) != 0
}

/// Checks that the page-aligned [addr, addr + round_up(len)) is free and marks it used, under one hold of the
/// allocator's lock, so no other thread's allocation can land there in between. False if any of it is used or
/// outside the guest's range.
pub fn claim_if_free(addr: u64, len: u64) -> bool {
    if addr & (kPage - 1) != 0 || len > kGuestHi || !range_in_guest(addr, round_up(len)) {
        return false;
    }
    let _g = Guard::new();
    let (p, n) = ((addr - kGuestLo) / kPage, round_up(len) / kPage);
    if n != 0 {
        if first_used_in_range(p, n) != u64::MAX {
            return false;
        }
        set_range(p, n, true);
    }
    true
}

/// Finds a free, page-aligned range of len bytes at or above hint (first fit), marks it
/// used and returns it; 0 if none. align is a power of two >= kPage. (C++ defaults: hint
/// kAllocHint, align kPage.) The heap range is given last, once no other free range will do,
/// whatever the hint: it is the heap-tagged allocations', which allocate_heap serves.
pub fn allocate(len: u64, hint: u64, align: u64) -> u64 {
    allocate_in(len, hint, align, kGuestLo, kGuestHi, true)
}

/// As allocate, for a heap-tagged request (malloc's, CoreServices', IOSurface's): the heap range first.
pub fn allocate_heap(len: u64) -> u64 {
    allocate_in(len, kHeapRangeLo, kPage, kGuestLo, kGuestHi, false)
}

fn allocate_in(len: u64, hint: u64, align: u64, lo: u64, hi: u64, avoid_heap: bool) -> u64 {
    let align = align.max(kPage);
    if len == 0 || len > hi - lo || !align.is_power_of_two() || align >= hi {
        return 0;
    }
    let n = round_up(len) / kPage;
    let step = align / kPage;
    let _g = Guard::new();
    // Align absolute guest pages, not offsets from the 4 GiB bitmap base.
    let align_up = |p: u64| ((p + kGuestLo / kPage + step - 1) & !(step - 1)) - kGuestLo / kPage;
    let search_any = |from: u64, to: u64| -> u64 {
        let mut p = align_up(from);
        while p + n <= to {
            let b = bits();
            let w = (p >> 6) as usize;
            let bit = p & 63;
            let rem = b[w] >> bit;
            if rem == (!0u64 >> bit) {
                let mut next_p = ((w as u64) + 1) << 6;
                while next_p + n <= to && b[(next_p >> 6) as usize] == !0u64 {
                    next_p += 64;
                }
                p = align_up(next_p);
                continue;
            }
            if (rem & 1) != 0 {
                let next_p = p + (!rem).trailing_zeros() as u64;
                p = align_up(next_p);
                continue;
            }
            let hit = first_used_in_range(p, n);
            if hit == u64::MAX {
                set_range(p, n, true);
                return kGuestLo + p * kPage;
            }
            p = align_up(hit + 1);
        }
        u64::MAX
    };
    let search = |from: u64, to: u64| -> u64 {
        if !avoid_heap {
            return search_any(from, to);
        }
        const HEAP_LO: u64 = (kHeapRangeLo - kGuestLo) / kPage;
        const HEAP_HI: u64 = (kHeapRangeHi - kGuestLo) / kPage;
        let mut r = u64::MAX;
        if from < HEAP_LO {
            r = search_any(from, to.min(HEAP_LO));
        }
        if r == u64::MAX && to > HEAP_HI {
            r = search_any(from.max(HEAP_HI), to);
        }
        r
    };
    let h = (hint.clamp(lo, hi) - kGuestLo) / kPage;
    let bottom = (lo - kGuestLo) / kPage;
    let top = (hi - kGuestLo) / kPage;
    let cur: Option<&AtomicU64> = if hint == kAllocHint {
        Some(&g_alloc_cur)
    } else if hint == kHeapRangeLo {
        Some(&g_heap_cur)
    } else {
        None
    };
    // Keep default-range allocations in [kAllocHint, kDefaultRangeEnd) before spilling above,
    // and heap-range allocations in [kHeapRangeLo, kHeapRangeHi) before spilling.
    let pref_hi = if hint == kAllocHint {
        (kDefaultRangeEnd.min(hi) - kGuestLo) / kPage
    } else if hint == kHeapRangeLo {
        (kHeapRangeHi.min(hi) - kGuestLo) / kPage
    } else {
        top
    };
    let mut r = match cur.map(|c| c.load(Ordering::Relaxed)) {
        Some(c) if c >= h && c < pref_hi => {
            let mut r = search(c, pref_hi);
            if r == u64::MAX && c > h {
                let wrap_hi = if c + n < pref_hi { c + n } else { pref_hi };
                r = search(h, wrap_hi);
            }
            r
        }
        _ => search(h, pref_hi),
    };
    if r == u64::MAX && pref_hi < top {
        r = search(pref_hi, top);
    }
    if r == u64::MAX && h > bottom {
        r = search(bottom, (h + n).min(top));
    }
    if r == u64::MAX && avoid_heap {
        r = search_any(bottom, top);
    }
    if r == u64::MAX {
        return 0;
    }
    if let Some(c) = cur {
        let end_p = (r - kGuestLo) / kPage + n;
        if end_p >= h && end_p <= pref_hi {
            c.store(end_p, Ordering::Relaxed);
        }
    }
    r
}

/// Returns a range to PROT_NONE reservation and marks it free.
pub fn release(addr: u64, len: u64) {
    let len = round_up(len);
    memobj::on_unmap(addr, len);
    note_ro_cache_write(addr, len);
    ilog!(kVm, "release %#llx+%#llx", addr as c_ulonglong, len as c_ulonglong);
    map_none_fixed(addr, len);
    mark(addr, len, false);
}

pub fn is_heap_tag(tag: u32) -> bool {
    matches!(tag, 2 | 3 | 4 | 7 | 9 | 12 | 13 | 42 | 43 | 45 | 51 | 53 | 70 | 88 | 89 | 100)
}

/// mach_vm_allocate / mach_vm_map of anonymous memory. *addr in/out; flags are VM_FLAGS_*
/// (ANYWHERE 0x1, PURGABLE 0x2, OVERWRITE 0x4000); mask is the alignment mask. Returns a kern_return_t.
pub fn map_anon(addr_io: &mut u64, size: u64, mask: u64, flags: u32, prot: c_int) -> c_int {
    map_region(addr_io, size, mask, flags, prot, None)
}

/// A whole host mapping that is to be moved to its guest address, or a kern_return_t.
pub type Prepared = Result<*mut c_void, c_int>;

/// As map_anon, with the mapping of `size` bytes that `prepare` returns in place of zeroed memory. It is asked for once
/// the destination is known to be good and free, and what an overwrite replaces is untouched until it has answered: it
/// may be the source. The mapping has its final protection and is this call's to unmap.
pub fn map_prepared(
    addr_io: &mut u64,
    size: u64,
    mask: u64,
    flags: u32,
    prot: c_int,
    prepare: &mut dyn FnMut() -> Prepared,
) -> c_int {
    map_region(addr_io, size, mask, flags, prot, Some(prepare))
}

fn map_region(
    addr_io: &mut u64,
    size: u64,
    mask: u64,
    flags: u32,
    prot: c_int,
    prepare: Option<&mut dyn FnMut() -> Prepared>,
) -> c_int {
    if size == 0 || size > u64::MAX - (kPage - 1) {
        return 4;
    } // KERN_INVALID_ARGUMENT
    let len = round_up(size);
    let mut addr = *addr_io;
    // Bits above the guest address space are already zero. A sparse mask
    // requires alignment beyond its highest in-range bit.
    let effective = mask & (kGuestHi.next_power_of_two() - 1);
    let align = (effective + 1).next_power_of_two().max(kPage);
    if align >= kGuestHi {
        return 3;
    }
    if (flags & 1) != 0 {
        // VM_FLAGS_ANYWHERE
        let heap = is_heap_tag(flags >> 24);
        let lo = if heap { kHeapRangeLo } else { kGuestLo };
        let hi = if heap { kHeapRangeHi } else { kDefaultRangeEnd };
        let hint = if addr >= lo && addr < hi {
            addr
        } else if heap {
            kHeapRangeLo
        } else {
            kAllocHint
        };
        // Search below the hint before reporting a full range. A global
        // allocation can spill above hi despite a suitable aligned hole below.
        addr = allocate_in(len, hint, align, lo, hi, !heap);
        if addr == 0 {
            return 3; // KERN_NO_SPACE
        }
    } else if addr < kGuestLo || (addr & (kPage - 1)) != 0 {
        return 1; // KERN_INVALID_ADDRESS
    } else if !range_in_guest(addr, len) {
        return 3; // KERN_NO_SPACE (e.g. macOS libmalloc 40-bit fixed pointer-range probe)
    } else if flags & 0x4000 == 0 && !claim_if_free(addr, len) {
        return 3;
    }
    // Only an overwrite is of pages that are not yet this call's own.
    let claimed = flags & (1 | 0x4000) != 0x4000;
    let staged = match prepare.map(|f| f()) {
        Some(Err(kr)) => {
            if claimed {
                mark(addr, len, false);
            }
            return kr;
        }
        Some(Ok(p)) => Some(p),
        None => None,
    };
    if (flags & 1) == 0 {
        note_ro_cache_write(addr, len);
    }
    memobj::on_unmap(addr, len);
    let at = addr as *mut c_void;
    let m = match staged {
        Some(p) => mremap_fixed(p, len as usize, len as usize, MREMAP_MAYMOVE | MREMAP_FIXED, at),
        // SAFETY: maps anonymous memory over guest range pages the allocator gave or the caller named.
        None => unsafe {
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;
            libc::mmap(at, len as usize, prot, flags, -1, 0)
        },
    };
    if m == libc::MAP_FAILED {
        if let Some(p) = staged {
            // SAFETY: the mapping prepared above, which did not move.
            unsafe { libc::munmap(p, len as usize) };
        }
        if claimed {
            mark(addr, len, false);
        }
        return 3;
    }
    if !claimed {
        mark(addr, len, true);
    }
    if flags & VM_FLAGS_PURGABLE != 0 {
        // VM_FLAGS_PURGABLE belongs to this allocation, not to an arbitrary
        // memory-entry request that might later mention the same address.
        memobj::note_purgeable_allocation(addr, len, prot);
    }
    *addr_io = addr;
    ilog!(kVm, "vm_map anon %#llx+%#llx flags %#x prot %d", addr as c_ulonglong, len as c_ulonglong, flags, prot);
    0
}

pub fn protect(a: u64, size: u64, prot: c_int) -> c_int {
    if size == 0 {
        return 0;
    }
    if !range_in_guest(a, size) {
        return 1;
    }
    let addr = round_down(a);
    let len = round_up(a + size) - addr;
    if (prot & libc::PROT_WRITE) != 0 {
        note_ro_cache_write(addr, len);
    }
    memobj::on_protect(addr, len, prot);
    // SAFETY: a guest range.
    if unsafe { libc::mprotect(addr as *mut c_void, len as usize, prot) } == 0 {
        0
    } else {
        2 // KERN_PROTECTION_FAILURE
    }
}

pub fn deallocate(a: u64, size: u64) -> c_int {
    if size != 0 && range_in_guest(a, size) {
        let addr = round_down(a);
        release(addr, round_up(a + size) - addr);
    }
    0
}

/// __builtin___clear_cache on arm64: cleans the data cache to the point of unification and invalidates the
/// instruction cache over [beg, end), as compiler-rt's __clear_cache does.
#[cfg(target_arch = "aarch64")]
pub fn clear_cache(beg: u64, end: u64) {
    let ctr: u64;
    // SAFETY: CTR_EL0 is readable at EL0 on Linux; dc cvau / ic ivau on mapped user addresses.
    unsafe {
        core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack));
        let dline = 4u64 << ((ctr >> 16) & 15);
        let iline = 4u64 << (ctr & 15);
        if (ctr >> 28) & 1 == 0 {
            // CTR_EL0.IDC clear: clean the data cache.
            let mut a = beg & !(dline - 1);
            while a < end {
                core::arch::asm!("dc cvau, {}", in(reg) a, options(nostack));
                a += dline;
            }
        }
        core::arch::asm!("dsb ish", options(nostack));
        if (ctr >> 29) & 1 == 0 {
            // CTR_EL0.DIC clear: invalidate the instruction cache.
            let mut a = beg & !(iline - 1);
            while a < end {
                core::arch::asm!("ic ivau, {}", in(reg) a, options(nostack));
                a += iline;
            }
            core::arch::asm!("dsb ish", options(nostack));
        }
        core::arch::asm!("isb", options(nostack));
    }
}
#[cfg(not(target_arch = "aarch64"))]
pub fn clear_cache(_beg: u64, _end: u64) {}

/// Writes n bytes over executable guest code and leaves the pages readable and executable.
/// In place where the host lets a mapping be writable and executable at once; else the
/// pages become memory of the process's own with the same bytes, put there in one step
/// (other threads may be running in them). False if neither can be done.
pub fn write_code(addr: u64, bytes: *const c_void, n: usize) -> bool {
    note_ro_cache_write(addr, n as u64);
    write_compat_code(addr, bytes, n)
}

/// Loader-only equivalent instructions and stubs are reusable with their cache mappings.
/// All guest writes and unrelated code patches still invalidate the inherited cache.
pub(crate) fn write_compat_code(addr: u64, bytes: *const c_void, n: usize) -> bool {
    let page = round_down(addr);
    let len = round_up(addr + n as u64) - page;
    memobj::prepare_write(page, len);
    let at = page as *mut c_void;
    // SAFETY: guest code pages; the copy is a fresh private mapping of len bytes.
    unsafe {
        if libc::mprotect(at, len as usize, libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC) == 0 {
            if n == 4 && (addr & 3) == 0 {
                // Single aligned 32-bit store for ARM64 concurrent instruction modification (CMODX).
                let word = bytes.cast::<u32>().read_unaligned();
                (*(addr as *const AtomicU32)).store(word, Ordering::Release);
            } else {
                ptr::copy_nonoverlapping(bytes.cast::<u8>(), addr as *mut u8, n);
            }
            libc::mprotect(at, len as usize, libc::PROT_READ | libc::PROT_EXEC);
        } else {
            let copy = libc::mmap(
                ptr::null_mut(),
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if copy == libc::MAP_FAILED {
                return false;
            }
            ptr::copy_nonoverlapping(at.cast::<u8>(), copy.cast::<u8>(), len as usize);
            ptr::copy_nonoverlapping(bytes.cast::<u8>(), copy.cast::<u8>().add((addr - page) as usize), n);
            if libc::mprotect(copy, len as usize, libc::PROT_READ | libc::PROT_EXEC) != 0
                || mremap_fixed(copy, len as usize, len as usize, MREMAP_MAYMOVE | MREMAP_FIXED, at) == libc::MAP_FAILED
            {
                libc::munmap(copy, len as usize);
                return false;
            }
        }
    }
    clear_cache(addr, addr + n as u64);
    true
}

// ---- memory mapped twice -------------------------------------------------------------------------

// The range whose writers make_shareable holds, and when it let them go: a write fault
// taken while it held may reach its handler after.
static g_share_lock: Mutex<()> = Mutex::new(()); // one make_shareable at a time
static g_held_lo: AtomicU64 = AtomicU64::new(0);
static g_held_hi: AtomicU64 = AtomicU64::new(0);
static g_holding: AtomicU32 = AtomicU32::new(0); // 1 while the range is held
static g_released_ns: AtomicI64 = AtomicI64::new(0);

fn monotonic_ns() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: plain system call into a local.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as i64 * 1000000000 + ts.tv_nsec as i64
}

/// Makes the private anonymous memory [addr, addr + len) memory that can be mapped a second
/// time (share_at): its bytes go into a memory file, which takes their place at the same
/// addresses with protection `prot`. Threads that write there meanwhile wait (their write
/// faults are held: write_held), so no write is lost. False if the host refuses.
///
/// `backing` is a fresh, empty file of length `len` to use in place of a memory file, so that a memory entry can name
/// the pages later. Its blocks are reserved first: a store into a hole would raise SIGBUS on a full disk. errno says
/// why it failed.
pub fn make_shareable(addr: u64, len: u64, prot: c_int, backing: Option<c_int>) -> bool {
    memobj::prepare_write(addr, len);
    note_ro_cache_write(addr, len);
    let _hold = g_share_lock.lock().unwrap_or_else(|e| e.into_inner());
    let anonymous = match share_kind(addr, len) {
        ShareKind::Shared => return true, // by another thread's remap, meanwhile
        ShareKind::Anonymous => true,
        ShareKind::Other => false,
    };
    // SAFETY: fallocate on the caller's fd; memfd/ftruncate/close on a fresh one; mmap/mprotect of the caller's range.
    unsafe {
        let fd = match backing {
            Some(fd) => {
                if libc::fallocate(fd, 0, 0, len as libc::off_t) != 0 {
                    return false;
                }
                fd
            }
            None => {
                let fd = libc::syscall(libc::SYS_memfd_create, c"ikernel-twice".as_ptr(), 1 /*MFD_CLOEXEC*/) as c_int;
                if fd < 0 {
                    return false;
                }
                if libc::ftruncate(fd, len as libc::off_t) != 0 {
                    libc::close(fd);
                    return false;
                }
                fd
            }
        };
        let at = addr as *mut c_void;
        g_held_lo.store(addr, Ordering::SeqCst);
        g_held_hi.store(addr + len, Ordering::SeqCst);
        g_holding.store(1, Ordering::SeqCst);
        // Read-only while its bytes move, so they are the same in the file as in the memory it
        // replaces.
        let ok = libc::mprotect(at, len as usize, libc::PROT_READ) == 0
            && copy_to_file(fd, addr, len, anonymous)
            && libc::mmap(at, len as usize, prot, libc::MAP_SHARED | libc::MAP_FIXED, fd, 0) != libc::MAP_FAILED;
        let err = errno();
        if !ok {
            libc::mprotect(at, len as usize, prot);
        }
        if backing.is_none() {
            libc::close(fd);
        }
        g_released_ns.store(monotonic_ns(), Ordering::SeqCst);
        g_holding.store(0, Ordering::SeqCst);
        shm::futex_wake_all(&g_holding);
        set_errno(err);
        ok
    }
}

enum ShareKind {
    Shared,
    Anonymous, // private, readable and anonymous: a page that is not there is zero
    Other,
}

/// What backs [addr, addr + len) now, under g_share_lock.
fn share_kind(addr: u64, len: u64) -> ShareKind {
    let (mut covered, mut kind) = (addr, ShareKind::Other);
    memobj::visit_maps(addr, |lo, hi, _, prot, shared, path| {
        if hi <= covered {
            return true;
        }
        if lo <= addr && hi >= addr + len && shared && prot & libc::PROT_READ != 0 {
            kind = ShareKind::Shared;
            return false;
        }
        let path = memobj::trim_spaces(path);
        let anonymous = path.is_empty() || path[0] == b'[';
        if lo > covered || shared || prot & libc::PROT_READ == 0 || !anonymous {
            return false;
        }
        covered = hi;
        if covered >= addr + len {
            kind = ShareKind::Anonymous;
            return false;
        }
        true
    });
    kind
}

/// Calls `run` with each run of pages of private anonymous memory that are in RAM or swap, as offset and length; the
/// others are zero. None: the host does not tell. Some(false): `run` did not want to go on.
pub fn populated_runs(addr: u64, len: u64, mut run: impl FnMut(u64, u64) -> bool) -> Option<bool> {
    const POPULATED: u64 = 1 << 63 | 1 << 62;
    // SAFETY: sysconf takes no pointers; open/pread/close on a local buffer.
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE) as u64;
        if (addr | len) & (page - 1) != 0 {
            return None;
        }
        let fd = libc::open(c"/proc/self/pagemap".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return None;
        }
        let mut pages = [0u64; 512];
        let (total, mut base) = (len / page, 0);
        let mut open: Option<u64> = None; // the first page of the run being read
        let mut result = Some(true);
        while base < total {
            let want = (total - base).min(pages.len() as u64);
            let at = (addr / page + base) * 8;
            let got = libc::pread(fd, pages.as_mut_ptr().cast(), want as usize * 8, at as libc::off_t);
            if got < 0 && errno() == libc::EINTR {
                continue;
            }
            if got < 8 {
                result = None;
                break;
            }
            for (i, entry) in pages[..got as usize / 8].iter().enumerate() {
                let here = base + i as u64;
                match (entry & POPULATED != 0, open) {
                    (true, None) => open = Some(here),
                    (false, Some(first)) => {
                        open = None;
                        if !run(first * page, (here - first) * page) {
                            result = Some(false);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            base += got as u64 / 8;
            if result != Some(true) {
                break;
            }
        }
        let err = errno();
        libc::close(fd);
        set_errno(err);
        if let (Some(true), Some(first)) = (result, open) {
            result = Some(run(first * page, (total - first) * page));
        }
        result
    }
}

/// The bytes of [addr, addr + len) into the file. Pages of anonymous memory that were never written stay holes.
fn copy_to_file(fd: c_int, addr: u64, len: u64, anonymous: bool) -> bool {
    let copy = |off: u64, n: u64| {
        let mut done = 0;
        while done < n {
            // SAFETY: pwrite reads the caller's range and answers EFAULT where it cannot.
            let wrote = unsafe {
                let from = (addr + off + done) as *const c_void;
                libc::pwrite(fd, from, (n - done) as usize, (off + done) as libc::off_t)
            };
            if wrote < 0 && errno() == libc::EINTR {
                continue;
            }
            if wrote <= 0 {
                return false;
            }
            done += wrote as u64;
        }
        true
    };
    if anonymous && len >= 4 * kPage {
        if let Some(done) = populated_runs(addr, len, copy) {
            return done;
        }
    }
    copy(0, len)
}

/// Maps the shared memory at [src, src + len) (one host mapping) again at dst, over what is
/// there: the same pages at both. False if src is not shared memory.
pub fn share_at(src: u64, len: u64, dst: u64) -> bool {
    memobj::on_unmap(dst, len);
    note_ro_cache_write(dst, len);
    // An old size of 0 maps a shared mapping's pages again and leaves the mapping where it is.
    mremap_fixed(src as *mut c_void, 0, len as usize, MREMAP_MAYMOVE | MREMAP_FIXED, dst as *mut c_void)
        != libc::MAP_FAILED
}

/// In the fault handler: whether a write fault at `addr` is one make_shareable caused. It
/// returns once the memory is writable again, and the instruction is to be run again.
pub fn write_held(addr: u64) -> bool {
    if addr < g_held_lo.load(Ordering::SeqCst) || addr >= g_held_hi.load(Ordering::SeqCst) {
        return false;
    }
    while g_holding.load(Ordering::SeqCst) == 1 {
        shm::wait(&g_holding, 1, 100 * 1000000, None);
    }
    // One taken while the range was held; a fault there long after it is another matter.
    monotonic_ns() - g_released_ns.load(Ordering::SeqCst) < 2 * 1000000000
}

/// One zeroed page of this process's memory inside the guest's address range, for a test that passes guest pointers.
#[cfg(test)]
pub fn test_guest_page() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static NEXT: AtomicU64 = AtomicU64::new(0x14_0000_0000);
    // SAFETY: the address is a hint, never MAP_FIXED. The page is the caller's for good.
    let p = unsafe {
        libc::mmap(
            NEXT.fetch_add(kPage, Relaxed) as *mut libc::c_void,
            kPage as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    } as u64;
    assert!(range_in_guest(p, kPage), "{p:#x}");
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_page_a_file_ends_in_is_filled_up() {
        let tail = |in_file, pages| private_file_tail(in_file, pages * kPage, 4096);
        assert_eq!(tail(0, 1), None, "nothing of the file is there");
        assert_eq!(tail(1, 1), Some((0x1000, 0x4000)));
        assert_eq!(tail(4096, 1), Some((0x1000, 0x4000)));
        assert_eq!(tail(4097, 1), Some((0x2000, 0x4000)));
        assert_eq!(tail(12289, 1), None, "the host fills the last one");
        assert_eq!(tail(kPage, 2), None);
        assert_eq!(tail(kPage + 8192, 4), Some((0x6000, 0x8000)));
        assert_eq!(tail(2 * kPage, 2), None);
        assert_eq!(private_file_tail(8192, kPage, kPage), None, "a host with 16 KiB pages");
    }

    #[test]
    fn allocation_alignment_rollback_and_empty_ranges() {
        // Isolate the process-wide address space limit, allocator and fixed mappings.
        const CHILD: &str = "ONEIOS_TEST_VM_RANGES";
        if std::env::var_os(CHILD).is_none() {
            let run = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "vm::tests::allocation_alignment_rollback_and_empty_ranges"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&run.stdout);
            assert!(
                run.status.success() && stdout.contains("1 passed"),
                "{stdout}{}",
                String::from_utf8_lossy(&run.stderr)
            );
            return;
        }
        let mut addr = 0;
        assert_eq!(map_anon(&mut addr, kPage, u64::MAX, 1, 3), 3);
        assert_eq!(map_anon(&mut addr, u64::MAX, 0, 1, 3), 4);
        assert_eq!(allocate(kPage, 0, 3 * kPage), 0);
        assert_eq!(allocate(u64::MAX, 0, kPage), 0);
        let aligned = allocate(kPage, kAllocHint, 8 << 30);
        assert_ne!(aligned, 0);
        assert_eq!(aligned % (8 << 30), 0);
        mark(aligned, kPage, false);
        let wrapped = allocate_in(kPage, kAllocHint, 8 << 30, kGuestLo, kDefaultRangeEnd, true);
        assert_eq!(wrapped, 8 << 30);
        assert_eq!(allocate_in(kPage, kAllocHint, 8 << 30, kGuestLo, kDefaultRangeEnd, true), 0);
        mark(wrapped, kPage, false);
        let first = allocate(kPage, u64::MAX, 0);
        assert_eq!(first, kGuestLo);
        mark(first, kPage, false);
        mark(kNestingStart, kNestingEnd - kNestingStart, true);
        mark(first + kPage, 130 * kPage, true);
        mark(first + kPage, 130 * kPage, true);
        assert_eq!(mapped_bytes(), 130 * kPage);
        mark(first, 131 * kPage, false);
        assert_eq!(mapped_bytes(), 0);

        // SAFETY: lower only this child's soft limit and restore it before checking the result.
        unsafe {
            let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            assert_eq!(libc::getrlimit(libc::RLIMIT_AS, &mut limit), 0);
            let tight = libc::rlimit { rlim_cur: 1 << 20, ..limit };
            assert_eq!(libc::setrlimit(libc::RLIMIT_AS, &tight), 0);
            let result = map_anon(&mut addr, kPage, 0, 1, 3);
            assert_eq!(libc::setrlimit(libc::RLIMIT_AS, &limit), 0);
            assert_eq!((result, addr, mapped_bytes()), (3, 0, 0));
            assert!(is_free(kAllocHint, kPage));

            // Own this address before the guest replaces it with MAP_FIXED.
            let p = libc::mmap(kAllocHint as *mut _, kPage as usize, 3, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
            assert_eq!(p as u64, kAllocHint);
            assert_eq!(map_anon(&mut addr, kPage, (1 << 63) | kPage, 1, 3), 0);
            assert_eq!(addr, kAllocHint);
            p.cast::<u8>().write(42);
            assert_eq!(protect(addr + 4, 0, libc::PROT_NONE), 0);
            assert_eq!(protect(addr + 4, u64::MAX, libc::PROT_NONE), 1);
            assert_eq!(deallocate(addr + 4, 0), 0);
            assert_eq!(deallocate(addr + 4, u64::MAX), 0);
            assert_eq!(mapped_bytes(), kPage);
            assert_eq!(p.cast::<u8>().read_volatile(), 42);
            assert_eq!(deallocate(addr, kPage), 0);
            assert_eq!(mapped_bytes(), 0);
            assert_eq!(libc::munmap(p, kPage as usize), 0);
        }
    }

    /// iDroid #3326: V8 asks for 16 GiB with a hint past the guest's range, which must leave the heap range free.
    #[test]
    fn untagged_mappings_stay_out_of_the_heap_range() {
        let out_of_heap = |a: u64, len: u64| a != 0 && (a + len <= kHeapRangeLo || a >= kHeapRangeHi);
        let big = allocate(16 << 30, 1 << 40, kPage);
        assert!(out_of_heap(big, 16 << 30), "{big:#x}");
        let hinted = allocate(kPage, kHeapRangeLo + (1 << 20), kPage);
        assert!(out_of_heap(hinted, kPage), "{hinted:#x}");
        mark(big, 16 << 30, false);
        mark(hinted, kPage, false);
    }

    /// iDroid #3450: one of two threads that want the same free pages gets them.
    #[test]
    fn a_fixed_range_is_claimed_once() {
        let at = allocate(4 * kPage, 0x1400000000, kPage);
        assert!(!claim_if_free(at, kPage));
        // A fault on it is the protection's; one sent by kill, outside the guest or on a free page is not.
        assert!(fault_is_protection(1, at + 8) && fault_is_protection(2, at + 3 * kPage));
        assert!(!fault_is_protection(0, at) && !fault_is_protection(2, 0) && !fault_is_protection(2, kGuestHi));
        mark(at, 4 * kPage, false);
        assert!(!fault_is_protection(2, at));
        for _ in 0..200 {
            let claims = std::thread::scope(|s| {
                let claim = || usize::from(claim_if_free(at, 4 * kPage));
                let other = s.spawn(claim);
                claim() + other.join().unwrap()
            });
            assert_eq!(claims, 1);
            mark(at, 4 * kPage, false);
        }
        assert!(!claim_if_free(at + 1, kPage) && !claim_if_free(kGuestHi, kPage) && !claim_if_free(at, u64::MAX));
    }

    #[test]
    fn heap_tags() {
        assert!(is_heap_tag(2) && is_heap_tag(100) && !is_heap_tag(1) && !is_heap_tag(101));
    }

    #[test]
    fn bitmap_alloc_mark() {
        let a = allocate_heap(3 * kPage);
        assert!(a >= kHeapRangeLo && a < kHeapRangeHi);
        assert!(!is_free(a, kPage));
        let b = allocate_in(kPage, kHeapRangeLo, 4 * kPage, kGuestLo, kGuestHi, false);
        assert_eq!(b & (4 * kPage - 1), 0);
        assert!(b >= a + 3 * kPage);
        mark(a, 3 * kPage, false);
        assert!(is_free(a, 3 * kPage));
        assert!(any_used(b, b + kPage));
        assert_eq!(first_used_in_range((b - kGuestLo) / kPage - 70, 140), (b - kGuestLo) / kPage);
        mark(b, kPage, false);
    }

    #[test]
    fn mprotect_range_follows_the_guest_page() {
        let base = kGuestLo;
        assert_eq!(mprotect_range(base, 1), Some(kPage));
        assert_eq!(mprotect_range(base, 0), Some(0));
        assert_eq!(mprotect_range(base + 0x1000, kPage), None);
        assert_eq!(mprotect_range(base, u64::MAX), None);
        assert_eq!(mprotect_range(base, kGuestHi), None);
    }
}
