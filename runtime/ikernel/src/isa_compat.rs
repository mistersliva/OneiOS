// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from kernel/isa_compat.cpp and kernel/isa_compat.h in iDroid commit 2340844.

//! ARM64 instructions the guest uses that the host lacks or traps
//! (FJCVTZS, PACGA, address PAuth, LDAPR, the timer counters), done in software from the SIGILL handler.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::pacga;
use crate::plain_forms::{self, CodeRanges, Lacks};
use crate::sys::*;
use crate::vm;

static g_jscvt: AtomicBool = AtomicBool::new(false);
static g_address_pac: AtomicBool = AtomicBool::new(false);
static g_generic_pac: AtomicBool = AtomicBool::new(false);
static g_soft_pacga: AtomicBool = AtomicBool::new(false);
static g_rcpc: AtomicBool = AtomicBool::new(false);
static g_sha3: AtomicBool = AtomicBool::new(false);
static g_cntpct: AtomicBool = AtomicBool::new(false);
static g_lse: AtomicBool = AtomicBool::new(false);
static g_ilrcpc: AtomicBool = AtomicBool::new(false);
static g_misc_v8: AtomicBool = AtomicBool::new(false);
static g_fphp: AtomicBool = AtomicBool::new(false);
static g_simd_fallback: AtomicBool = AtomicBool::new(false);
static g_generic_key: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// Host tests without AArch64 exclusive pairs.
#[cfg(not(target_arch = "aarch64"))]
static CASP128_LOCKS: [AtomicBool; 64] = [const { AtomicBool::new(false) }; 64];

// ---- traps replaced by plain instructions (ported from iDroid isa_compat.cpp #1126, #1259) ----
//
// Each instruction the processor lacks costs a Linux signal and its return every time it executes.
// The shared cache has its plain forms already (`oneios-fwprep/src/cache.rs`); standalone binaries,
// frameworks, dyld, and the Metal bundle do not. On the first trap in a tracked Mach-O code page,
// we rewrite every plain-form instruction in that page once via `vm::write_code`, so all subsequent
// calls/returns/loads/timer reads run at full native speed with zero SIGILL traps.
struct RangesCell(UnsafeCell<CodeRanges>);
// SAFETY: guarded by `RANGES_LOCK` (fork-safe spinlock reset in `reset_after_fork`).
unsafe impl Sync for RangesCell {}
struct PageScratch(UnsafeCell<[u32; (vm::kPage / 4) as usize]>);
// SAFETY: accessed only while holding `RANGES_LOCK`.
unsafe impl Sync for PageScratch {}

static RANGES_LOCK: AtomicBool = AtomicBool::new(false);
static G_RANGES: RangesCell = RangesCell(UnsafeCell::new(CodeRanges::new()));
static PAGE_SCRATCH: PageScratch = PageScratch(UnsafeCell::new([0; (vm::kPage / 4) as usize]));

struct RangesGuard;
impl RangesGuard {
    fn lock() -> Self {
        while RANGES_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        RangesGuard
    }
}
impl Drop for RangesGuard {
    fn drop(&mut self) {
        RANGES_LOCK.store(false, Ordering::Release);
    }
}

fn lacks() -> Lacks {
    Lacks {
        address_pac: g_address_pac.load(Ordering::Relaxed),
        rcpc: g_rcpc.load(Ordering::Relaxed),
        cntpct: g_cntpct.load(Ordering::Relaxed),
        misc_v8: g_misc_v8.load(Ordering::Relaxed),
        fphp: g_fphp.load(Ordering::Relaxed),
    }
}

/// Register the executable Mach-O instruction sections of an image mapped at `[header, header + len)`.
pub fn note_image(header: u64, len: u64) {
    let _g = RangesGuard::lock();
    // SAFETY: guarded by `RANGES_LOCK`; `[header, header + len)` was just mapped readable by loader/mmap.
    unsafe {
        let ranges = &mut *G_RANGES.0.get();
        ranges.forget(header, header.saturating_add(len));
        plain_forms::each_code_section(header, len, |lo, hi| ranges.add(lo, hi));
    }
}

/// Mirror tracked Mach-O code ranges when memory is remapped/copied within the same process.
pub fn note_copy(src: u64, dst: u64, len: u64) {
    let _g = RangesGuard::lock();
    // SAFETY: guarded by `RANGES_LOCK`.
    unsafe { (*G_RANGES.0.get()).copy(src, dst, len) };
}

/// Drop tracked Mach-O code ranges for an unmapped or re-protected region.
pub fn forget(addr: u64, len: u64) {
    let _g = RangesGuard::lock();
    // SAFETY: guarded by `RANGES_LOCK`.
    unsafe { (*G_RANGES.0.get()).forget(addr, addr.saturating_add(len)) };
}

/// Clear the spinlock in the child right after `fork()` (a parent sibling thread may have held it).
pub fn reset_after_fork() {
    RANGES_LOCK.store(false, Ordering::Relaxed);
    crate::loader::reset_pacga_after_fork();
}

/// Clear all tracked Mach-O code ranges on `exec()`.
pub fn forget_all() {
    reset_after_fork();
    crate::loader::forget_standalone_pacga();
    // SAFETY: single-threaded at exec.
    unsafe { (*G_RANGES.0.get()).count = 0 };
}

/// True when `pc` lies inside a tracked standalone Mach-O executable code section.
pub(crate) fn is_tracked_code(pc: u64) -> bool {
    let _g = RangesGuard::lock();
    // SAFETY: guarded by `RANGES_LOCK`.
    unsafe { (*G_RANGES.0.get()).contains(pc) }
}

/// Rewrite all plain-form instructions on the guest page containing `pc`.
/// Returns `true` when `pc` was rewritten and the instruction should be re-executed immediately.
fn rewrite_page(pc: u64) -> bool {
    let l = lacks();
    if !l.address_pac && !l.rcpc && !l.cntpct && !l.misc_v8 && !l.fphp {
        return false;
    }
    // Serialize whole-page replacement with branch installation, in loader lock order.
    let _patch = crate::loader::PacgaLockGuard::lock();
    let _g = RangesGuard::lock();
    // SAFETY: guarded by `RANGES_LOCK`.
    unsafe {
        let ranges = &*G_RANGES.0.get();
        if !ranges.contains(pc) {
            return false;
        }
        let words = &mut *PAGE_SCRATCH.0.get();
        let page = vm::round_down(pc);
        let page_end = page + vm::kPage;
        let mut done = false;
        for i in 0..ranges.count {
            let r = ranges.ranges[i];
            let lo = r.lo.max(page);
            let hi = r.hi.min(page_end);
            if lo >= hi {
                continue;
            }
            let count = ((hi - lo) / 4) as usize;
            core::ptr::copy_nonoverlapping(lo as *const u32, words.as_mut_ptr(), count);
            let mut changed = false;
            for w in &mut words[..count] {
                let p = plain_forms::plain_form(*w, l);
                if p != 0 {
                    *w = p;
                    changed = true;
                }
            }
            if !changed {
                continue;
            }
            if !vm::write_code(lo, words.as_ptr().cast(), count * 4) {
                continue;
            }
            if pc >= lo && pc < hi {
                done = true;
            }
        }
        done
    }
}

/// True if another thread already rewrote the page containing `pc` before this thread handled its trap.
fn rewritten_meanwhile(pc: u64) -> bool {
    let l = lacks();
    if !l.address_pac && !l.rcpc && !l.cntpct && !l.misc_v8 && !l.fphp {
        return false;
    }
    let _g = RangesGuard::lock();
    // SAFETY: guarded by `RANGES_LOCK`; `pc` is the mapped trapping instruction word.
    unsafe {
        ((*G_RANGES.0.get()).contains(pc) || crate::loader::in_shared_exec(pc))
            && plain_forms::is_plain((pc as *const u32).read_unaligned())
    }
}

fn fp_context(m: &mut mcontext_t) -> *mut fpsimd_context {
    let base = m.__reserved.as_mut_ptr();
    let len = m.__reserved.len();
    let mut off = 0usize;
    while len - off >= size_of::<_aarch64_ctx>() {
        // SAFETY: off + 8 <= len, inside __reserved.
        let header = unsafe { base.add(off).cast::<_aarch64_ctx>().read_unaligned() };
        if (header.size as usize) < size_of::<_aarch64_ctx>()
            || (header.size & 15) != 0
            || header.size as usize > len - off
        {
            break;
        }
        if header.magic == FPSIMD_MAGIC && header.size as usize == size_of::<fpsimd_context>() {
            // SAFETY: the record is inside __reserved; __reserved is 16-aligned and records are multiples of 16.
            return unsafe { base.add(off).cast::<fpsimd_context>() };
        }
        off += header.size as usize;
    }
    core::ptr::null_mut()
}

/// FJCVTZS truncates toward zero modulo 2^32. The Z flag records whether the signed conversion was exact, with negative
/// zero treated as inexact.
fn jscvt(m: &mut mcontext_t, insn: u32) -> bool {
    let fp = fp_context(m);
    if fp.is_null() {
        return false;
    }
    // SAFETY: fp_context found the record inside m.
    let fp = unsafe { &mut *fp };
    if fp.fpcr & 3 != 0 {
        return false; // Alternate FP modes (AH/FIZ).
    }
    let bits = fp.vregs[((insn >> 5) & 31) as usize] as u64;
    let (result, exception, exact) = jscvt_result(bits, fp.fpcr);
    if fp.fpcr & (exception << 8) != 0 {
        return false; // Trapping FP exceptions.
    }
    fp.fpsr |= exception;
    if (insn & 31) != 31 {
        m.regs[(insn & 31) as usize] = result as u64;
    }
    m.pstate = (m.pstate & !0xf0000000u64) | if exact { 1u64 << 30 } else { 0 };
    m.pc += 4;
    true
}

fn jscvt_result(bits: u64, fpcr: u32) -> (u32, u32, bool) {
    let exponent = ((bits >> 52) & 0x7ff) as u32;
    let fraction = bits & ((1u64 << 52) - 1);
    let negative = (bits >> 63) != 0;
    const kInvalid: u32 = 1;
    const kInexact: u32 = 1 << 4;
    const kInputDenormal: u32 = 1 << 7;
    let mut result: u32 = 0;
    let mut exception: u32 = 0;
    let mut exact = bits == 0;

    if exponent == 0x7ff {
        exception = kInvalid;
    } else if exponent < 1023 {
        if exponent != 0 || fraction != 0 {
            exception = if exponent == 0 && (fpcr & (1u32 << 24)) != 0 { kInputDenormal } else { kInexact };
        }
    } else {
        let shift = exponent - 1023;
        let significand = (1u64 << 52) | fraction;
        let mut magnitude: u64 = 0;
        let mut integral = true;
        if shift < 52 {
            let right = 52 - shift;
            magnitude = significand >> right;
            integral = (significand & ((1u64 << right) - 1)) == 0;
        } else if shift < 84 {
            magnitude = significand << (shift - 52);
        }
        result = (if negative { 0u64.wrapping_sub(magnitude) } else { magnitude }) as u32;
        let in_range = shift <= 31 && magnitude <= if negative { 0x80000000u64 } else { 0x7fffffffu64 };
        exception = if !in_range {
            kInvalid
        } else if !integral {
            kInexact
        } else {
            0
        };
        exact = exception == 0;
    }
    (result, exception, exact)
}

/// Software PACGA's key, for the stubs that read it themselves. It is kept across guest forks, so related processes
/// compute the same code.
/// Whether the processor has no PACGA.
pub fn lacks_pacga() -> bool {
    g_generic_pac.load(Ordering::Relaxed)
}

/// Record that the shared cache contains software-PACGA sites (from fwprep or loader probing).
pub fn set_soft_pacga(on: bool) {
    g_soft_pacga.store(on, Ordering::Relaxed);
}

/// Whether on-demand PACGA stub patching is active for this process.
pub fn pacga_stubs() -> bool {
    crate::features::on(crate::features::Feature::SoftPacga)
        && (g_generic_pac.load(Ordering::Relaxed) || g_soft_pacga.load(Ordering::Relaxed))
}

/// Whether on-demand LSE atomic stub patching is active (host lacks `HWCAP_ATOMICS`).
pub fn lse_stubs() -> bool {
    g_lse.load(Ordering::Relaxed)
}

/// Whether on-demand RCpc2 stub patching is active (host lacks `HWCAP_ILRCPC`).
pub fn ilrcpc_stubs() -> bool {
    g_ilrcpc.load(Ordering::Relaxed)
}

/// Whether executable stub pools should be reserved beside shared-cache code mappings.
pub fn needs_stub_pools() -> bool {
    pacga_stubs() || lse_stubs() || ilrcpc_stubs()
}

pub fn generic_key_address() -> u64 {
    (&raw const g_generic_key) as u64
}

/// PACGA Xd, Xn, Xm|SP in software.
fn generic_pac(m: &mut mcontext_t, rm: u32, rn: u32, rd: u32) {
    if rd != 31 {
        m.regs[rd as usize] = pacga::code(
            if rn == 31 { 0 } else { m.regs[rn as usize] },
            if rm == 31 { m.sp } else { m.regs[rm as usize] },
            [g_generic_key[0].load(Ordering::Relaxed), g_generic_key[1].load(Ordering::Relaxed)],
        );
    }
    m.pc += 4;
}

/// process_vm_readv of the calling process: reads guest memory without faulting in the signal handler. errno is kept.
fn read_guest(addr: u64, dst: *mut c_void, size: usize) -> bool {
    let local = libc::iovec { iov_base: dst, iov_len: size };
    let remote = libc::iovec { iov_base: addr as *mut c_void, iov_len: size };
    // A bad guest operand should fail without faulting in the host signal handler.
    let saved_errno = errno();
    // SAFETY: reads into dst, which holds size bytes; a bad remote address only fails the call.
    let bytes = unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) };
    set_errno(saved_errno);
    bytes == size as isize
}

/// The cache already contains unsigned addresses and ikernel disables guest address-authentication keys on hosts that
/// implement them. The shared cache's authenticated branches, PAC/AUT, XPACD and most LDRAA are rewritten to plain
/// forms when it is prepared, and XPACI and the stubs' BRAA where fwprep ran on a host without PAuth
/// (tools/fwprep/cache.go: rewriteCode); what reaches here is the LDRAA whose offset no LDR takes, corecrypto, and code
/// outside the cache (dyld, the programs).
fn address_pac(m: &mut mcontext_t, insn: u32) -> bool {
    let op = insn & 0xffffe000;
    let unary = insn & 0xffffffe0;
    if op == 0xdac10000 || (op == 0xdac12000 && ((insn >> 5) & 31) == 31) || unary == 0xdac143e0 || unary == 0xdac147e0
    {
        m.pc += 4; // PAC/AUT, their zero-modifier variants, and XPAC.
        return true;
    }

    let branch = insn & 0xffdff800;
    let reg_branch = branch == 0xd71f0800 || (branch == 0xd61f0800 && (insn & 31) == 31);
    let ret = insn == 0xd65f0bff || insn == 0xd65f0fff;
    if reg_branch || ret {
        let reg = if ret { 30 } else { (insn >> 5) & 31 };
        if reg == 31 {
            return false;
        }
        let target = m.regs[reg as usize];
        if (target & 3) != 0 || !vm::range_in_guest(target, 4) {
            return false;
        }
        if !ret && (insn & (1u32 << 21)) != 0 {
            m.regs[30] = m.pc + 4;
        }
        m.pc = target;
        return true;
    }

    if (insn & 0xff200400) != 0xf8200400 {
        return false; // LDRAA/LDRAB.
    }
    let rn = (insn >> 5) & 31;
    let rt = insn & 31;
    let write_back = (insn & (1u32 << 11)) != 0;
    if write_back && rn == rt && rn != 31 {
        return false;
    }
    if rn == 31 && (m.sp & 15) != 0 {
        return false;
    }
    let imm = ((insn >> 12) & 0x1ff) as i32 - ((insn >> 13) & 0x200) as i32;
    let addr = (if rn == 31 { m.sp } else { m.regs[rn as usize] }).wrapping_add((imm as i64 * 8) as u64);
    let mut value: u64 = 0;
    if !vm::range_in_guest(addr, size_of::<u64>() as u64) {
        return false;
    }
    if !read_guest(addr, (&mut value as *mut u64).cast(), size_of::<u64>()) {
        return false;
    }
    if rt != 31 {
        m.regs[rt as usize] = value;
    }
    if write_back {
        if rn == 31 {
            m.sp = addr;
        } else {
            m.regs[rn as usize] = addr;
        }
    }
    m.pc += 4;
    true
}

/// LDAPR{B,H}: a load-acquire, done as LDAR's stronger one. The shared cache's are LDAR already where fwprep ran on a
/// host without RCpc (tools/fwprep/cache.go); this is for the rest (corecrypto, dyld, the programs).
fn ldapr(m: &mut mcontext_t, insn: u32) -> bool {
    let size = 1u32 << (insn >> 30);
    let rn = (insn >> 5) & 31;
    let rt = insn & 31;
    let addr = if rn == 31 { m.sp } else { m.regs[rn as usize] };
    // What the hardware would fault on faults here too: unaligned, or not readable (looked at without touching it, so
    // as not to fault in the signal handler).
    if (addr & (size as u64 - 1)) != 0 || !vm::range_in_guest(addr, size as u64) {
        return false;
    }
    let mut probe: u64 = 0;
    if !read_guest(addr, (&mut probe as *mut u64).cast(), size as usize) {
        return false;
    }
    use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU8};
    // SAFETY: addr is aligned and readable guest memory (checked above).
    let value: u64 = unsafe {
        match size {
            1 => (*(addr as *const AtomicU8)).load(Ordering::Acquire) as u64,
            2 => (*(addr as *const AtomicU16)).load(Ordering::Acquire) as u64,
            4 => (*(addr as *const AtomicU32)).load(Ordering::Acquire) as u64,
            _ => (*(addr as *const AtomicU64)).load(Ordering::Acquire),
        }
    };
    if rt != 31 {
        m.regs[rt as usize] = value;
    }
    m.pc += 4;
    true
}

/// Clear ARM64 TBI0 top byte (bits 63:56) when bit 55 == 0 so user pointers stay canonical.
#[inline]
fn strip_tbi0(va: u64) -> u64 {
    if (va & (1u64 << 55)) == 0 {
        va & 0x00ff_ffff_ffff_ffff
    } else {
        va
    }
}

/// Probe guest address for read (and optionally write via zero-op/readback) without faulting in the signal handler.
fn probe_guest_readable(addr: u64, size: usize) -> bool {
    let mut buf = [0u8; 16];
    size <= buf.len() && read_guest(addr, buf.as_mut_ptr().cast(), size)
}

#[cfg(not(test))]
#[inline]
fn guest_addr_ok(addr: u64, size: u64) -> bool {
    vm::range_in_guest(addr, size)
}

#[cfg(test)]
#[inline]
fn guest_addr_ok(addr: u64, size: u64) -> bool {
    addr != 0 && addr.checked_add(size).is_some()
}

/// Write bytes into guest memory via `process_vm_writev` (fails cleanly on read-only pages without SIGSEGV in handler).
fn write_guest(addr: u64, src: *const c_void, size: usize) -> bool {
    let local = libc::iovec { iov_base: src as *mut c_void, iov_len: size };
    let remote = libc::iovec { iov_base: addr as *mut c_void, iov_len: size };
    let saved_errno = errno();
    // SAFETY: reads `size` bytes from `src`; bad remote address or RO page fails cleanly with EFAULT.
    let bytes = unsafe { libc::process_vm_writev(libc::getpid(), &local, 1, &remote, 1, 0) };
    set_errno(saved_errno);
    bytes == size as isize
}

fn check_guest_rw(addr: u64, size: usize) -> bool {
    let mut buf = [0u8; 16];
    if size > buf.len() || !read_guest(addr, buf.as_mut_ptr().cast(), size) {
        return false;
    }
    // Probe writability without altering bytes (only called before atomic RMW/CAS on aligned address).
    write_guest(addr, buf.as_ptr().cast(), 0)
}

fn lse_alu(op: u32, old: u64, arg: u64, bits: u32) -> u64 {
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let o = old & mask;
    let a = arg & mask;
    let sign_ext = |v: u64| -> i64 {
        let shift = 64 - bits;
        ((v << shift) as i64) >> shift
    };
    let res = match op {
        0 => o.wrapping_add(a),                   // LDADD / STADD
        1 => o & !a,                              // LDCLR / STCLR
        2 => o ^ a,                               // LDEOR / STEOR
        3 => o | a,                               // LDSET / STSET
        4 => sign_ext(o).max(sign_ext(a)) as u64, // LDSMAX
        5 => sign_ext(o).min(sign_ext(a)) as u64, // LDSMIN
        6 => o.max(a),                            // LDUMAX
        7 => o.min(a),                            // LDUMIN
        8 => a,                                   // SWP
        _ => o,
    };
    res & mask
}

/// ARMv8.1 LSE atomics (`CAS`, `CASP`, `LDADD`/`LDCLR`/`LDEOR`/`LDSET`/`LDSMAX`/`LDSMIN`/`LDUMAX`/`LDUMIN`, `SWP`)
/// for ARMv8.0 CPUs without `HWCAP_ATOMICS` (e.g. Qualcomm SM6125 / Xiaomi Mi A3).
fn emulate_lse(m: &mut mcontext_t, insn: u32) -> bool {
    use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU8};

    // 1. CASB / CASH / CAS (and A/L/AL variants): mask 0x3fa0_7c00 == 0x08a0_7c00
    if (insn & 0x3fa0_7c00) == 0x08a0_7c00 {
        let size = (insn >> 30) & 3;
        let rs = ((insn >> 16) & 31) as usize;
        let rn = ((insn >> 5) & 31) as usize;
        let rt = (insn & 31) as usize;
        let bytes = 1usize << size;
        let addr = strip_tbi0(if rn == 31 { m.sp } else { m.regs[rn] });
        if (addr & (bytes as u64 - 1)) != 0 || !guest_addr_ok(addr, bytes as u64) || !check_guest_rw(addr, bytes) {
            return false;
        }
        let cmp = if rs == 31 { 0 } else { m.regs[rs] };
        let new = if rt == 31 { 0 } else { m.regs[rt] };
        // SAFETY: `addr` is naturally aligned, inside guest memory, and probed readable/writable.
        let old: u64 = unsafe {
            match size {
                0 => match (*(addr as *const AtomicU8)).compare_exchange(
                    cmp as u8,
                    new as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(v) | Err(v) => v as u64,
                },
                1 => match (*(addr as *const AtomicU16)).compare_exchange(
                    cmp as u16,
                    new as u16,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(v) | Err(v) => v as u64,
                },
                2 => match (*(addr as *const AtomicU32)).compare_exchange(
                    cmp as u32,
                    new as u32,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(v) | Err(v) => v as u64,
                },
                _ => {
                    match (*(addr as *const AtomicU64)).compare_exchange(cmp, new, Ordering::AcqRel, Ordering::Acquire)
                    {
                        Ok(v) | Err(v) => v,
                    }
                }
            }
        };
        if rs != 31 {
            m.regs[rs] = old;
        }
        m.pc += 4;
        return true;
    }

    // 2. CASP / CASPA / CASPL / CASPAL: mask 0xbfa0_7c00 == 0x0820_7c00 (Rs and Rt must be even)
    if (insn & 0xbfa0_7c00) == 0x0820_7c00 {
        let is_64 = (insn & (1 << 30)) != 0;
        let rs = ((insn >> 16) & 31) as usize;
        let rn = ((insn >> 5) & 31) as usize;
        let rt = (insn & 31) as usize;
        if (rs & 1) != 0 || (rt & 1) != 0 {
            return false;
        }
        let bytes = if is_64 { 16usize } else { 8usize };
        let addr = strip_tbi0(if rn == 31 { m.sp } else { m.regs[rn] });
        if (addr & (bytes as u64 - 1)) != 0 || !guest_addr_ok(addr, bytes as u64) || !check_guest_rw(addr, bytes) {
            return false;
        }
        let cmp1 = if rs == 30 { 0 } else { m.regs[rs + 1] };
        let new1 = if rt == 30 { 0 } else { m.regs[rt + 1] };
        if !is_64 {
            let cmp = (m.regs[rs] as u32 as u64) | (cmp1 << 32);
            let new = (m.regs[rt] as u32 as u64) | (new1 << 32);
            // SAFETY: 8-byte aligned writable guest address.
            let old = unsafe {
                match (*(addr as *const AtomicU64)).compare_exchange(cmp, new, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(v) | Err(v) => v,
                }
            };
            m.regs[rs] = old as u32 as u64;
            if rs != 30 {
                m.regs[rs + 1] = old >> 32;
            }
        } else {
            let cmp0 = m.regs[rs];
            let new0 = m.regs[rt];
            // An already installed stub or a different process can access the same pair.
            // Validate even a mismatch by writing the observed pair back exclusively.
            #[cfg(target_arch = "aarch64")]
            let (old0, old1) = unsafe {
                let (lo, hi): (u64, u64);
                // SAFETY: checked, 16-byte aligned guest pair. No stack accesses in the exclusive loop.
                core::arch::asm!(
                    "2: ldaxp {lo}, {hi}, [{addr}]",
                    "cmp {lo}, {cmp0}",
                    "ccmp {hi}, {cmp1}, #0, eq",
                    "csel {a}, {new0}, {lo}, eq",
                    "csel {b}, {new1}, {hi}, eq",
                    "stlxp {status:w}, {a}, {b}, [{addr}]",
                    "cbnz {status:w}, 2b",
                    addr=in(reg) addr, cmp0=in(reg) cmp0, cmp1=in(reg) cmp1,
                    new0=in(reg) new0, new1=in(reg) new1, lo=out(reg) lo, hi=out(reg) hi,
                    a=out(reg) _, b=out(reg) _, status=out(reg) _, options(nostack)
                );
                (lo, hi)
            };
            #[cfg(not(target_arch = "aarch64"))]
            let (old0, old1) = {
                let lock = &CASP128_LOCKS[((addr >> 4) as usize) & 63];
                while lock.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
                    core::hint::spin_loop();
                }
                // SAFETY: 16-byte aligned writable guest address guarded by striped spinlock.
                let (old0, old1) = unsafe {
                    let p0 = addr as *const AtomicU64;
                    let p1 = (addr + 8) as *const AtomicU64;
                    let cur0 = (*p0).load(Ordering::Acquire);
                    let cur1 = (*p1).load(Ordering::Acquire);
                    if cur0 == cmp0 && cur1 == cmp1 {
                        (*p0).store(new0, Ordering::Release);
                        (*p1).store(new1, Ordering::Release);
                    }
                    (cur0, cur1)
                };
                lock.store(false, Ordering::Release);
                (old0, old1)
            };
            m.regs[rs] = old0;
            if rs != 30 {
                m.regs[rs + 1] = old1;
            }
        }
        m.pc += 4;
        return true;
    }

    // 3. LDADD / LDCLR / LDEOR / LDSET / LDSMAX / LDSMIN / LDUMAX / LDUMIN / SWP (and ST* when Rt == 31)
    //    mask 0x3f20_0c00 == 0x3820_0000
    if (insn & 0x3f20_0c00) == 0x3820_0000 {
        let op = (insn >> 12) & 0xf;
        if op > 8 {
            return false;
        }
        let size = (insn >> 30) & 3;
        let rs = ((insn >> 16) & 31) as usize;
        let rn = ((insn >> 5) & 31) as usize;
        let rt = (insn & 31) as usize;
        let bytes = 1usize << size;
        let bits = 8u32 << size;
        let addr = strip_tbi0(if rn == 31 { m.sp } else { m.regs[rn] });
        if (addr & (bytes as u64 - 1)) != 0 || !guest_addr_ok(addr, bytes as u64) || !check_guest_rw(addr, bytes) {
            return false;
        }
        let arg = if rs == 31 { 0 } else { m.regs[rs] };
        // SAFETY: naturally aligned writable guest address.
        let old: u64 = unsafe {
            match size {
                0 => {
                    let a = &*(addr as *const AtomicU8);
                    let mut cur = a.load(Ordering::Acquire);
                    loop {
                        let next = lse_alu(op, cur as u64, arg, bits) as u8;
                        match a.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                            Ok(_) => break cur as u64,
                            Err(actual) => cur = actual,
                        }
                    }
                }
                1 => {
                    let a = &*(addr as *const AtomicU16);
                    let mut cur = a.load(Ordering::Acquire);
                    loop {
                        let next = lse_alu(op, cur as u64, arg, bits) as u16;
                        match a.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                            Ok(_) => break cur as u64,
                            Err(actual) => cur = actual,
                        }
                    }
                }
                2 => {
                    let a = &*(addr as *const AtomicU32);
                    let mut cur = a.load(Ordering::Acquire);
                    loop {
                        let next = lse_alu(op, cur as u64, arg, bits) as u32;
                        match a.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                            Ok(_) => break cur as u64,
                            Err(actual) => cur = actual,
                        }
                    }
                }
                _ => {
                    let a = &*(addr as *const AtomicU64);
                    let mut cur = a.load(Ordering::Acquire);
                    loop {
                        let next = lse_alu(op, cur, arg, bits);
                        match a.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                            Ok(_) => break cur,
                            Err(actual) => cur = actual,
                        }
                    }
                }
            }
        };
        if rt != 31 {
            m.regs[rt] = old;
        }
        m.pc += 4;
        return true;
    }

    false
}

/// ARMv8.4 RCpc2 unscaled acquire/release loads & stores (`LDAPUR{B,H,SB,SH,SW,}` and `STLUR{B,H,}`).
fn emulate_ilrcpc(m: &mut mcontext_t, insn: u32) -> bool {
    // Encoding: size 011001 0 opc 0 imm9 00 Rn Rt  (mask 0x3f20_0c00 == 0x1900_0000)
    if (insn & 0x3f20_0c00) != 0x1900_0000 {
        return false;
    }
    let size = (insn >> 30) & 3;
    let opc = (insn >> 22) & 3;
    let imm9 = (((insn >> 12) & 0x1ff) as i32) << 23 >> 23;
    let rn = ((insn >> 5) & 31) as usize;
    let rt = (insn & 31) as usize;
    let bytes = 1usize << size;
    let base = if rn == 31 { m.sp } else { m.regs[rn] };
    let addr = strip_tbi0(base.wrapping_add(imm9 as i64 as u64));
    if !guest_addr_ok(addr, bytes as u64) {
        return false;
    }
    if opc == 0 {
        // STLUR{B,H,}
        let val = if rt == 31 { 0u64 } else { m.regs[rt] }.to_le_bytes();
        core::sync::atomic::fence(Ordering::Release);
        if !write_guest(addr, val.as_ptr().cast(), bytes) {
            return false;
        }
        m.pc += 4;
        return true;
    }
    // LDAPUR{B,H,SB,SH,SW,}
    if !probe_guest_readable(addr, bytes) {
        return false;
    }
    let mut raw = [0u8; 8];
    if !read_guest(addr, raw.as_mut_ptr().cast(), bytes) {
        return false;
    }
    core::sync::atomic::fence(Ordering::Acquire);
    let val = match (size, opc) {
        (0, 1) => raw[0] as u64,                                                        // LDAPURB
        (0, 2) => (raw[0] as i8 as i64) as u64,                                         // LDAPURSB X
        (0, 3) => (raw[0] as i8 as i32 as u32) as u64,                                  // LDAPURSB W
        (1, 1) => u16::from_le_bytes([raw[0], raw[1]]) as u64,                          // LDAPURH
        (1, 2) => (i16::from_le_bytes([raw[0], raw[1]]) as i64) as u64,                 // LDAPURSH X
        (1, 3) => (i16::from_le_bytes([raw[0], raw[1]]) as i32 as u32) as u64,          // LDAPURSH W
        (2, 1) => u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64,          // LDAPUR W
        (2, 2) => (i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as i64) as u64, // LDAPURSW
        (3, 1) => u64::from_le_bytes(raw),                                              // LDAPUR X
        _ => return false,
    };
    if rt != 31 {
        m.regs[rt] = val;
    }
    m.pc += 4;
    true
}

/// ARMv8.2-v8.5 misc barrier/hint/cache-clean instructions (`SB`, `DIT`, `DC CVAP`) on ARMv8.0 hosts.
fn emulate_misc_v8(m: &mut mcontext_t, insn: u32) -> bool {
    // SB (Speculation Barrier): 0xd503_30ff
    if insn == 0xd503_30ff {
        core::sync::atomic::fence(Ordering::SeqCst);
        m.pc += 4;
        return true;
    }
    // MSR DIT, #imm (0xd503_405f mask 0xffff_f0ff), MSR DIT, Xt (0xd51b_42a0 mask 0xffff_ffe0)
    if (insn & 0xffff_f0ff) == 0xd503_405f || (insn & 0xffff_ffe0) == 0xd51b_42a0 {
        m.pc += 4;
        return true;
    }
    // MRS Xt, DIT (0xd53b_42a0 mask 0xffff_ffe0) -> 0
    if (insn & 0xffff_ffe0) == 0xd53b_42a0 {
        let rt = (insn & 31) as usize;
        if rt != 31 {
            m.regs[rt] = 0;
        }
        m.pc += 4;
        return true;
    }
    // DC CVAP, Xt (sys #3, c7, c12, #1, Xt -> 0xd50b_7c20 mask 0xffff_ffe0)
    if (insn & 0xffff_ffe0) == 0xd50b_7c20 {
        core::sync::atomic::fence(Ordering::Release);
        m.pc += 4;
        return true;
    }
    false
}

/// FEAT_SHA3 (`EOR3`, `BCAX`, `RAX1`, `XAR`): Apple Silicon `arm64e` binaries emit these without
/// a runtime capability check, trapping with SIGILL on ARMv8.0/8.2 CPUs (Cortex-A73/A53/A76/A55).
fn sha3(m: &mut mcontext_t, insn: u32) -> bool {
    let fp = fp_context(m);
    if fp.is_null() {
        return false;
    }
    // SAFETY: `fp_context` validated the record inside `m.__reserved`.
    let fp = unsafe { &mut *fp };
    let rd = (insn & 31) as usize;
    let rn = ((insn >> 5) & 31) as usize;
    let rm = ((insn >> 16) & 31) as usize;
    if (insn & 0xffe0_8000) == 0xce00_0000 {
        let ra = ((insn >> 10) & 31) as usize;
        fp.vregs[rd] = fp.vregs[rn] ^ fp.vregs[rm] ^ fp.vregs[ra];
    } else if (insn & 0xffe0_8000) == 0xce20_0000 {
        let ra = ((insn >> 10) & 31) as usize;
        fp.vregs[rd] = fp.vregs[rn] ^ (fp.vregs[rm] & !fp.vregs[ra]);
    } else if (insn & 0xffe0_fc00) == 0xce60_8c00 {
        let n = fp.vregs[rn];
        let b = fp.vregs[rm];
        let d0 = (n as u64) ^ (b as u64).rotate_left(1);
        let d1 = ((n >> 64) as u64) ^ ((b >> 64) as u64).rotate_left(1);
        fp.vregs[rd] = u128::from(d0) | (u128::from(d1) << 64);
    } else if (insn & 0xffe0_0000) == 0xce80_0000 {
        let imm6 = (insn >> 10) & 63;
        let n = fp.vregs[rn];
        let b = fp.vregs[rm];
        let d0 = ((n as u64) ^ (b as u64)).rotate_right(imm6);
        let d1 = (((n >> 64) as u64) ^ ((b >> 64) as u64)).rotate_right(imm6);
        fp.vregs[rd] = u128::from(d0) | (u128::from(d1) << 64);
    } else {
        return false;
    }
    m.pc += 4;
    true
}

/// Scalar `FEAT_FP16` (`HWCAP_FPHP`) pure-integer IEEE-754 emulator for ARMv8.0 CPUs
/// (e.g. Qualcomm SM6125 / Xiaomi Mi A3, where QuartzCore in `backboardd` executes scalar FP16).
/// Ported from OneiOS's MIT-licensed integer FP16 engine (`runtime/xnuhost/src/arm64_emu_a13.rs`).
mod fp16 {
    use super::{fp_context, mcontext_t};

    const FPCR_DN: u32 = 1 << 25;
    const FPCR_FZ: u32 = 1 << 24;
    const FPCR_FZ16: u32 = 1 << 19;
    const FPSR_IDC: u32 = 1 << 7;
    const FPSR_IXC: u32 = 1 << 4;
    const FPSR_UFC: u32 = 1 << 3;
    const FPSR_OFC: u32 = 1 << 2;
    const FPSR_DZC: u32 = 1 << 1;
    const FPSR_IOC: u32 = 1 << 0;

    const F16: usize = 0;
    const F32: usize = 1;
    const F64: usize = 2;

    struct FpFmt {
        n: u32,
        e: u32,
        f: u32,
        minexp: i32,
    }

    const FMTS: [FpFmt; 3] = [
        FpFmt { n: 16, e: 5, f: 10, minexp: -14 },
        FpFmt { n: 32, e: 8, f: 23, minexp: -126 },
        FpFmt { n: 64, e: 11, f: 52, minexp: -1022 },
    ];

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum FpKind {
        Zero,
        Num,
        Inf,
        QNaN,
        SNaN,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RMode {
        N = 0,
        P = 1,
        M = 2,
        Z = 3,
        A = 4,
    }

    struct Fpc {
        fpcr: u32,
        flags: u32,
    }

    struct Fpv {
        kind: FpKind,
        sign: u32,
        exp: i32,
        mant: u64,
    }

    #[inline]
    const fn bit(x: u32, n: u32) -> u32 {
        (x >> n) & 1
    }

    #[inline]
    const fn bits(x: u32, hi: u32, lo: u32) -> u32 {
        (x >> lo) & ((1u32 << (hi - lo + 1)) - 1)
    }

    #[inline]
    const fn fp_signbit(f: usize) -> u64 {
        1u64 << (FMTS[f].n - 1)
    }
    #[inline]
    const fn fp_absmask(f: usize) -> u64 {
        fp_signbit(f) - 1
    }
    #[inline]
    const fn fp_expmask(f: usize) -> u64 {
        ((1u64 << FMTS[f].e) - 1) << FMTS[f].f
    }
    #[inline]
    const fn fp_qbit(f: usize) -> u64 {
        1u64 << (FMTS[f].f - 1)
    }
    #[inline]
    const fn fp_zero(f: usize, s: u32) -> u64 {
        if s != 0 {
            fp_signbit(f)
        } else {
            0
        }
    }
    #[inline]
    const fn fp_inf(f: usize, s: u32) -> u64 {
        fp_zero(f, s) | fp_expmask(f)
    }
    #[inline]
    const fn fp_defnan(f: usize) -> u64 {
        fp_expmask(f) | fp_qbit(f)
    }
    #[inline]
    const fn fp_maxnormal(f: usize, s: u32) -> u64 {
        fp_zero(f, s) | (fp_expmask(f) - (1u64 << FMTS[f].f)) | ((1u64 << FMTS[f].f) - 1)
    }
    #[inline]
    const fn fp_neg(f: usize, x: u64) -> u64 {
        x ^ fp_signbit(f)
    }
    #[inline]
    const fn fp_abs(f: usize, x: u64) -> u64 {
        x & fp_absmask(f)
    }
    #[inline]
    const fn fp_fz(f: usize, c: &Fpc) -> bool {
        (c.fpcr & if f == F16 { FPCR_FZ16 } else { FPCR_FZ }) != 0
    }
    #[inline]
    const fn fp_rmode(c: &Fpc) -> RMode {
        match bits(c.fpcr, 23, 22) {
            1 => RMode::P,
            2 => RMode::M,
            3 => RMode::Z,
            _ => RMode::N,
        }
    }

    fn fp_unpack(f: usize, x: u64, c: &mut Fpc) -> Fpv {
        let fbits = FMTS[f].f;
        let frac = x & ((1u64 << fbits) - 1);
        let e = (x >> fbits) & ((1u64 << FMTS[f].e) - 1);
        let sign = ((x >> (FMTS[f].n - 1)) & 1) as u32;
        let mut exp = 0i32;
        let mut mant = 0u64;
        let kind = if e == 0 {
            if frac == 0 {
                FpKind::Zero
            } else if fp_fz(f, c) {
                if f != F16 {
                    c.flags |= FPSR_IDC;
                }
                FpKind::Zero
            } else {
                mant = frac;
                exp = FMTS[f].minexp - fbits as i32;
                FpKind::Num
            }
        } else if e == (1u64 << FMTS[f].e) - 1 {
            if frac == 0 {
                FpKind::Inf
            } else if (frac & fp_qbit(f)) != 0 {
                FpKind::QNaN
            } else {
                FpKind::SNaN
            }
        } else {
            mant = frac | (1u64 << fbits);
            exp = e as i32 + FMTS[f].minexp - 1 - fbits as i32;
            FpKind::Num
        };
        Fpv { kind, sign, exp, mant }
    }

    fn fp_round(f: usize, c: &mut Fpc, s: u32, e: i32, m: u128, rm: RMode) -> u64 {
        let fbits = FMTS[f].f as i32;
        let ebits = FMTS[f].e as i32;
        let minexp = FMTS[f].minexp;
        let p = 127 - m.leading_zeros() as i32;
        let exponent = e + p;

        if fp_fz(f, c) && exponent < minexp {
            c.flags |= FPSR_UFC;
            return fp_zero(f, s);
        }
        let mut biased = (exponent - minexp + 1).max(0);
        let mut sh = p - fbits;
        if biased == 0 {
            sh += minexp - exponent;
        }
        let (mut im, half, more) = if sh <= 0 {
            ((m << (-sh) as u32) as u64, false, false)
        } else if sh >= 128 {
            (0u64, false, true)
        } else {
            let rest = m & ((1u128 << sh as u32) - 1);
            let h = 1u128 << (sh - 1) as u32;
            ((m >> sh as u32) as u64, (rest & h) != 0, (rest & (h - 1)) != 0)
        };
        let inexact = half || more;
        if biased == 0 && inexact {
            c.flags |= FPSR_UFC;
        }
        let (up, ovf_inf) = match rm {
            RMode::P => (inexact && s == 0, s == 0),
            RMode::M => (inexact && s != 0, s != 0),
            RMode::Z => (false, false),
            RMode::A => (half, true),
            RMode::N => (half && (more || (im & 1) != 0), true),
        };
        if up {
            im += 1;
            if im == (1u64 << fbits as u32) && biased == 0 {
                biased = 1;
            }
            if im == (1u64 << (fbits + 1) as u32) {
                biased += 1;
                im >>= 1;
            }
        }
        if biased >= (1 << ebits) - 1 {
            c.flags |= FPSR_OFC | FPSR_IXC;
            return if ovf_inf { fp_inf(f, s) } else { fp_maxnormal(f, s) };
        }
        if inexact {
            c.flags |= FPSR_IXC;
        }
        fp_zero(f, s) | ((biased as u64) << fbits as u32) | (im & ((1u64 << fbits as u32) - 1))
    }

    fn fp_nan(f: usize, kind: FpKind, mut x: u64, c: &mut Fpc) -> u64 {
        if kind == FpKind::SNaN {
            c.flags |= FPSR_IOC;
            x |= fp_qbit(f);
        }
        if (c.fpcr & FPCR_DN) != 0 {
            fp_defnan(f)
        } else {
            x
        }
    }

    fn fp_nans2(f: usize, a: &Fpv, b: &Fpv, x: u64, y: u64, c: &mut Fpc) -> Option<u64> {
        if a.kind == FpKind::SNaN {
            Some(fp_nan(f, FpKind::SNaN, x, c))
        } else if b.kind == FpKind::SNaN {
            Some(fp_nan(f, FpKind::SNaN, y, c))
        } else if a.kind == FpKind::QNaN {
            Some(fp_nan(f, FpKind::QNaN, x, c))
        } else if b.kind == FpKind::QNaN {
            Some(fp_nan(f, FpKind::QNaN, y, c))
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fp_nans3(f: usize, a: &Fpv, b: &Fpv, d: &Fpv, x: u64, y: u64, z: u64, c: &mut Fpc) -> Option<u64> {
        if a.kind == FpKind::SNaN {
            Some(fp_nan(f, FpKind::SNaN, x, c))
        } else if b.kind == FpKind::SNaN {
            Some(fp_nan(f, FpKind::SNaN, y, c))
        } else if d.kind == FpKind::SNaN {
            Some(fp_nan(f, FpKind::SNaN, z, c))
        } else if a.kind == FpKind::QNaN {
            Some(fp_nan(f, FpKind::QNaN, x, c))
        } else if b.kind == FpKind::QNaN {
            Some(fp_nan(f, FpKind::QNaN, y, c))
        } else if d.kind == FpKind::QNaN {
            Some(fp_nan(f, FpKind::QNaN, z, c))
        } else {
            None
        }
    }

    #[inline]
    fn fp_invalid(f: usize, c: &mut Fpc) -> u64 {
        c.flags |= FPSR_IOC;
        fp_defnan(f)
    }

    fn add_exact(mut s1: u32, mut e1: i32, mut m1: u128, mut s2: u32, mut e2: i32, mut m2: u128) -> (u32, i32, u128) {
        if m1 == 0 {
            return (s2, e2, m2);
        }
        if m2 == 0 {
            return (s1, e1, m1);
        }
        let l1 = m1.leading_zeros() as i32 - 1;
        let l2 = m2.leading_zeros() as i32 - 1;
        if l1 > 0 {
            m1 <<= l1 as u32;
            e1 -= l1;
        }
        if l2 > 0 {
            m2 <<= l2 as u32;
            e2 -= l2;
        }
        if e1 < e2 || (e1 == e2 && m1 < m2) {
            core::mem::swap(&mut s1, &mut s2);
            core::mem::swap(&mut e1, &mut e2);
            core::mem::swap(&mut m1, &mut m2);
        }
        let d = e1 - e2;
        if d >= 127 {
            m2 = 1;
        } else if d > 0 {
            let lost = m2 & ((1u128 << d as u32) - 1);
            m2 >>= d as u32;
            if lost != 0 {
                m2 |= 1;
            }
        }
        let rm = if s1 == s2 { m1 + m2 } else { m1 - m2 };
        (s1, e1, rm)
    }

    fn fp_addsub(f: usize, x: u64, y: u64, sub: bool, c: &mut Fpc) -> u64 {
        let a = fp_unpack(f, x, c);
        let mut b = fp_unpack(f, y, c);
        if let Some(r) = fp_nans2(f, &a, &b, x, y, c) {
            return r;
        }
        if sub {
            b.sign ^= 1;
        }
        if a.kind == FpKind::Inf && b.kind == FpKind::Inf && a.sign != b.sign {
            return fp_invalid(f, c);
        }
        if a.kind == FpKind::Inf {
            return fp_inf(f, a.sign);
        }
        if b.kind == FpKind::Inf {
            return fp_inf(f, b.sign);
        }
        if a.kind == FpKind::Zero && b.kind == FpKind::Zero && a.sign == b.sign {
            return fp_zero(f, a.sign);
        }
        let (rs, re, rm) = add_exact(a.sign, a.exp, u128::from(a.mant), b.sign, b.exp, u128::from(b.mant));
        if rm == 0 {
            return fp_zero(f, u32::from(fp_rmode(c) == RMode::M));
        }
        let mode = fp_rmode(c);
        fp_round(f, c, rs, re, rm, mode)
    }

    fn fp_mul(f: usize, x: u64, y: u64, c: &mut Fpc) -> u64 {
        let a = fp_unpack(f, x, c);
        let b = fp_unpack(f, y, c);
        if let Some(r) = fp_nans2(f, &a, &b, x, y, c) {
            return r;
        }
        let s = a.sign ^ b.sign;
        if (a.kind == FpKind::Inf && b.kind == FpKind::Zero) || (a.kind == FpKind::Zero && b.kind == FpKind::Inf) {
            return fp_invalid(f, c);
        }
        if a.kind == FpKind::Inf || b.kind == FpKind::Inf {
            return fp_inf(f, s);
        }
        if a.kind == FpKind::Zero || b.kind == FpKind::Zero {
            return fp_zero(f, s);
        }
        let mode = fp_rmode(c);
        fp_round(f, c, s, a.exp + b.exp, u128::from(a.mant) * u128::from(b.mant), mode)
    }

    fn fp_muladd(f: usize, d: u64, n: u64, m: u64, c: &mut Fpc) -> u64 {
        let a = fp_unpack(f, d, c);
        let x = fp_unpack(f, n, c);
        let y = fp_unpack(f, m, c);
        let infzero =
            (x.kind == FpKind::Inf && y.kind == FpKind::Zero) || (x.kind == FpKind::Zero && y.kind == FpKind::Inf);
        let nan_res = fp_nans3(f, &a, &x, &y, d, n, m, c);
        if a.kind == FpKind::QNaN && infzero {
            return fp_invalid(f, c);
        }
        if let Some(r) = nan_res {
            return r;
        }
        let sp = x.sign ^ y.sign;
        let infp = x.kind == FpKind::Inf || y.kind == FpKind::Inf;
        let zerop = x.kind == FpKind::Zero || y.kind == FpKind::Zero;
        if infzero || (a.kind == FpKind::Inf && infp && a.sign != sp) {
            return fp_invalid(f, c);
        }
        if a.kind == FpKind::Inf {
            return fp_inf(f, a.sign);
        }
        if infp {
            return fp_inf(f, sp);
        }
        if a.kind == FpKind::Zero && zerop && a.sign == sp {
            return fp_zero(f, a.sign);
        }
        let prod = if zerop { 0u128 } else { u128::from(x.mant) * u128::from(y.mant) };
        let (rs, re, rm) = add_exact(a.sign, a.exp, u128::from(a.mant), sp, x.exp + y.exp, prod);
        if rm == 0 {
            return fp_zero(f, u32::from(fp_rmode(c) == RMode::M));
        }
        let mode = fp_rmode(c);
        fp_round(f, c, rs, re, rm, mode)
    }

    fn fp_div(f: usize, x: u64, y: u64, c: &mut Fpc) -> u64 {
        let a = fp_unpack(f, x, c);
        let b = fp_unpack(f, y, c);
        if let Some(r) = fp_nans2(f, &a, &b, x, y, c) {
            return r;
        }
        let s = a.sign ^ b.sign;
        if (a.kind == FpKind::Inf && b.kind == FpKind::Inf) || (a.kind == FpKind::Zero && b.kind == FpKind::Zero) {
            return fp_invalid(f, c);
        }
        if a.kind == FpKind::Inf || b.kind == FpKind::Zero {
            if a.kind != FpKind::Inf {
                c.flags |= FPSR_DZC;
            }
            return fp_inf(f, s);
        }
        if a.kind == FpKind::Zero || b.kind == FpKind::Inf {
            return fp_zero(f, s);
        }
        let sa = a.mant.leading_zeros() as i32;
        let sb = b.mant.leading_zeros() as i32;
        let mut rem = u128::from(a.mant << sa as u32);
        let den = u128::from(b.mant << sb as u32);
        let mut q = 0u64;
        for _ in 0..64 {
            q <<= 1;
            if rem >= den {
                rem -= den;
                q |= 1;
            }
            rem <<= 1;
        }
        let mode = fp_rmode(c);
        fp_round(f, c, s, a.exp - sa - b.exp + sb - 64, (u128::from(q) << 1) | u128::from(rem != 0), mode)
    }

    fn fp_sqrt(f: usize, x: u64, c: &mut Fpc) -> u64 {
        let a = fp_unpack(f, x, c);
        if a.kind >= FpKind::QNaN {
            return fp_nan(f, a.kind, x, c);
        }
        if a.kind == FpKind::Zero {
            return fp_zero(f, a.sign);
        }
        if a.sign != 0 {
            return fp_invalid(f, c);
        }
        if a.kind == FpKind::Inf {
            return fp_inf(f, 0);
        }
        let mut big_m = u128::from(a.mant);
        let mut e = a.exp;
        let l = big_m.leading_zeros() as i32 - 2;
        big_m <<= l as u32;
        e -= l;
        if (e & 1) != 0 {
            big_m >>= 1;
            e += 1;
        }
        let mut root = 0u128;
        let mut bit_pos = 1u128 << 124;
        while bit_pos > big_m {
            bit_pos >>= 2;
        }
        while bit_pos != 0 {
            if big_m >= root + bit_pos {
                big_m -= root + bit_pos;
                root = (root >> 1) + bit_pos;
            } else {
                root >>= 1;
            }
            bit_pos >>= 2;
        }
        let mode = fp_rmode(c);
        fp_round(f, c, 0, e / 2 - 1, (root << 1) | u128::from(big_m != 0), mode)
    }

    fn fp_convert(src: usize, dst: usize, x: u64, c: &mut Fpc) -> u64 {
        // Arm ARM FPConvert: half-precision conversions ignore FPCR.FZ / FPCR.FZ16.
        let mut conv = Fpc { fpcr: c.fpcr & !(FPCR_FZ | FPCR_FZ16), flags: 0 };
        let a = fp_unpack(src, x, &mut conv);
        let res = if a.kind >= FpKind::QNaN {
            if a.kind == FpKind::SNaN {
                conv.flags |= FPSR_IOC;
            }
            if (conv.fpcr & FPCR_DN) != 0 {
                fp_defnan(dst)
            } else {
                let src_f = FMTS[src].f;
                let dst_f = FMTS[dst].f;
                let frac = x & ((1u64 << src_f) - 1);
                let shifted = if dst_f >= src_f { frac << (dst_f - src_f) } else { frac >> (src_f - dst_f) };
                fp_zero(dst, a.sign) | fp_expmask(dst) | fp_qbit(dst) | shifted
            }
        } else if a.kind == FpKind::Inf {
            fp_inf(dst, a.sign)
        } else if a.kind == FpKind::Zero {
            fp_zero(dst, a.sign)
        } else {
            let rm = fp_rmode(&conv);
            fp_round(dst, &mut conv, a.sign, a.exp, u128::from(a.mant), rm)
        };
        c.flags |= conv.flags;
        res
    }

    fn fp_cmpval(a: &Fpv, b: &Fpv) -> i32 {
        let za = a.kind == FpKind::Zero;
        let zb = b.kind == FpKind::Zero;
        if za && zb {
            return 0;
        }
        if a.kind == FpKind::Inf && b.kind == FpKind::Inf && a.sign == b.sign {
            return 0;
        }
        if za {
            return if b.sign != 0 { 1 } else { -1 };
        }
        if zb {
            return if a.sign != 0 { -1 } else { 1 };
        }
        if a.sign != b.sign {
            return if a.sign != 0 { -1 } else { 1 };
        }
        let r = if a.kind == FpKind::Inf {
            1
        } else if b.kind == FpKind::Inf {
            -1
        } else {
            let la = a.mant.leading_zeros() as i32;
            let lb = b.mant.leading_zeros() as i32;
            let ea = a.exp - la;
            let eb = b.exp - lb;
            let ma = a.mant << la as u32;
            let mb = b.mant << lb as u32;
            if ea != eb {
                if ea > eb {
                    1
                } else {
                    -1
                }
            } else {
                match ma.cmp(&mb) {
                    core::cmp::Ordering::Equal => 0,
                    core::cmp::Ordering::Greater => 1,
                    core::cmp::Ordering::Less => -1,
                }
            }
        };
        if a.sign != 0 {
            -r
        } else {
            r
        }
    }

    fn fp_compare(f: usize, x: u64, y: u64, signal: bool, c: &mut Fpc) -> u32 {
        let a = fp_unpack(f, x, c);
        let b = fp_unpack(f, y, c);
        if a.kind >= FpKind::QNaN || b.kind >= FpKind::QNaN {
            if a.kind == FpKind::SNaN || b.kind == FpKind::SNaN || signal {
                c.flags |= FPSR_IOC;
            }
            return 0x3;
        }
        let r = fp_cmpval(&a, &b);
        if r == 0 {
            0x6
        } else if r < 0 {
            0x8
        } else {
            0x2
        }
    }

    fn fp_maxmin(f: usize, x: u64, y: u64, ismax: bool, c: &mut Fpc) -> u64 {
        let a = fp_unpack(f, x, c);
        let b = fp_unpack(f, y, c);
        if let Some(r) = fp_nans2(f, &a, &b, x, y, c) {
            return r;
        }
        let cmp = fp_cmpval(&a, &b);
        let first = if ismax { cmp > 0 } else { cmp < 0 };
        let (w, raw) = if first { (&a, x) } else { (&b, y) };
        if w.kind == FpKind::Inf {
            return fp_inf(f, w.sign);
        }
        if w.kind == FpKind::Zero {
            return fp_zero(f, if ismax { a.sign & b.sign } else { a.sign | b.sign });
        }
        raw
    }

    fn fp_maxminnum(f: usize, mut x: u64, mut y: u64, ismax: bool, c: &mut Fpc) -> u64 {
        let a = fp_unpack(f, x, c);
        let b = fp_unpack(f, y, c);
        if a.kind == FpKind::QNaN && b.kind != FpKind::QNaN {
            x = fp_inf(f, u32::from(ismax));
        } else if a.kind != FpKind::QNaN && b.kind == FpKind::QNaN {
            y = fp_inf(f, u32::from(ismax));
        }
        fp_maxmin(f, x, y, ismax, c)
    }

    fn round_mag(s: u32, exp: i32, mant: u64, rm: RMode) -> (u128, bool) {
        if exp >= 0 {
            let im = if exp >= 72 { 1u128 << 125 } else { u128::from(mant) << exp as u32 };
            return (im, false);
        }
        let sh = -exp;
        let (im, half, more) = if sh >= 65 {
            (0u128, false, true)
        } else if sh == 64 {
            (0u128, (mant >> 63) != 0, (mant << 1) != 0)
        } else {
            let rest = mant & ((1u64 << sh as u32) - 1);
            let h = 1u64 << (sh - 1) as u32;
            (u128::from(mant >> sh as u32), (rest & h) != 0, (rest & (h - 1)) != 0)
        };
        let inexact = half || more;
        let up = match rm {
            RMode::P => inexact && s == 0,
            RMode::M => inexact && s != 0,
            RMode::Z => false,
            RMode::A => half,
            RMode::N => half && (more || (im & 1) != 0),
        };
        (im + u128::from(up), inexact)
    }

    fn fp_roundint(f: usize, x: u64, rm: RMode, exact: bool, c: &mut Fpc) -> u64 {
        let a = fp_unpack(f, x, c);
        if a.kind >= FpKind::QNaN {
            return fp_nan(f, a.kind, x, c);
        }
        if a.kind == FpKind::Inf {
            return fp_inf(f, a.sign);
        }
        if a.kind == FpKind::Zero {
            return fp_zero(f, a.sign);
        }
        let (im, inexact) = round_mag(a.sign, a.exp, a.mant, rm);
        let r = if im == 0 { fp_zero(f, a.sign) } else { fp_round(f, c, a.sign, 0, im, RMode::Z) };
        if inexact && exact {
            c.flags |= FPSR_IXC;
        }
        r
    }

    fn fp_tofixed(f: usize, x: u64, fbits: i32, uns: bool, rm: RMode, m_bits: u32, c: &mut Fpc) -> u64 {
        let a = fp_unpack(f, x, c);
        let maxs = (1u64 << (m_bits - 1)) - 1;
        let mask = if m_bits == 64 { u64::MAX } else { (1u64 << m_bits) - 1 };
        if a.kind >= FpKind::QNaN {
            c.flags |= FPSR_IOC;
            return 0;
        }
        if a.kind == FpKind::Inf {
            c.flags |= FPSR_IOC;
            if a.sign != 0 {
                return if uns { 0 } else { maxs + 1 };
            }
            return if uns { mask } else { maxs };
        }
        if a.kind == FpKind::Zero {
            return 0;
        }
        let (im, inexact) = round_mag(a.sign, a.exp + fbits, a.mant, rm);
        if a.sign != 0 {
            if im != 0 && (uns || im > u128::from(maxs) + 1) {
                c.flags |= FPSR_IOC;
                return if uns { 0 } else { maxs + 1 };
            }
        } else if im > u128::from(if uns { mask } else { maxs }) {
            c.flags |= FPSR_IOC;
            return if uns { mask } else { maxs };
        }
        if inexact {
            c.flags |= FPSR_IXC;
        }
        let res = if a.sign != 0 { 0u64.wrapping_sub(im as u64) } else { im as u64 };
        res & mask
    }

    fn fp_fromfixed(f: usize, mut v: u64, m_bits: u32, fbits: i32, uns: bool, c: &mut Fpc) -> u64 {
        let mut s = 0u32;
        if m_bits < 64 {
            v &= (1u64 << m_bits) - 1;
        }
        if !uns && ((v >> (m_bits - 1)) & 1) != 0 {
            s = 1;
            v = if m_bits == 64 { 0u64.wrapping_sub(v) } else { (1u64 << m_bits).wrapping_sub(v) };
        }
        if v == 0 {
            return 0;
        }
        let mode = fp_rmode(c);
        fp_round(f, c, s, -fbits, u128::from(v), mode)
    }

    #[inline]
    const fn vfpimm16(imm8: u32) -> u64 {
        let s = ((imm8 >> 7) & 1) as u64;
        let b = ((imm8 >> 6) & 1) as u64;
        let cd = ((imm8 >> 4) & 3) as u64;
        let efgh = (imm8 & 15) as u64;
        (s << 15) | ((b ^ 1) << 14) | (b << 13) | (b << 12) | (cd << 10) | (efgh << 6)
    }

    #[inline]
    fn cond_holds(pstate: u64, cond: u32) -> bool {
        let n = (pstate >> 31) & 1 != 0;
        let z = (pstate >> 30) & 1 != 0;
        let cf = (pstate >> 29) & 1 != 0;
        let v = (pstate >> 28) & 1 != 0;
        let base = match cond >> 1 {
            0 => z,
            1 => cf,
            2 => n,
            3 => v,
            4 => cf && !z,
            5 => n == v,
            6 => n == v && !z,
            _ => true,
        };
        if (cond & 1) != 0 && cond != 15 {
            !base
        } else {
            base
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Kind {
        S1(u32),
        CvtToH(usize),
        Cmp,
        Imm,
        Ccmp,
        S2(u32),
        Csel,
        Fma,
        F2i,
        I2f,
        FmovToGen,
        FmovFromGen,
        F2x,
        X2f,
    }

    fn decode(i: u32) -> Option<Kind> {
        // Scalar FP data-processing (1 source), ftype == 11 (H): FMOV/FABS/FNEG/FSQRT/FCVT to S|D/FRINT*.
        if (i & 0xffe0_7c00) == 0x1ee0_4000 {
            let opc = bits(i, 20, 15);
            if opc <= 5 || ((8..=15).contains(&opc) && opc != 13) {
                return Some(Kind::S1(opc));
            }
            return None;
        }
        // FCVT Hd, Sn (ftype=00, opc=7) and FCVT Hd, Dn (ftype=01, opc=7).
        if (i & 0xffff_fc00) == 0x1e23_c000 {
            return Some(Kind::CvtToH(F32));
        }
        if (i & 0xffff_fc00) == 0x1e63_c000 {
            return Some(Kind::CvtToH(F64));
        }
        // Scalar FP compare (FCMP/FCMPE reg & #0.0).
        if (i & 0xffe0_fc07) == 0x1ee0_2000 {
            if bit(i, 3) != 0 && bits(i, 20, 16) != 0 {
                return None;
            }
            return Some(Kind::Cmp);
        }
        // Scalar FP immediate (FMOV Hd, #imm8).
        if (i & 0xffe0_1fe0) == 0x1ee0_1000 {
            return Some(Kind::Imm);
        }
        // Scalar FP conditional compare (FCCMP/FCCMPE).
        if (i & 0xffe0_0c00) == 0x1ee0_0400 {
            return Some(Kind::Ccmp);
        }
        // Scalar FP data-processing (2 source): FMUL/FDIV/FADD/FSUB/FMAX/FMIN/FMAXNM/FMINNM/FNMUL.
        if (i & 0xffe0_0c00) == 0x1ee0_0800 {
            let op = bits(i, 15, 12);
            return (op <= 8).then_some(Kind::S2(op));
        }
        // Scalar FP conditional select (FCSEL).
        if (i & 0xffe0_0c00) == 0x1ee0_0c00 {
            return Some(Kind::Csel);
        }
        // Scalar FP data-processing (3 source): FMADD/FMSUB/FNMADD/FNMSUB.
        if (i & 0xffc0_0000) == 0x1fc0_0000 {
            return Some(Kind::Fma);
        }
        // Scalar FP <-> integer conversions and GP <-> H moves.
        if (i & 0x7fe0_fc00) == 0x1ee0_0000 {
            let rmode = bits(i, 20, 19);
            let opc = bits(i, 18, 16);
            if opc <= 1 {
                return Some(Kind::F2i);
            }
            if rmode == 0 {
                return match opc {
                    2 | 3 => Some(Kind::I2f),
                    4 | 5 => Some(Kind::F2i),
                    6 => Some(Kind::FmovToGen),
                    7 => Some(Kind::FmovFromGen),
                    _ => None,
                };
            }
            return None;
        }
        // Scalar FP <-> fixed-point conversions.
        if (i & 0x7fe0_0000) == 0x1ec0_0000 {
            let rmode = bits(i, 20, 19);
            let opc = bits(i, 18, 16);
            let scale = bits(i, 15, 10);
            if bit(i, 31) == 0 && scale < 32 {
                return None;
            }
            if rmode == 0 && (opc == 2 || opc == 3) {
                return Some(Kind::X2f);
            }
            if rmode == 3 && (opc == 0 || opc == 1) {
                return Some(Kind::F2x);
            }
            return None;
        }
        None
    }

    pub(super) fn emulate(m: &mut mcontext_t, insn: u32) -> bool {
        let Some(kind) = decode(insn) else {
            return false;
        };
        let fp = fp_context(m);
        if fp.is_null() {
            return false;
        }
        // SAFETY: `fp_context` validated the record inside `m.__reserved`.
        let fp = unsafe { &mut *fp };
        let rd = bits(insn, 4, 0) as usize;
        let rn = bits(insn, 9, 5) as usize;
        let rm = bits(insn, 20, 16) as usize;
        let mut fc = Fpc { fpcr: fp.fpcr, flags: 0 };
        let a0 = (fp.vregs[rn] as u64) & 0xffff;
        let b0 = (fp.vregs[rm] as u64) & 0xffff;
        let xget = |m: &mcontext_t, r: usize| if r == 31 { 0 } else { m.regs[r] };
        let xset = |m: &mut mcontext_t, r: usize, v: u64| {
            if r != 31 {
                m.regs[r] = v;
            }
        };

        match kind {
            Kind::S1(opc) => {
                let res = match opc {
                    0 => a0,
                    1 => fp_abs(F16, a0),
                    2 => fp_neg(F16, a0),
                    3 => fp_sqrt(F16, a0, &mut fc),
                    4 => fp_convert(F16, F32, a0, &mut fc),
                    5 => fp_convert(F16, F64, a0, &mut fc),
                    8 => fp_roundint(F16, a0, RMode::N, false, &mut fc),
                    9 => fp_roundint(F16, a0, RMode::P, false, &mut fc),
                    10 => fp_roundint(F16, a0, RMode::M, false, &mut fc),
                    11 => fp_roundint(F16, a0, RMode::Z, false, &mut fc),
                    12 => fp_roundint(F16, a0, RMode::A, false, &mut fc),
                    14 => {
                        let rm = fp_rmode(&fc);
                        fp_roundint(F16, a0, rm, true, &mut fc)
                    }
                    _ => {
                        let rm = fp_rmode(&fc);
                        fp_roundint(F16, a0, rm, false, &mut fc)
                    }
                };
                fp.vregs[rd] = u128::from(res);
            }
            Kind::CvtToH(src) => {
                let raw = fp.vregs[rn] as u64;
                let src_bits = if src == F32 { raw & 0xffff_ffff } else { raw };
                fp.vregs[rd] = u128::from(fp_convert(src, F16, src_bits, &mut fc));
            }
            Kind::Cmp => {
                let opc = bits(insn, 4, 3);
                let flags = fp_compare(F16, a0, if (opc & 1) != 0 { 0 } else { b0 }, (opc & 2) != 0, &mut fc);
                m.pstate = (m.pstate & !(0xfu64 << 28)) | (u64::from(flags) << 28);
            }
            Kind::Imm => {
                fp.vregs[rd] = u128::from(vfpimm16(bits(insn, 20, 13)));
            }
            Kind::Ccmp => {
                let flags = if cond_holds(m.pstate, bits(insn, 15, 12)) {
                    fp_compare(F16, a0, b0, bit(insn, 4) != 0, &mut fc)
                } else {
                    bits(insn, 3, 0)
                };
                m.pstate = (m.pstate & !(0xfu64 << 28)) | (u64::from(flags) << 28);
            }
            Kind::S2(op) => {
                let x = match op {
                    0 => fp_mul(F16, a0, b0, &mut fc),
                    1 => fp_div(F16, a0, b0, &mut fc),
                    2 => fp_addsub(F16, a0, b0, false, &mut fc),
                    3 => fp_addsub(F16, a0, b0, true, &mut fc),
                    4 => fp_maxmin(F16, a0, b0, true, &mut fc),
                    5 => fp_maxmin(F16, a0, b0, false, &mut fc),
                    6 => fp_maxminnum(F16, a0, b0, true, &mut fc),
                    7 => fp_maxminnum(F16, a0, b0, false, &mut fc),
                    _ => fp_neg(F16, fp_mul(F16, a0, b0, &mut fc)),
                };
                fp.vregs[rd] = u128::from(x);
            }
            Kind::Csel => {
                let val = if cond_holds(m.pstate, bits(insn, 15, 12)) { a0 } else { b0 };
                fp.vregs[rd] = u128::from(val);
            }
            Kind::Fma => {
                let mut ra = (fp.vregs[bits(insn, 14, 10) as usize] as u64) & 0xffff;
                let mut x = a0;
                let o1 = bit(insn, 21);
                let o0 = bit(insn, 15);
                if o1 != 0 {
                    ra = fp_neg(F16, ra);
                }
                if o1 != o0 {
                    x = fp_neg(F16, x);
                }
                fp.vregs[rd] = u128::from(fp_muladd(F16, ra, x, b0, &mut fc));
            }
            Kind::F2i => {
                let rmode = bits(insn, 20, 19);
                let opc = bits(insn, 18, 16);
                let m_bits = if bit(insn, 31) != 0 { 64 } else { 32 };
                let uns = (opc & 1) != 0;
                let rmd = if opc >= 4 {
                    RMode::A
                } else {
                    match rmode {
                        0 => RMode::N,
                        1 => RMode::P,
                        2 => RMode::M,
                        _ => RMode::Z,
                    }
                };
                xset(m, rd, fp_tofixed(F16, a0, 0, uns, rmd, m_bits, &mut fc));
            }
            Kind::I2f => {
                let m_bits = if bit(insn, 31) != 0 { 64 } else { 32 };
                let v = xget(m, rn);
                fp.vregs[rd] = u128::from(fp_fromfixed(F16, v, m_bits, 0, bits(insn, 18, 16) == 3, &mut fc));
            }
            Kind::FmovToGen => xset(m, rd, a0),
            Kind::FmovFromGen => fp.vregs[rd] = u128::from(xget(m, rn) & 0xffff),
            Kind::F2x => {
                let m_bits = if bit(insn, 31) != 0 { 64 } else { 32 };
                let fbits = 64 - bits(insn, 15, 10) as i32;
                xset(m, rd, fp_tofixed(F16, a0, fbits, bits(insn, 18, 16) == 1, RMode::Z, m_bits, &mut fc));
            }
            Kind::X2f => {
                let m_bits = if bit(insn, 31) != 0 { 64 } else { 32 };
                let fbits = 64 - bits(insn, 15, 10) as i32;
                let v = xget(m, rn);
                fp.vregs[rd] = u128::from(fp_fromfixed(F16, v, m_bits, fbits, bits(insn, 18, 16) == 3, &mut fc));
            }
        }
        fp.fpsr |= fc.flags;
        m.pc += 4;
        true
    }
}

pub fn init() {
    // SAFETY: getauxval has no precondition.
    let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) } as u64;
    g_jscvt.store(hwcap & HWCAP_JSCVT == 0, Ordering::Relaxed);
    g_address_pac.store(hwcap & HWCAP_PACA == 0, Ordering::Relaxed);
    g_generic_pac.store(hwcap & HWCAP_PACG == 0, Ordering::Relaxed);
    g_rcpc.store(hwcap & HWCAP_LRCPC == 0, Ordering::Relaxed);
    g_sha3.store(hwcap & HWCAP_SHA3 == 0, Ordering::Relaxed);
    g_lse.store(hwcap & HWCAP_ATOMICS == 0, Ordering::Relaxed);
    g_ilrcpc.store(hwcap & HWCAP_ILRCPC == 0, Ordering::Relaxed);
    g_misc_v8
        .store(hwcap & (HWCAP_DIT | HWCAP_SB | HWCAP_DCPOP) != (HWCAP_DIT | HWCAP_SB | HWCAP_DCPOP), Ordering::Relaxed);
    g_fphp.store(hwcap & HWCAP_FPHP == 0, Ordering::Relaxed);
    let simd = HWCAP_ASIMDHP | HWCAP_ASIMDFHM | HWCAP_ASIMDRDM | HWCAP_ASIMDDP | HWCAP_FCMA;
    g_simd_fallback.store(hwcap & simd != simd, Ordering::Relaxed);
    let (jscvt_, address_pac_, generic_pac_, rcpc_, sha3_, lse_, ilrcpc_, misc_v8_, fphp_) = flags();
    // (also where the processor has PACGA: the shared cache's may be ours all the same, see pacga.rs)
    let mut key = [0u64; 2];
    // SAFETY: fills key.
    let n = unsafe { libc::getrandom(key.as_mut_ptr().cast(), size_of::<[u64; 2]>(), 0) };
    if n != size_of::<[u64; 2]>() as isize {
        fatal!("cannot initialize software PACGA key");
    }
    g_generic_key[0].store(key[0], Ordering::Relaxed);
    g_generic_key[1].store(key[1], Ordering::Relaxed);
    if jscvt_
        || address_pac_
        || generic_pac_
        || rcpc_
        || sha3_
        || lse_
        || ilrcpc_
        || misc_v8_
        || fphp_
        || hwcap & simd != simd
    {
        logf!(
            "ikernel: isa_compat: software ARM64 instructions:%s%s%s%s%s%s%s%s%s%s; plain_forms on demand",
            if jscvt_ { c" JSCVT" } else { c"" }.as_ptr(),
            if address_pac_ { c" address PAuth" } else { c"" }.as_ptr(),
            if generic_pac_ { c" PACGA" } else { c"" }.as_ptr(),
            if rcpc_ { c" RCpc" } else { c"" }.as_ptr(),
            if sha3_ { c" SHA3" } else { c"" }.as_ptr(),
            if lse_ { c" LSE" } else { c"" }.as_ptr(),
            if ilrcpc_ { c" RCpc2" } else { c"" }.as_ptr(),
            if misc_v8_ { c" DIT/SB/CVAP" } else { c"" }.as_ptr(),
            if fphp_ { c" FPHP" } else { c"" }.as_ptr(),
            if hwcap & simd != simd { c" SIMD" } else { c"" }.as_ptr()
        );
    }
}

fn flags() -> (bool, bool, bool, bool, bool, bool, bool, bool, bool) {
    (
        g_jscvt.load(Ordering::Relaxed),
        g_address_pac.load(Ordering::Relaxed),
        g_generic_pac.load(Ordering::Relaxed),
        g_rcpc.load(Ordering::Relaxed),
        g_sha3.load(Ordering::Relaxed),
        g_lse.load(Ordering::Relaxed),
        g_ilrcpc.load(Ordering::Relaxed),
        g_misc_v8.load(Ordering::Relaxed),
        g_fphp.load(Ordering::Relaxed),
    )
}

// The host lets a guest read these counters only where its kernel enables them at EL0 (CNTKCTL_EL1), and Android
// leaves the physical counter off: a guest that times its frames reads CNTPCT_EL0 and takes SIGILL. Both counters
// count the same ticks at the same rate, so the physical one answers with the virtual one's reading, and CNTFRQ_EL0
// with the host's rate.
#[cfg(target_arch = "aarch64")]
fn host_counter() -> u64 {
    let v: u64;
    // SAFETY: reads a register EL0 may read.
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack)) };
    v
}

#[cfg(target_arch = "aarch64")]
fn host_frequency() -> u64 {
    let f: u64;
    // SAFETY: as host_counter.
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    f
}

// Host unit tests (x86_64) only.
#[cfg(not(target_arch = "aarch64"))]
fn host_counter() -> u64 {
    0
}

#[cfg(not(target_arch = "aarch64"))]
fn host_frequency() -> u64 {
    0
}

#[path = "../../xnuhost/src/arm64_emu_a13.rs"]
mod registers;

/// Translate iDroid's Linux signal frame to the shared register-only emulator.
/// Memory access and PC validation remain entirely in the native runtime.
fn emulate_simd(m: &mut mcontext_t, insn: u32) -> bool {
    let fp = fp_context(m);
    if fp.is_null() {
        return false;
    }
    // SAFETY: fp_context verified the FPSIMD record in this thread's signal frame.
    let fp = unsafe { &mut *fp };
    let mut state = xnuhost_abi::XhUserState {
        x: m.regs,
        sp: m.sp,
        pc: m.pc,
        pstate: m.pstate,
        tsd: 0,
        fpsr: fp.fpsr,
        fpcr: fp.fpcr,
        v: fp.vregs.map(|v| xnuhost_abi::XhVreg { lo: v as u64, hi: (v >> 64) as u64 }),
    };
    if registers::emulate_registers(&mut state, insn).is_none() {
        return false;
    }
    let rd = (insn & 31) as usize;
    if rd < 31 {
        m.regs[rd] = state.x[rd];
    }
    fp.vregs[rd] = (state.v[rd].hi as u128) << 64 | state.v[rd].lo as u128;
    fp.fpsr = state.fpsr;
    m.pstate = state.pstate;
    m.pc = state.pc;
    true
}

/// # Safety
/// `uc` is the ucontext_t of a SIGILL on a guest instruction at uc_mcontext.pc.
pub unsafe fn emulate(uc: *mut ucontext_t) -> bool {
    // SAFETY: the caller's.
    let m = unsafe { &mut (*uc).uc_mcontext };
    // SAFETY: the faulting instruction is mapped (it was fetched).
    let insn = unsafe { (m.pc as *const u32).read_unaligned() };
    // Before the feature flags: a host that has all of JSCVT, PAuth and RCpc still traps these.
    let op = insn & 0xffffffe0;
    if op == 0xd53be020 {
        // mrs xN, CNTPCT_EL0: rewrite this Mach-O or shared-cache instruction to CNTVCT_EL0 once.
        g_cntpct.store(true, Ordering::Relaxed);
        let plain = 0xd53b_e040 | (insn & 31);
        if rewrite_page(m.pc) || crate::loader::patch_shared_plain(m.pc, insn, plain) {
            return true;
        }
    }
    if op == 0xd53be000 || // mrs xN, CNTFRQ_EL0
        op == 0xd53be020 || // mrs xN, CNTPCT_EL0
        op == 0xd53be040
    {
        // mrs xN, CNTVCT_EL0
        let rt = insn & 31;
        if rt != 31 {
            m.regs[rt as usize] = if op == 0xd53be000 { host_frequency() } else { host_counter() };
        }
        m.pc += 4;
        return true;
    }
    // PACGA where fwprep found the host's cores to disagree on it (or out-of-range eager site):
    // UDF #(1<<15 | m<<10 | n<<5 | d), in the shared cache alone.
    if pacga::is_udf(insn) && (vm::kSharedRegionBase..vm::kNestingStart).contains(&m.pc) {
        let site = m.pc;
        generic_pac(m, (insn >> 10) & 31, (insn >> 5) & 31, insn & 31);
        if pacga_stubs() {
            crate::loader::patch_pacga(site, insn);
        }
        return true;
    }
    // Another thread may have rewritten a PACGA, SoftPacga UDF, LSE atomic, or RCpc2 site to its stub.
    if needs_stub_pools() && crate::loader::is_pacga_branch(m.pc, insn) {
        return true;
    }
    let (jscvt_, address_pac_, generic_pac_, rcpc_, sha3_, lse_, ilrcpc_, misc_v8_, fphp_) = flags();
    let simd = g_simd_fallback.load(Ordering::Relaxed);
    if !jscvt_
        && !address_pac_
        && !generic_pac_
        && !rcpc_
        && !sha3_
        && !lse_
        && !ilrcpc_
        && !misc_v8_
        && !fphp_
        && !simd
    {
        return rewritten_meanwhile(m.pc);
    }
    // Fast path (iDroid #1126): rewrite all plain-form instructions in this Mach-O page (or shared-cache word) once.
    let plain = plain_forms::plain_form(insn, lacks());
    if plain != 0 && (rewrite_page(m.pc) || crate::loader::patch_shared_plain(m.pc, insn, plain)) {
        return true;
    }
    if lse_ {
        let site = m.pc;
        if emulate_lse(m, insn) {
            crate::loader::patch_lse_or_ilrcpc(site, insn);
            return true;
        }
    }
    if fphp_ && fp16::emulate(m, insn) {
        return true;
    }
    if jscvt_ && (insn & 0xfffffc00) == 0x1e7e0000 {
        return jscvt(m, insn);
    }
    if sha3_ && (insn & 0xff000000) == 0xce000000 {
        return sha3(m, insn);
    }
    if generic_pac_ && pacga::is_pacga(insn) {
        let site = m.pc;
        generic_pac(m, (insn >> 16) & 31, (insn >> 5) & 31, insn & 31);
        if pacga_stubs() {
            crate::loader::patch_pacga(site, insn);
        }
        return true;
    }
    if rcpc_ && (insn & 0x3ffffc00) == 0x38bfc000 {
        return ldapr(m, insn);
    }
    if ilrcpc_ {
        let site = m.pc;
        if emulate_ilrcpc(m, insn) {
            crate::loader::patch_lse_or_ilrcpc(site, insn);
            return true;
        }
    }
    if misc_v8_ && emulate_misc_v8(m, insn) {
        return true;
    }
    if address_pac_ && address_pac(m, insn) {
        return true;
    }
    if simd && emulate_simd(m, insn) {
        return true;
    }
    rewritten_meanwhile(m.pc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn springboard_and_iconservices_half_vectors() {
        // SAFETY: zero register state with a properly headed FPSIMD record.
        let mut m: mcontext_t = unsafe { core::mem::zeroed() };
        let fp = m.__reserved.as_mut_ptr().cast::<fpsimd_context>();
        unsafe {
            (*fp).head.magic = FPSIMD_MAGIC;
            (*fp).head.size = size_of::<fpsimd_context>() as u32;
            (*fp).vregs[10] = 0x4000_3c00_bc00_4000;
            (*fp).vregs[0] = 0x3c00_3c00_0000_bc00;
            (*fp).vregs[1] = u128::MAX;
            (*fp).vregs[3] = 0x4000_3800_bc00_3c00;
            (*fp).vregs[12] = 0x4200_0000_0000_4000;
        }
        assert!(emulate_simd(&mut m, 0x2ec0_2541)); // fcmgt v1.4h, v10.4h, v0.4h
        assert_eq!(unsafe { (*fp).vregs[1] }, 0xffff_0000_0000_ffff);
        assert!(emulate_simd(&mut m, 0x0f33_9060)); // fmul v0.4h, v3.4h, v3.h[3]
        assert_eq!(unsafe { (*fp).vregs[0] }, 0x4400_3c00_c000_4000);
        assert!(emulate_simd(&mut m, 0x2eca_2580)); // fcmgt v0.4h, v12.4h, v10.4h
        assert_eq!(unsafe { (*fp).vregs[0] }, 0xffff_0000_ffff_0000);
        assert!(!emulate_simd(&mut m, 0xd503_201f));
        assert_eq!(m.pc, 12);
    }

    #[test]
    fn jscvt_preserves_exactness_and_wraps_to_32_bits() {
        assert_eq!(jscvt_result(0.0f64.to_bits(), 0), (0, 0, true));
        assert_eq!(jscvt_result((-0.0f64).to_bits(), 0), (0, 0, false));
        assert_eq!(jscvt_result((-1.5f64).to_bits(), 0), (u32::MAX, 1 << 4, false));
        assert_eq!(jscvt_result((-2_147_483_648.0f64).to_bits(), 0), (0x80000000, 0, true));
        assert_eq!(jscvt_result(4_294_967_297.0f64.to_bits(), 0), (1, 1, false));
    }

    #[test]
    fn jscvt_reports_fp_exceptions() {
        assert_eq!(jscvt_result(f64::NAN.to_bits(), 0), (0, 1, false));
        assert_eq!(jscvt_result(1, 0), (0, 1 << 4, false));
        assert_eq!(jscvt_result(1, 1 << 24), (0, 1 << 7, false));
    }

    #[test]
    fn software_pacga_takes_its_operands_from_the_frame() {
        // SAFETY: plain integers.
        let mut m: mcontext_t = unsafe { core::mem::zeroed() };
        (m.regs[1], m.sp, m.pc) = (0x1234, 0x7000, 0x1000);
        generic_pac(&mut m, 31, 1, 2);
        assert_eq!(m.regs[2], pacga::code(0x1234, 0x7000, [0, 0]), "Xm 31 is the stack pointer");
        generic_pac(&mut m, 1, 31, 3);
        assert_eq!(m.regs[3], pacga::code(0, 0x1234, [0, 0]), "Xn 31 is zero");
        let before = m.regs;
        generic_pac(&mut m, 1, 1, 31);
        assert_eq!((m.regs, m.pc), (before, 0x100c));
    }

    #[test]
    fn armv8_0_lse_atomics_and_misc_emulate_cleanly() {
        // SAFETY: plain integer test state.
        let mut m: mcontext_t = unsafe { core::mem::zeroed() };
        let mut cell: u64 = 10;
        let ptr = (&mut cell as *mut u64) as u64;
        m.regs[0] = ptr;
        m.regs[1] = 10; // cmp / arg
        m.regs[2] = 42; // new
        m.pc = 0x2000;

        // CASAL x1, x2, [x0] -> size=3, L=1, o0=1, Rs=1, Rn=0, Rt=2 => 0xc8e1_fc02
        assert!(emulate_lse(&mut m, 0xc8e1_fc02));
        assert_eq!(cell, 42);
        assert_eq!(m.regs[1], 10);
        assert_eq!(m.pc, 0x2004);

        // LDADDAL x1, x3, [x0] -> size=3, A=1, R=1, Rs=1(10), op=0, Rn=0, Rt=3 => 0xf8e1_0003
        assert!(emulate_lse(&mut m, 0xf8e1_0003));
        assert_eq!(cell, 52);
        assert_eq!(m.regs[3], 42);
        assert_eq!(m.pc, 0x2008);

        // SWPAL x2, x4, [x0] -> size=3, A=1, R=1, Rs=2(42), op=8, Rn=0, Rt=4 => 0xf8e2_8004
        assert!(emulate_lse(&mut m, 0xf8e2_8004));
        assert_eq!(cell, 42);
        assert_eq!(m.regs[4], 52);

        // CASPAL x6, x7, x8, x9, [x5] (128-bit)
        #[repr(C, align(16))]
        struct Pair(u64, u64);
        let mut pair = Pair(100, 200);
        m.regs[5] = (&mut pair as *mut Pair) as u64;
        m.regs[6] = 100;
        m.regs[7] = 200;
        m.regs[8] = 300;
        m.regs[9] = 400;
        // 0 sz=1 001000 0 L=1 1 Rs=6 o0=1 11111 Rn=5 Rt=8 => 0x4866_fca8
        assert!(emulate_lse(&mut m, 0x4866_fca8));
        assert_eq!((pair.0, pair.1), (300, 400));
        assert_eq!((m.regs[6], m.regs[7]), (100, 200));
        m.regs[30] = 300;
        assert!(emulate_lse(&mut m, 0x487e_fca8)); // x30,xzr mismatches the high word
        assert_eq!((pair.0, pair.1), (300, 400));
        m.regs[6] = 300;
        m.regs[7] = 400;
        assert!(emulate_lse(&mut m, 0x4866_fcbe)); // replacement is x30,xzr
        assert_eq!((pair.0, pair.1), (300, 0));

        // SB + MRS DIT
        m.regs[10] = 99;
        assert!(emulate_misc_v8(&mut m, 0xd503_30ff));
        assert!(emulate_misc_v8(&mut m, 0xd53b_42aa)); // mrs x10, DIT
        assert_eq!(m.regs[10], 0);
    }

    #[test]
    fn sha3_emulates_eor3_bcax_rax1_and_xar() {
        // SAFETY: zeroed mcontext with a valid fpsimd_context header in `__reserved`.
        let mut m: mcontext_t = unsafe { core::mem::zeroed() };
        let fp = m.__reserved.as_mut_ptr().cast::<fpsimd_context>();
        unsafe {
            (*fp).head.magic = FPSIMD_MAGIC;
            (*fp).head.size = size_of::<fpsimd_context>() as u32;
            (*fp).vregs[1] = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
            (*fp).vregs[2] = 0x1111_2222_3333_4444_5555_6666_7777_8888;
            (*fp).vregs[3] = 0xf0f0_f0f0_f0f0_f0f0_0f0f_0f0f_0f0f_0f0f;
        }
        m.pc = 0x4000;
        // EOR3 v0.16b, v1.16b, v2.16b, v3.16b -> 0xce02_0c20
        assert!(sha3(&mut m, 0xce02_0c20));
        unsafe {
            assert_eq!((*fp).vregs[0], (*fp).vregs[1] ^ (*fp).vregs[2] ^ (*fp).vregs[3]);
        }
        // BCAX v4.16b, v1.16b, v2.16b, v3.16b -> 0xce22_0c24
        assert!(sha3(&mut m, 0xce22_0c24));
        unsafe {
            assert_eq!((*fp).vregs[4], (*fp).vregs[1] ^ ((*fp).vregs[2] & !(*fp).vregs[3]));
        }
        // RAX1 v5.2d, v1.2d, v2.2d -> 0xce62_8c25
        assert!(sha3(&mut m, 0xce62_8c25));
        unsafe {
            let n = (*fp).vregs[1];
            let b = (*fp).vregs[2];
            let want = u128::from((n as u64) ^ (b as u64).rotate_left(1))
                | (u128::from(((n >> 64) as u64) ^ ((b >> 64) as u64).rotate_left(1)) << 64);
            assert_eq!((*fp).vregs[5], want);
        }
        // XAR v6.2d, v1.2d, v2.2d, #7 -> 0xce82_1c26
        assert!(sha3(&mut m, 0xce82_1c26));
        unsafe {
            let n = (*fp).vregs[1];
            let b = (*fp).vregs[2];
            let want = u128::from(((n as u64) ^ (b as u64)).rotate_right(7))
                | (u128::from((((n >> 64) as u64) ^ ((b >> 64) as u64)).rotate_right(7)) << 64);
            assert_eq!((*fp).vregs[6], want);
        }
        assert_eq!(m.pc, 0x4010);
    }

    fn fp16_test_frame() -> mcontext_t {
        // SAFETY: zeroed mcontext with a valid `fpsimd_context` record in `__reserved`.
        let mut m: mcontext_t = unsafe { core::mem::zeroed() };
        let fp = m.__reserved.as_mut_ptr().cast::<fpsimd_context>();
        unsafe {
            (*fp).head.magic = FPSIMD_MAGIC;
            (*fp).head.size = size_of::<fpsimd_context>() as u32;
        }
        m.pc = 0x8000;
        m
    }

    #[test]
    fn scalar_fp16_quartzcore_fmov_fcmp_and_gp_moves() {
        let mut m = fp16_test_frame();
        let nzcv = |m: &mcontext_t| (m.pstate >> 28) & 0xf;

        // Exact Mi A3 QuartzCore trapping instructions:
        // 1. `fmov h1, #1.0` = 0x1eee_1001 (must zero upper bits of V1)
        unsafe { (*(m.__reserved.as_mut_ptr().cast::<fpsimd_context>())).vregs[1] = u128::MAX };
        assert!(fp16::emulate(&mut m, 0x1eee_1001));
        assert_eq!(unsafe { (*(m.__reserved.as_ptr().cast::<fpsimd_context>())).vregs[1] }, 0x3c00);
        assert_eq!(m.pc, 0x8004);

        // Other FMOV #imm8 encodings
        let fmov_imm = |imm8: u32, rd: u32| 0x1ee0_1000 | (imm8 << 13) | rd;
        for (imm8, half) in
            [(0x00u32, 0x4000u128), (0x60, 0x3800), (0x80, 0xc000), (0x70, 0x3c00), (0x08, 0x4200), (0x7f, 0x3fc0)]
        {
            assert!(fp16::emulate(&mut m, fmov_imm(imm8, 2)));
            assert_eq!(unsafe { (*(m.__reserved.as_ptr().cast::<fpsimd_context>())).vregs[2] }, half, "imm8 {imm8:#x}");
        }

        // 2. `fcmp h0, h1` / `fcmpe` / `#0.0` (ordered, equal, -0.0, subnormal, QNaN, SNaN)
        let fcmp = |rn: u32, rm: u32| 0x1ee0_2000 | (rm << 16) | (rn << 5);
        unsafe {
            let f = &mut *(m.__reserved.as_mut_ptr().cast::<fpsimd_context>());
            f.vregs[0] = 0x3c00; // 1.0
            f.vregs[1] = 0x4000; // 2.0
            f.vregs[3] = 0x8000; // -0.0
            f.vregs[4] = 0x0001; // smallest subnormal
            f.vregs[5] = 0x7e00; // quiet NaN
            f.vregs[6] = 0x7d00; // signalling NaN
            f.fpsr = 0;
        }
        assert!(fp16::emulate(&mut m, fcmp(0, 1)));
        assert_eq!(nzcv(&m), 0b1000); // less
        assert!(fp16::emulate(&mut m, fcmp(1, 0)));
        assert_eq!(nzcv(&m), 0b0010); // greater
        unsafe { (*(m.__reserved.as_mut_ptr().cast::<fpsimd_context>())).vregs[1] = 0x3c00 };
        assert!(fp16::emulate(&mut m, fcmp(0, 1)));
        assert_eq!(nzcv(&m), 0b0110); // equal
        assert!(fp16::emulate(&mut m, fcmp(3, 0) | 0x8)); // -0.0 vs #0.0 -> equal
        assert_eq!(nzcv(&m), 0b0110);
        assert!(fp16::emulate(&mut m, fcmp(4, 0) | 0x8)); // subnormal vs #0.0 -> greater
        assert_eq!(nzcv(&m), 0b0010);
        assert!(fp16::emulate(&mut m, fcmp(5, 0))); // QNaN with fcmp: unordered, no IOC
        assert_eq!((nzcv(&m), unsafe { (*(m.__reserved.as_ptr().cast::<fpsimd_context>())).fpsr } & 1), (0b0011, 0));
        assert!(fp16::emulate(&mut m, fcmp(5, 0) | 0x10)); // QNaN with fcmpe: sets IOC
        assert_eq!((nzcv(&m), unsafe { (*(m.__reserved.as_ptr().cast::<fpsimd_context>())).fpsr } & 1), (0b0011, 1));
        unsafe { (*(m.__reserved.as_mut_ptr().cast::<fpsimd_context>())).fpsr = 0 };
        assert!(fp16::emulate(&mut m, fcmp(6, 0))); // SNaN: sets IOC even for fcmp
        assert_eq!(unsafe { (*(m.__reserved.as_ptr().cast::<fpsimd_context>())).fpsr } & 1, 1);

        // 3. `fccmp` / `fccmpe`
        m.pstate = 0b0110 << 28; // Z=1 (EQ holds)
                                 // fccmp h0, h4, #0x5, eq (cond=0, nzcv=5): EQ holds -> compares 1.0 vs subnormal -> GT (0b0010)
        assert!(fp16::emulate(&mut m, 0x1ee0_0400 | (4 << 16) | (0 << 12) | (0 << 5) | 0x5));
        assert_eq!(nzcv(&m), 0b0010);
        // fccmp h0, h4, #0x5, eq (Z=0 now): EQ false -> loads nzcv=0x5
        assert!(fp16::emulate(&mut m, 0x1ee0_0400 | (4 << 16) | (0 << 12) | (0 << 5) | 0x5));
        assert_eq!(nzcv(&m), 0x5);

        // 4. `fmov w8, h9` = 0x1ee6_0128 and `fmov h4, w3` = 0x1ee7_0064
        unsafe { (*(m.__reserved.as_mut_ptr().cast::<fpsimd_context>())).vregs[9] = 0x3c00 };
        m.regs[8] = u64::MAX;
        assert!(fp16::emulate(&mut m, 0x1ee6_0128));
        assert_eq!(m.regs[8], 0x3c00);
        m.regs[3] = 0x1234_c000;
        assert!(fp16::emulate(&mut m, 0x1ee7_0064));
        assert_eq!(unsafe { (*(m.__reserved.as_ptr().cast::<fpsimd_context>())).vregs[4] }, 0xc000);
    }

    #[test]
    fn scalar_fp16_arith_fma_fcsel_frint_and_conversions() {
        let mut m = fp16_test_frame();
        let set_v = |m: &mut mcontext_t, idx: usize, v: u128| unsafe {
            (*(m.__reserved.as_mut_ptr().cast::<fpsimd_context>())).vregs[idx] = v;
        };
        let get_v =
            |m: &mcontext_t, idx: usize| unsafe { (*(m.__reserved.as_ptr().cast::<fpsimd_context>())).vregs[idx] };

        // 2-source: fmul, fdiv, fadd, fsub, fmax, fmin, fmaxnm, fminnm, fnmul
        let two = |op: u32, rn: u32, rm: u32| 0x1ee0_0800 | (rm << 16) | (op << 12) | (rn << 5) | 7;
        set_v(&mut m, 0, 0x3c00); // 1.0
        set_v(&mut m, 1, 0x4200); // 3.0
        for (op, want) in [
            (0u32, 0x4200u128), // fmul: 3.0
            (1, 0x3555),        // fdiv: 1/3
            (2, 0x4400),        // fadd: 4.0
            (3, 0xc000),        // fsub: -2.0
            (4, 0x4200),        // fmax: 3.0
            (5, 0x3c00),        // fmin: 1.0
            (6, 0x4200),        // fmaxnm: 3.0
            (7, 0x3c00),        // fminnm: 1.0
            (8, 0xc200),        // fnmul: -3.0
        ] {
            assert!(fp16::emulate(&mut m, two(op, 0, 1)));
            assert_eq!(get_v(&m, 7), want, "2-source op {op}");
        }
        // fmaxnm with QNaN returns the number
        set_v(&mut m, 5, 0x7e00);
        assert!(fp16::emulate(&mut m, two(6, 5, 1)));
        assert_eq!(get_v(&m, 7), 0x4200);
        // Overflow to +Inf: 65504 + 65504
        set_v(&mut m, 2, 0x7bff);
        assert!(fp16::emulate(&mut m, two(2, 2, 2)));
        assert_eq!(get_v(&m, 7), 0x7c00);

        // 3-source: fmadd (1*3 + 3 = 6), fmsub (3 - 1*3 = 0), fnmadd (-3 - 1*3 = -6), fnmsub (-3 + 1*3 = 0)
        assert!(fp16::emulate(&mut m, 0x1fc0_0000 | (1 << 16) | (1 << 10) | 7)); // fmadd h7, h0, h1, h1
        assert_eq!(get_v(&m, 7), 0x4600);
        assert!(fp16::emulate(&mut m, 0x1fc0_8000 | (1 << 16) | (1 << 10) | 7)); // fmsub
        assert_eq!(get_v(&m, 7), 0x0000);
        assert!(fp16::emulate(&mut m, 0x1fe0_0000 | (1 << 16) | (1 << 10) | 7)); // fnmadd
        assert_eq!(get_v(&m, 7), 0xc600);
        assert!(fp16::emulate(&mut m, 0x1fe0_8000 | (1 << 16) | (1 << 10) | 7)); // fnmsub
        assert_eq!(get_v(&m, 7) & 0x7fff, 0);

        // 1-source: fmov, fabs, fneg, fsqrt, frintn/p/m/z/a
        set_v(&mut m, 3, 0xc400); // -4.0
        assert!(fp16::emulate(&mut m, 0x1ee0_4000 | (3 << 5) | 6)); // fmov h6, h3
        assert_eq!(get_v(&m, 6), 0xc400);
        assert!(fp16::emulate(&mut m, 0x1ee0_c000 | (3 << 5) | 6)); // fabs
        assert_eq!(get_v(&m, 6), 0x4400);
        assert!(fp16::emulate(&mut m, 0x1ee1_4000 | (3 << 5) | 6)); // fneg
        assert_eq!(get_v(&m, 6), 0x4400);
        set_v(&mut m, 3, 0x4400); // +4.0
        assert!(fp16::emulate(&mut m, 0x1ee1_c000 | (3 << 5) | 6)); // fsqrt(4.0) = 2.0
        assert_eq!(get_v(&m, 6), 0x4000);
        set_v(&mut m, 3, 0x3e00); // 1.5
        assert!(fp16::emulate(&mut m, 0x1ee4_4000 | (3 << 5) | 6)); // frintn(1.5) = 2.0 (tie to even)
        assert_eq!(get_v(&m, 6), 0x4000);
        assert!(fp16::emulate(&mut m, 0x1ee5_c000 | (3 << 5) | 6)); // frintz(1.5) = 1.0
        assert_eq!(get_v(&m, 6), 0x3c00);

        // fcvt H <-> S / D
        set_v(&mut m, 3, 0x3c00); // 1.0f16
        assert!(fp16::emulate(&mut m, 0x1ee2_4000 | (3 << 5) | 6)); // fcvt s6, h3
        assert_eq!(get_v(&m, 6), u128::from(1.0f32.to_bits()));
        assert!(fp16::emulate(&mut m, 0x1ee2_c000 | (3 << 5) | 6)); // fcvt d6, h3
        assert_eq!(get_v(&m, 6), u128::from(1.0f64.to_bits()));
        set_v(&mut m, 3, 0x0001); // 2^-24 subnormal f16 -> normal f32
        assert!(fp16::emulate(&mut m, 0x1ee2_4000 | (3 << 5) | 6)); // fcvt s6, h3
        assert_eq!(get_v(&m, 6), u128::from(0x3380_0000u32));
        set_v(&mut m, 3, u128::from(0x3380_0000u32)); // 2^-24 f32 -> subnormal f16
        assert!(fp16::emulate(&mut m, 0x1e23_c000 | (3 << 5) | 6)); // fcvt h6, s3
        assert_eq!(get_v(&m, 6), 0x0001);
        set_v(&mut m, 3, u128::from((-3.0f64).to_bits())); // -3.0 f64 -> f16
        assert!(fp16::emulate(&mut m, 0x1e63_c000 | (3 << 5) | 6)); // fcvt h6, d3
        assert_eq!(get_v(&m, 6), 0xc200);

        // fcsel
        m.pstate = 0b0110 << 28; // EQ true
        set_v(&mut m, 5, 0x7e00);
        assert!(fp16::emulate(&mut m, 0x1ee0_0c00 | (1 << 16) | (5 << 5) | 7)); // fcsel h7, h5, h1, eq
        assert_eq!(get_v(&m, 7), 0x7e00);
        assert!(fp16::emulate(&mut m, 0x1ee0_1c00 | (1 << 16) | (5 << 5) | 7)); // fcsel h7, h5, h1, ne
        assert_eq!(get_v(&m, 7), 0x4200);

        // Integer <-> H conversions: scvtf, ucvtf, fcvtzs, fcvtzu, fcvtns, fcvtas
        m.regs[3] = (-2i32) as u32 as u64;
        assert!(fp16::emulate(&mut m, 0x1ee2_0000 | (3 << 5) | 7)); // scvtf h7, w3
        assert_eq!(get_v(&m, 7), 0xc000);
        m.regs[3] = 5;
        assert!(fp16::emulate(&mut m, 0x1ee3_0000 | (3 << 5) | 7)); // ucvtf h7, w3
        assert_eq!(get_v(&m, 7), 0x4500);
        assert!(fp16::emulate(&mut m, 0x1ef8_0000 | (1 << 5) | 8)); // fcvtzs w8, h1 (3.0)
        assert_eq!(m.regs[8], 3);
        set_v(&mut m, 1, 0xbc00); // -1.0
        assert!(fp16::emulate(&mut m, 0x9ef9_0000 | (1 << 5) | 8)); // fcvtzu x8, h1 -> saturates to 0
        assert_eq!(m.regs[8], 0);
        set_v(&mut m, 1, 0x3e00); // 1.5
        assert!(fp16::emulate(&mut m, 0x1ee0_0000 | (1 << 5) | 8)); // fcvtns w8, h1 -> 2
        assert_eq!(m.regs[8], 2);
        assert!(fp16::emulate(&mut m, 0x1ee4_0000 | (1 << 5) | 8)); // fcvtas w8, h1 -> 2
        assert_eq!(m.regs[8], 2);

        // Non-FP16 instructions must return false without changing PC.
        let pc_before = m.pc;
        assert!(!fp16::emulate(&mut m, 0x1e2e_1000)); // fmov s0, #1.0
        assert!(!fp16::emulate(&mut m, 0x8b02_0020)); // add x0, x1, x2
        assert!(!fp16::emulate(&mut m, 0x1ee1_2008)); // unallocated fcmp #0.0 with Rm!=0
        assert!(!fp16::emulate(&mut m, 0x1e22_c000)); // fcvt d0, s0
        assert_eq!(m.pc, pc_before);
    }
}
