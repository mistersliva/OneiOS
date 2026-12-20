// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from kernel/pacga.cpp, kernel/pacga.h and tools/fwprep/pacga_linux_arm64.go in iDroid (#3441, #3768).

//! PACGA in software. iOS's libraries check their own data with it (libobjc's method caches, CoreFoundation's
//! objects): one function stores the code, another makes it again from the same values and traps where it differs.
//! Some phones cannot answer it the same way twice: the core types of a chip disagree, or the kernel gives each
//! thread a key of its own. Others have no PACGA and trap on each. [`needed`] finds out. The loader then turns the
//! shared cache's PACGA into branches to stubs, which compute a code with ikernel's own key, without a signal.
//!
//! This file has the question and the instructions; where the stubs go is the loader's (`patch_shared_cache_pacga`).

use core::sync::atomic::{AtomicU64, Ordering};

/// PACGA Xd, Xn, Xm|SP.
pub fn is_pacga(insn: u32) -> bool {
    insn & 0xffe0fc00 == 0x9ac03000
}

/// What stands for a PACGA no stub can be reached from: UDF #(1 << 15 | m << 10 | n << 5 | d), which no core runs.
pub fn udf_of(insn: u32) -> u32 {
    0x8000 | (insn >> 16 & 31) << 10 | insn & 0x3ff
}

pub fn is_udf(insn: u32) -> bool {
    insn & 0xffff8000 == 0x8000
}

/// Decodes a SoftPacga `UDF` back to its A64 `PACGA Xd, Xn, Xm|SP` encoding; other words pass through.
pub fn decode_soft_pacga(insn: u32) -> u32 {
    if is_udf(insn) {
        0x9ac03000 | (((insn >> 10) & 31) << 16) | (insn & 0x3ff)
    } else {
        insn
    }
}

// SipHash's initial state words ("somepseudorandomlygeneratedbytes"), and the length word of a 16-byte message.
const INIT: [u64; 4] = [0x736f6d6570736575, 0x646f72616e646f6d, 0x6c7967656e657261, 0x7465646279746573];
const LENGTH: u64 = 16 << 56;

/// The keyed 32-bit code of two words, in the upper half of the result: SipHash-2-4 of them.
pub fn code(pointer: u64, modifier: u64, [k0, k1]: [u64; 2]) -> u64 {
    let mut v = [INIT[0] ^ k0, INIT[1] ^ k1, INIT[2] ^ k0, INIT[3] ^ k1];
    let round = |v: &mut [u64; 4]| {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    };
    for word in [pointer, modifier, LENGTH] {
        v[3] ^= word;
        round(&mut v);
        round(&mut v);
        v[0] ^= word;
    }
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    (v[0] ^ v[1] ^ v[2] ^ v[3]) & 0xffffffff00000000
}

// ---- what the cores answer ---------------------------------------------------------------------------------------

/// What one core made of PACGA for the operands every core was given; None: it trapped.
type Answer = Option<u64>;

/// Whether code can meet two answers as it moves between cores, or as one thread checks what another made. Where
/// all of them trap there is one, ikernel's.
fn differ(answers: &[Answer]) -> bool {
    answers.iter().any(|a| *a != answers[0])
}

/// Whether the cores this process may use do not agree on PACGA. Asked once, by the first guest process before it
/// runs any guest code.
#[cfg(target_arch = "aarch64")]
fn cores_differ() -> bool {
    differ(&probe::ask_twice())
}

#[cfg(not(target_arch = "aarch64"))]
fn cores_differ() -> bool {
    let _ = differ;
    false
}

#[cfg(target_arch = "aarch64")]
mod probe {
    use super::Answer;
    use crate::sys::ucontext_t;
    use core::ffi::{c_int, c_void};
    use core::ptr::{null_mut, write_volatile};
    use core::sync::atomic::{AtomicBool, Ordering};

    const CORES: usize = 64;
    const ASKS: usize = 2;
    const RAN: u64 = 1;
    const TRAPS: u64 = 2;

    static TRAPPED: AtomicBool = AtomicBool::new(false);

    extern "C" fn on_trap(_: c_int, _: *mut libc::siginfo_t, uc: *mut c_void) {
        TRAPPED.store(true, Ordering::Relaxed);
        // SAFETY: the kernel's frame of the trapped instruction, which is skipped.
        unsafe { (*uc.cast::<ucontext_t>()).uc_mcontext.pc += 4 };
    }

    /// Runs one PACGA on each core this process may use, in a child that may move between them and take SIGILL as it
    /// likes. Nothing here but what a child of a process with threads may call.
    unsafe fn ask_cores(got: *mut [u64; 2]) -> bool {
        let pid = libc::fork();
        if pid == 0 {
            let mut sa: libc::sigaction = core::mem::zeroed();
            sa.sa_sigaction = on_trap as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO;
            libc::sigaction(libc::SIGILL, &sa, null_mut());
            let mut ill: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&mut ill);
            libc::sigaddset(&mut ill, libc::SIGILL);
            libc::sigprocmask(libc::SIG_UNBLOCK, &ill, null_mut());
            for cpu in 0..CORES {
                let mut one: libc::cpu_set_t = core::mem::zeroed();
                libc::CPU_SET(cpu, &mut one);
                if libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &one) != 0 {
                    continue; // none such, or not for us
                }
                TRAPPED.store(false, Ordering::Relaxed);
                let mut value = 0x0123456789abcdefu64;
                // pacga x0, x0, x1
                core::arch::asm!(".inst 0x9ac13000", inout("x0") value, in("x1") 0xfedcba9876543210u64);
                let state = if TRAPPED.load(Ordering::Relaxed) { TRAPS } else { RAN };
                write_volatile(got.add(cpu), [state, value]);
            }
            libc::_exit(0);
        }
        let mut status = -1;
        while pid > 0 && libc::waitpid(pid, &mut status, 0) < 0 && crate::sys::errno() == libc::EINTR {}
        pid > 0 && status == 0
    }

    /// Two children ask, one after the other: a kernel that gives each thread its own key gives each child one too,
    /// and there all cores agree within a child. A child that fails leaves no answers, and the other's stand.
    pub fn ask_twice() -> Vec<Answer> {
        let len = size_of::<[[u64; 2]; CORES]>();
        let mut all = Vec::new();
        for _ in 0..ASKS {
            // SAFETY: a fresh shared mapping of CORES pairs, which the child fills and nobody else has.
            unsafe {
                let (prot, flags) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANONYMOUS);
                let got = libc::mmap(null_mut(), len, prot, flags, -1, 0);
                if got == libc::MAP_FAILED {
                    continue;
                }
                let got = got.cast::<[u64; 2]>();
                if ask_cores(got) {
                    all.extend((0..CORES).map(|cpu| got.add(cpu).read_volatile()).filter_map(
                        |[state, code]| match state {
                            RAN => Some(Some(code)),
                            TRAPS => Some(None),
                            _ => None,
                        },
                    ));
                }
                libc::munmap(got.cast(), len);
            }
        }
        all
    }
}

/// Whether the shared cache's PACGA are to be ikernel's: the processor has none (`traps`), or its cores disagree.
pub fn needed(traps: bool) -> bool {
    use std::sync::OnceLock;
    static NEEDED: OnceLock<bool> = OnceLock::new();
    *NEEDED.get_or_init(|| {
        if !crate::features::on(crate::features::Feature::SoftPacga) {
            return false;
        }
        let differ = !traps && cores_differ();
        if differ {
            logf!("ikernel: this phone's cores do not agree on PACGA: computed in software");
        }
        traps || differ
    })
}

// ---- the stubs ---------------------------------------------------------------------------------------------------

// A64 encodings (Arm ARM, C6).
const SP: u32 = 31;
const ZR: u32 = 31;
const LR: u32 = 30;
const RET: u32 = 0xd65f03c0;
const IMM_FF: u32 = 1 << 12 | 7; // the logical immediate 0xff
const IMM_HIGH_32: u32 = 1 << 12 | 32 << 6 | 31; // 0xffffffff00000000

const fn add(d: u32, n: u32, m: u32) -> u32 {
    0x8b000000 | m << 16 | n << 5 | d
}
/// EOR Xd, Xn, Xm, ROR #r
const fn eor_ror(d: u32, n: u32, m: u32, r: u32) -> u32 {
    0xcac00000 | m << 16 | r << 10 | n << 5 | d
}
const fn eor(d: u32, n: u32, m: u32) -> u32 {
    0xca000000 | m << 16 | n << 5 | d
}
const fn ror(d: u32, n: u32, r: u32) -> u32 {
    0x93c00000 | n << 16 | r << 10 | n << 5 | d
}
const fn eor_imm(d: u32, n: u32, nrs: u32) -> u32 {
    0xd2000000 | nrs << 10 | n << 5 | d
}
const fn and_imm(d: u32, n: u32, nrs: u32) -> u32 {
    0x92000000 | nrs << 10 | n << 5 | d
}
const fn movz(d: u32, imm: u32, hw: u32) -> u32 {
    0xd2800000 | hw << 21 | imm << 5 | d
}
const fn mov(d: u32, m: u32) -> u32 {
    0xaa0003e0 | m << 16 | d
}
const fn ldr_literal(t: u32, delta: i64) -> u32 {
    0x58000000 | ((delta / 4) as u32 & 0x7ffff) << 5 | t
}
const fn ldp(t: u32, t2: u32, n: u32, off: u32) -> u32 {
    0xa9400000 | (off / 8) << 15 | t2 << 10 | n << 5 | t
}
const fn stp(t: u32, t2: u32, n: u32, off: u32) -> u32 {
    0xa9000000 | (off / 8) << 15 | t2 << 10 | n << 5 | t
}
const fn ldr(t: u32, n: u32, off: u32) -> u32 {
    0xf9400000 | (off / 8) << 10 | n << 5 | t
}
const fn str_(t: u32, n: u32, off: u32) -> u32 {
    0xf9000000 | (off / 8) << 10 | n << 5 | t
}
const fn add_imm(d: u32, n: u32, imm: u32) -> u32 {
    0x91000000 | imm << 10 | n << 5 | d
}
const fn sub_imm(d: u32, n: u32, imm: u32) -> u32 {
    0xd1000000 | imm << 10 | n << 5 | d
}

/// B (or BL) from one address to another; None out of its range of 128 MiB either way.
fn branch(op: u32, from: u64, to: u64) -> Option<u32> {
    let delta = to.wrapping_sub(from) as i64;
    let words = delta >> 2;
    (delta & 3 == 0 && (-(1 << 25)..1 << 25).contains(&words)).then_some(op | words as u32 & 0x03ffffff)
}

pub fn branch_to(from: u64, to: u64) -> Option<u32> {
    branch(0x14000000, from, to)
}

/// Decodes an A64 unconditional `B imm26` at `from` into its target address.
pub fn decode_b(from: u64, insn: u32) -> Option<u64> {
    if (insn & 0xfc00_0000) != 0x1400_0000 {
        return None;
    }
    let imm26 = (((insn << 6) as i32) >> 6) as i64;
    Some(from.wrapping_add((imm26 * 4) as u64))
}

/// One reserved stub region `[lo, hi)` with `used` bytes published (routine first, then stubs).
pub struct Region {
    pub lo: u64,
    pub hi: u64,
    pub used: AtomicU64,
}

impl Region {
    pub const ZERO: Self = Self { lo: 0, hi: 0, used: AtomicU64::new(0) };

    /// Returns the current `used` offset when this region has room for `bytes` more bytes within `[lo, hi)`.
    pub fn has_room(&self, bytes: usize) -> Option<u64> {
        let cap = self.hi.saturating_sub(self.lo);
        let used = self.used.load(Ordering::Relaxed);
        (used <= cap && cap - used >= bytes as u64).then_some(used)
    }
}

/// True when `insn` at `site` is a `B` targeting a published stub in one of `regions`.
pub fn is_stub_branch(site: u64, insn: u32, regions: &[Region]) -> bool {
    let Some(target) = decode_b(site, insn) else {
        return false;
    };
    if (target & 3) != 0 {
        return false;
    }
    for r in regions {
        let used = r.used.load(Ordering::Acquire);
        let cap = r.hi.saturating_sub(r.lo);
        let published = used.min(cap);
        if target >= r.lo.saturating_add(ROUTINE_BYTES as u64) && target < r.lo.saturating_add(published) {
            return true;
        }
    }
    false
}

/// Where a region's routine starts, after its data: where to read the key, and SipHash's constants.
pub const ROUTINE_ENTRY: usize = 40;
/// The routine's room, with some to spare.
pub const ROUTINE_BYTES: usize = 640;
pub const STUB_BYTES: usize = 72;

/// Writes the region routine into `out` without heap allocation and returns the number of bytes written.
pub fn emit_routine_into(out: &mut [u8; ROUTINE_BYTES], key: u64) -> usize {
    let mut pos = 0usize;
    for word in [key, INIT[0], INIT[1], INIT[2], INIT[3]] {
        out[pos..pos + 8].copy_from_slice(&word.to_le_bytes());
        pos += 8;
    }
    debug_assert_eq!(pos, ROUTINE_ENTRY);
    let push_w = |out: &mut [u8; ROUTINE_BYTES], pos: &mut usize, insn: u32| {
        out[*pos..*pos + 4].copy_from_slice(&insn.to_le_bytes());
        *pos += 4;
    };
    let literal = |pos: usize, t: u32, at: i64| ldr_literal(t, at - pos as i64);
    let w0 = literal(pos, 6, 0);
    push_w(out, &mut pos, w0);
    push_w(out, &mut pos, ldp(6, 7, 6, 0));
    for i in 0..4u32 {
        let wi = literal(pos, 2 + i, 8 + 8 * i64::from(i));
        push_w(out, &mut pos, wi);
    }
    for w in [eor(2, 2, 6), eor(3, 3, 7), eor(4, 4, 6), eor(5, 5, 7)] {
        push_w(out, &mut pos, w);
    }
    let round = [
        add(2, 2, 3),         // v0 += v1
        eor_ror(3, 2, 3, 51), // v1 = rotl(v1, 13) ^ v0
        ror(2, 2, 32),        // v0 = rotl(v0, 32)
        add(4, 4, 5),         // v2 += v3
        eor_ror(5, 4, 5, 48), // v3 = rotl(v3, 16) ^ v2
        add(2, 2, 5),         // v0 += v3
        eor_ror(5, 2, 5, 43), // v3 = rotl(v3, 21) ^ v0
        add(4, 4, 3),         // v2 += v1
        eor_ror(3, 4, 3, 47), // v1 = rotl(v1, 17) ^ v2
        ror(4, 4, 32),        // v2 = rotl(v2, 32)
    ];
    push_w(out, &mut pos, movz(6, (LENGTH >> 48) as u32, 3));
    for word in [0, 1, 6] {
        push_w(out, &mut pos, eor(5, 5, word));
        for w in round {
            push_w(out, &mut pos, w);
        }
        for w in round {
            push_w(out, &mut pos, w);
        }
        push_w(out, &mut pos, eor(2, 2, word));
    }
    push_w(out, &mut pos, eor_imm(4, 4, IMM_FF));
    for _ in 0..4 {
        for w in round {
            push_w(out, &mut pos, w);
        }
    }
    for w in [eor(0, 2, 3), eor(0, 0, 4), eor(0, 0, 5), and_imm(0, 0, IMM_HIGH_32), RET] {
        push_w(out, &mut pos, w);
    }
    debug_assert!(pos <= ROUTINE_BYTES);
    pos
}

/// The routine every stub of a region calls, for the key at `key`: x0 = pointer, x1 = modifier, the code in x0, and
/// nothing else changed but x2 to x7. It reads the key each time, so that the key itself stays in ikernel's memory.
pub fn emit_routine(key: u64) -> Vec<u8> {
    let mut buf = [0u8; ROUTINE_BYTES];
    let len = emit_routine_into(&mut buf, key);
    buf[..len].to_vec()
}

/// The stack a stub uses: the red zone, then the registers it saves.
const FRAME: u32 = 128 + 80;

/// Where a stub saves a register: those the routine changes, and the link register.
fn saved_slot(reg: u32) -> Option<u32> {
    match reg {
        0..=7 => Some(reg * 8),
        LR => Some(64),
        _ => None,
    }
}

/// Writes the stub at `at` for `PACGA` `insn` at `site` into `out` without heap allocation, returning
/// the number of 32-bit instruction words written (or `None` when a branch does not reach).
pub fn emit_stub_into(out: &mut [u32; STUB_BYTES / 4], at: u64, routine: u64, site: u64, insn: u32) -> Option<usize> {
    let (rd, rn, rm) = (insn & 31, insn >> 5 & 31, insn >> 16 & 31);
    let mut len = 0usize;
    let push = |out: &mut [u32; STUB_BYTES / 4], len: &mut usize, w: u32| {
        out[*len] = w;
        *len += 1;
    };
    for w in [
        sub_imm(SP, SP, FRAME),
        stp(0, 1, SP, 0),
        stp(2, 3, SP, 16),
        stp(4, 5, SP, 32),
        stp(6, 7, SP, 48),
        str_(LR, SP, 64),
    ] {
        push(out, &mut len, w);
    }
    // The operands as they were at the PACGA: Xn (zero where 31), Xm (the stack pointer where 31).
    let operand = |to: u32, reg: u32| saved_slot(reg).map_or(mov(to, reg), |slot| ldr(to, SP, slot));
    push(out, &mut len, if rn == 31 { movz(0, 0, 0) } else { operand(0, rn) });
    push(out, &mut len, if rm == 31 { add_imm(1, SP, FRAME) } else { operand(1, rm) });
    let call = branch(0x94000000, at + len as u64 * 4, routine)?;
    push(out, &mut len, call);
    // Xd goes where the restore below would put its old value back.
    if rd != ZR {
        push(out, &mut len, saved_slot(rd).map_or(mov(rd, 0), |slot| str_(0, SP, slot)));
    }
    for w in [
        ldp(0, 1, SP, 0),
        ldp(2, 3, SP, 16),
        ldp(4, 5, SP, 32),
        ldp(6, 7, SP, 48),
        ldr(LR, SP, 64),
        add_imm(SP, SP, FRAME),
    ] {
        push(out, &mut len, w);
    }
    let ret = branch_to(at + len as u64 * 4, site + 4)?;
    push(out, &mut len, ret);
    debug_assert!(len * 4 <= STUB_BYTES);
    Some(len)
}

/// The stub at `at` for the PACGA `insn` at `site`: it changes Xd and no other register, flag or memory above the
/// red zone, and goes on after the site. None where a branch does not reach.
pub fn emit_stub(at: u64, routine: u64, site: u64, insn: u32) -> Option<Vec<u32>> {
    let mut buf = [0u32; STUB_BYTES / 4];
    let len = emit_stub_into(&mut buf, at, routine, site, insn)?;
    Some(buf[..len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const KEY: [u64; 2] = [0x0706050403020100, 0x0f0e0d0c0b0a0908];
    const KEY_AT: u64 = 0x5000;
    const REGION: u64 = 0x1_8000_0000;
    const SITE: u64 = 0x1_8010_0000;

    #[test]
    fn the_code_is_siphash_2_4s_upper_half() {
        assert_eq!(code(KEY[0], KEY[1], KEY), 0x3f2acc7f00000000);
    }

    #[test]
    fn cores_that_give_two_answers_differ() {
        let (a, b) = (Some(0xd4d45480u64 << 32), Some(0xee31d2fcu64 << 32));
        assert!(!differ(&[]), "nobody could be asked");
        assert!(!differ(&[a, a, a]));
        assert!(!differ(&[None, None]), "all trap: ikernel answers for all");
        assert!(differ(&[a, a, b]), "two core types");
        assert!(differ(&[a, a, b, b]), "a key for each child");
        assert!(differ(&[Some(0), None]), "a code of 0 and a trap");
    }

    #[test]
    fn a_udf_names_the_registers() {
        for (pacga, udf) in [(0x9ac23020, 0x8820), (0x9ad133fe, 0xc7fe), (0x9adf3020, 0xfc20)] {
            assert!(is_pacga(pacga));
            assert_eq!(udf_of(pacga), udf);
            assert!(is_udf(udf) && !is_pacga(udf));
            assert_eq!(decode_soft_pacga(udf), pacga);
            assert_eq!(decode_soft_pacga(pacga), pacga);
        }
        assert!(!is_udf(0) && !is_pacga(RET));
    }

    #[test]
    fn decode_b_and_stub_branch_recognition() {
        let region =
            Region { lo: REGION, hi: REGION + 0x80000, used: AtomicU64::new((ROUTINE_BYTES + STUB_BYTES) as u64) };
        let stub_at = REGION + ROUTINE_BYTES as u64;
        let b_in = branch_to(SITE, stub_at).unwrap();
        assert_eq!(decode_b(SITE, b_in), Some(stub_at));
        assert!(is_stub_branch(SITE, b_in, &[region]));

        // Branch to routine header (below ROUTINE_BYTES) or past `used` is not a published stub.
        let region =
            Region { lo: REGION, hi: REGION + 0x80000, used: AtomicU64::new((ROUTINE_BYTES + STUB_BYTES) as u64) };
        let b_routine = branch_to(SITE, REGION + ROUTINE_ENTRY as u64).unwrap();
        let b_past = branch_to(SITE, REGION + (ROUTINE_BYTES + STUB_BYTES) as u64).unwrap();
        assert!(!is_stub_branch(SITE, b_routine, &[region]));
        let region =
            Region { lo: REGION, hi: REGION + 0x80000, used: AtomicU64::new((ROUTINE_BYTES + STUB_BYTES) as u64) };
        assert!(!is_stub_branch(SITE, b_past, &[region]));
        assert_eq!(decode_b(SITE, RET), None);
    }

    /// FNV-1a, to compare with what upstream's emitter writes for the same arguments.
    fn fnv(hash: u64, bytes: &[u8]) -> u64 {
        bytes.iter().fold(hash, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100000001b3))
    }

    #[test]
    fn the_instructions_are_upstreams() {
        const START: u64 = 0xcbf29ce484222325;
        let routine = emit_routine(0x7766554433221100);
        assert_eq!((routine.len(), fnv(START, &routine)), (532, 0xbf385e9c43c25254));
        let (mut hash, mut total) = (START, 0);
        for d in [0, 3, 7, 8, 17, 30, 31] {
            for n in [0, 5, 9, 30, 31] {
                for m in [1, 7, 16, 30, 31] {
                    let stub = emit_stub(0x180280, 0x180028, 0x1a0000, 0x9ac03000 | m << 16 | n << 5 | d).unwrap();
                    let bytes: Vec<u8> = stub.iter().flat_map(|w| w.to_le_bytes()).collect();
                    assert!(bytes.len() <= STUB_BYTES);
                    total += bytes.len();
                    hash = fnv(hash, &bytes);
                }
            }
        }
        assert_eq!((total, hash), (11800, 0x01efceb2fabb3de1));
        assert!(emit_stub(0x180280, 0x180028, 0x180280 + (1 << 28), 0x9ac23020).is_none(), "out of reach");
    }

    /// The few instructions a stub and the routine are made of, run on a table of registers (31: the stack pointer).
    fn run(x: &mut [u64; 32], code: &HashMap<u64, u32>, mem: &mut HashMap<u64, u64>, from: u64, until: u64) {
        let mut pc = from;
        for _ in 0..1000 {
            if pc == until {
                return;
            }
            let i = code[&pc];
            let (d, n, t2, m) = (i as usize & 31, i as usize >> 5 & 31, i as usize >> 10 & 31, i as usize >> 16 & 31);
            let (off, pair, r) = (u64::from(i >> 10 & 0xfff), u64::from(i >> 15 & 0x7f) * 8, i >> 10 & 63);
            let to = pc.wrapping_add(((i << 6) as i32 >> 4) as u64);
            let mut next = pc + 4;
            match i & 0xffc00000 {
                0x91000000 => x[d] = x[n] + off,
                0xd1000000 => x[d] = x[n] - off,
                0xa9000000 => {
                    mem.insert(x[n] + pair, x[d]);
                    mem.insert(x[n] + pair + 8, x[t2]);
                }
                0xa9400000 => (x[d], x[t2]) = (mem[&(x[n] + pair)], mem[&(x[n] + pair + 8)]),
                0xf9000000 => {
                    mem.insert(x[n] + off * 8, x[d]);
                }
                0xf9400000 => x[d] = mem[&(x[n] + off * 8)],
                0x8b000000 => x[d] = x[n].wrapping_add(x[m]),
                0xca000000 => x[d] = x[n] ^ x[m],
                0xcac00000 => x[d] = x[n] ^ x[m].rotate_right(r),
                0x93c00000 => x[d] = x[n].rotate_right(r),
                0xaa000000 => x[d] = x[m],
                0xd2800000 | 0xd2c00000 => x[d] = u64::from(i >> 5 & 0xffff) << (i >> 21 & 3) * 16,
                0xd2400000 if i >> 10 & 0x1fff == IMM_FF => x[d] = x[n] ^ 0xff,
                0x92400000 if i >> 10 & 0x1fff == IMM_HIGH_32 => x[d] = x[n] & 0xffffffff00000000,
                _ if i >> 24 == 0x58 => x[d] = mem[&pc.wrapping_add((((i >> 5) << 13) as i32 >> 11) as u64)],
                _ if i == RET => next = x[30],
                _ if i >> 26 == 0x25 => (x[30], next) = (next, to),
                _ if i >> 26 == 0x05 => next = to,
                _ => panic!("{i:#x} at {pc:#x}"),
            }
            pc = next;
        }
        panic!("no end");
    }

    #[test]
    fn a_stub_does_what_the_trap_does_and_nothing_else() {
        let routine = emit_routine(KEY_AT);
        for d in [0, 3, 7, 8, 17, 30, 31u32] {
            for n in [0, 5, 9, 30, 31u32] {
                for m in [1, 7, 16, 30, 31u32] {
                    let insn = 0x9ac03000 | m << 16 | n << 5 | d;
                    let at = REGION + ROUTINE_BYTES as u64;
                    let mut code_at: HashMap<u64, u32> = HashMap::new();
                    let mut mem: HashMap<u64, u64> = HashMap::from([(KEY_AT, KEY[0]), (KEY_AT + 8, KEY[1])]);
                    for (i, w) in routine[..ROUTINE_ENTRY].chunks(8).enumerate() {
                        mem.insert(REGION + i as u64 * 8, u64::from_le_bytes(w.try_into().unwrap()));
                    }
                    for (i, w) in routine[ROUTINE_ENTRY..].chunks(4).enumerate() {
                        let pc = REGION + ROUTINE_ENTRY as u64 + i as u64 * 4;
                        code_at.insert(pc, u32::from_le_bytes(w.try_into().unwrap()));
                    }
                    let stub = emit_stub(at, REGION + ROUTINE_ENTRY as u64, SITE, insn).unwrap();
                    code_at.extend(stub.iter().enumerate().map(|(i, w)| (at + i as u64 * 4, *w)));
                    code_at.insert(SITE, branch_to(SITE, at).unwrap());

                    let mut x: [u64; 32] =
                        core::array::from_fn(|i| 0x9e3779b97f4a7c15u64.wrapping_mul(i as u64 + u64::from(insn)));
                    x[31] = 0x7000_0000; // the stack pointer
                    let mut want = x;
                    let pointer = if n == 31 { 0 } else { x[n as usize] };
                    if d != 31 {
                        want[d as usize] = code(pointer, x[m as usize], KEY);
                    }
                    let before = mem.clone();
                    run(&mut x, &code_at, &mut mem, SITE, SITE + 4);
                    assert_eq!(x, want, "{insn:#x}");
                    let stack = x[31] - u64::from(FRAME)..x[31] - 128;
                    assert!(mem.iter().all(|(a, v)| before.get(a) == Some(v) || stack.contains(a)), "{insn:#x}");
                }
            }
        }
    }
}
