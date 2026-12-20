// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from kernel/plain_forms.h in iDroid (#1126, #1259), extended with ARMv8.0 SB/DIT/DC CVAP plain forms.

//! Plain ARMv8.0 instructions in place of ARMv8.2/v8.3+ instructions a non-PAC / non-RCpc host lacks,
//! plus Mach-O executable code-section range tracking for first-trap page rewriting (`isa_compat.rs`).

use core::mem::size_of;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Lacks {
    pub address_pac: bool,
    pub rcpc: bool,
    pub cntpct: bool,
    pub misc_v8: bool,
    pub fphp: bool,
}

const INSN_RET: u32 = 0xd65f_03c0;
const INSN_NOP: u32 = 0xd503_201f;
const INSN_DSB_SY: u32 = 0xd503_3f9f;
const INSN_DSB_ISHST: u32 = 0xd503_3a9f;

/// The plain ARMv8.0 form of `w`, which does what `isa_compat` does in software when address keys are off
/// (matching `plain_pauth`, `plain_ldapr` and `Options.no_pauth` in `oneios-fwprep/src/cache.rs`), or `0`
/// where `w` has no 1:1 plain form or is not a trapping instruction.
pub fn plain_form(w: u32, lacks: Lacks) -> u32 {
    // These are bit moves, so no FPCR, NaN or rounding handling is needed.
    // ARMv8.0 scalar DUP and UMOV both clear the result above bit 15.
    if lacks.fphp {
        if w & 0x7fff_fc00 == 0x1ee6_0000 {
            return 0x0e02_3c00 | (w & 0x3ff); // FMOV Wd/Xd,Hn -> UMOV Wd,Vn.H[0]
        }
        if w & 0xffff_fc00 == 0x1ee0_4000 {
            return 0x5e02_0400 | (w & 0x3ff); // FMOV Hd,Hn -> DUP Hd,Vn.H[0]
        }
    }
    if lacks.address_pac {
        if w == 0xd65f_0bff || w == 0xd65f_0fff {
            return INSN_RET; // RETAA, RETAB -> RET
        }
        let branch = w & 0xffdf_f800;
        if branch == 0xd71f_0800 || (branch == 0xd61f_0800 && (w & 31) == 31) {
            return 0xd61f_0000 | (w & (1u32 << 21)) | (w & (31u32 << 5)); // B{L}RA{A,B}{Z} -> B{L}R
        }
        let unary = w & 0xffff_ffe0;
        if (w & 0xffff_e000) == 0xdac1_0000
            || ((w & 0xffff_e000) == 0xdac1_2000 && ((w >> 5) & 31) == 31)
            || unary == 0xdac1_43e0
            || unary == 0xdac1_47e0
        {
            return INSN_NOP; // PAC*, AUT*, XPACI, XPACD -> NOP
        }
        if (w & 0xff20_0400) == 0xf820_0400 {
            // LDRA{A,B}
            let regs = w & 0x3ff;
            let off = (((w >> 12) & 0x1ff) as i32 - ((w >> 13) & 0x200) as i32) * 8;
            let imm9 = ((off as u32) & 0x1ff) << 12;
            if (w & (1u32 << 11)) != 0 {
                // write-back pre-indexed
                return if ((w >> 5) & 31) == (w & 31) || !(-256..=255).contains(&off) {
                    0
                } else {
                    0xf840_0c00 | imm9 | regs
                };
            }
            if off >= 0 {
                return 0xf940_0000 | ((off as u32 / 8) << 10) | regs;
            }
            return if off >= -256 { 0xf840_0000 | imm9 | regs } else { 0 };
        }
    }
    if lacks.rcpc && (w & 0x3fff_fc00) == 0x38bf_c000 {
        return 0x08df_fc00 | (w & 0xc000_03ff); // LDAPR{B,H} -> LDAR{B,H}
    }
    if lacks.cntpct && (w & 0xffff_ffe0) == 0xd53b_e020 {
        return 0xd53b_e040 | (w & 31); // mrs xN, CNTPCT_EL0 -> mrs xN, CNTVCT_EL0
    }
    if lacks.misc_v8 {
        if w == 0xd503_30ff {
            return INSN_DSB_SY; // SB -> DSB SY
        }
        if (w & 0xffff_f0ff) == 0xd503_405f || (w & 0xffff_ffe0) == 0xd51b_42a0 {
            return INSN_NOP; // MSR DIT, #imm / MSR DIT, Xt -> NOP
        }
        if (w & 0xffff_ffe0) == 0xd53b_42a0 {
            let rt = w & 31;
            return if rt == 31 { INSN_NOP } else { 0xd280_0000 | rt }; // MRS Xt, DIT -> MOVZ Xt, #0
        }
        if (w & 0xffff_ffe0) == 0xd50b_7c20 {
            return INSN_DSB_ISHST; // DC CVAP, Xt -> DSB ISHST
        }
    }
    0
}

/// Whether `w` may be what [`plain_form`] produced (used when a sibling thread already rewrote the page).
pub fn is_plain(w: u32) -> bool {
    w == INSN_RET
        || w == INSN_NOP
        || w == INSN_DSB_SY
        || w == INSN_DSB_ISHST
        || (w & 0xffdf_fc1f) == 0xd61f_0000
        || (w & 0xffc0_0000) == 0xf940_0000
        || (w & 0xffe0_0000) == 0xf840_0000
        || (w & 0x3fff_fc00) == 0x08df_fc00
        || (w & 0xffff_ffe0) == 0xd53b_e040
        || (w & 0xffff_ffe0) == 0xd280_0000
        || matches!(w & 0xffff_fc00, 0x0e02_3c00 | 0x5e02_0400)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Range {
    pub lo: u64,
    pub hi: u64,
}

pub const MAX_RANGES: usize = 2048;

/// Executable Mach-O instruction ranges outside the shared cache (protected by caller's lock).
/// When the table fills, untracked code falls back to per-instruction emulation cleanly.
pub struct CodeRanges {
    pub ranges: [Range; MAX_RANGES],
    pub count: usize,
}

impl CodeRanges {
    pub const fn new() -> Self {
        Self { ranges: [Range { lo: 0, hi: 0 }; MAX_RANGES], count: 0 }
    }

    pub fn contains(&self, pc: u64) -> bool {
        for i in 0..self.count {
            let r = self.ranges[i];
            if pc >= r.lo && pc < r.hi {
                return true;
            }
        }
        false
    }

    pub fn add(&mut self, lo: u64, hi: u64) {
        let lo = (lo.wrapping_add(3)) & !3u64;
        let hi = hi & !3u64;
        if lo >= hi {
            return;
        }
        // Even a one-word gap between instruction sections can hold data.
        if self.count > 0 && self.ranges[self.count - 1].hi == lo {
            self.ranges[self.count - 1].hi = hi;
        } else if self.count < MAX_RANGES {
            self.ranges[self.count] = Range { lo, hi };
            self.count += 1;
        }
    }

    pub fn forget(&mut self, lo: u64, hi: u64) {
        if lo >= hi {
            return;
        }
        let lo = lo & !3u64;
        let hi = hi.wrapping_add(3) & !3u64;
        let mut i = 0;
        while i < self.count {
            let r = self.ranges[i];
            if r.lo >= hi || r.hi <= lo {
                i += 1;
                continue;
            }
            if r.lo < lo {
                if hi < r.hi && self.count < MAX_RANGES {
                    self.ranges[self.count] = Range { lo: hi, hi: r.hi };
                    self.count += 1;
                }
                self.ranges[i].hi = lo;
                i += 1;
            } else if hi < r.hi {
                self.ranges[i].lo = hi;
                i += 1;
            } else {
                self.count -= 1;
                self.ranges[i] = self.ranges[self.count];
            }
        }
    }

    pub fn copy(&mut self, src: u64, dst: u64, len: u64) {
        self.forget(dst, dst.saturating_add(len));
        if ((src ^ dst) & 3) != 0 {
            return;
        }
        let n = self.count;
        let src_end = src.saturating_add(len);
        for i in 0..n {
            let r = self.ranges[i];
            let lo = r.lo.max(src);
            let hi = r.hi.min(src_end);
            if lo < hi {
                self.add(lo - src + dst, hi - src + dst);
            }
        }
    }
}

/// Calls `each(lo, hi)` for every section of instructions of the arm64 Mach-O image whose header is
/// mapped at `header` with `len` bytes of its file after it; skips `/usr/lib/system/libcorecrypto.dylib`
/// because its FIPS self-test hashes `__TEXT`.
///
/// # Safety
/// `[header, header + len)` must be readable memory.
pub unsafe fn each_code_section(header: u64, len: u64, mut each: impl FnMut(u64, u64)) {
    if len < 32 {
        return;
    }
    // SAFETY: caller guarantees `[header, header + len)` is readable.
    let h = unsafe { core::slice::from_raw_parts(header as *const u8, len as usize) };
    let u32_at = |o: usize| u32::from_le_bytes(h[o..o + size_of::<u32>()].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(h[o..o + size_of::<u64>()].try_into().unwrap());
    if u32_at(0) != 0xfeed_facf || u32_at(4) != 0x0100_000c {
        return; // MH_MAGIC_64, CPU_TYPE_ARM64
    }
    let ncmds = u32_at(16);
    let end = 32usize.saturating_add(u32_at(20) as usize);
    if end > h.len() {
        return;
    }
    const CORECRYPTO: &[u8] = b"/usr/lib/system/libcorecrypto.dylib\0";
    let mut cmd_at = 32usize;
    for _ in 0..ncmds {
        if cmd_at + 8 > end {
            break;
        }
        let cmd = u32_at(cmd_at);
        let size = u32_at(cmd_at + 4) as usize;
        if size < 8 || cmd_at + size > end {
            return;
        }
        if cmd == 0xd && size >= 24 {
            // LC_ID_DYLIB: FIPS self-test hashes __TEXT
            let name_off = u32_at(cmd_at + 8) as usize;
            if name_off >= 24
                && name_off + CORECRYPTO.len() <= size
                && &h[cmd_at + name_off..cmd_at + name_off + CORECRYPTO.len()] == CORECRYPTO
            {
                return;
            }
        }
        cmd_at += size;
    }
    let mut have_slide = false;
    let mut slide = 0u64;
    let mut at = 32usize;
    for _ in 0..ncmds {
        if at + 8 > end {
            break;
        }
        let cmd = u32_at(at);
        let size = u32_at(at + 4) as usize;
        if size < 8 || at + size > end {
            return;
        }
        if cmd == 0x19 && size >= 72 {
            // LC_SEGMENT_64
            if !have_slide && u64_at(at + 40) == 0 && u64_at(at + 48) != 0 {
                slide = header.wrapping_sub(u64_at(at + 24));
                have_slide = true;
            }
            let nsects = u32_at(at + 64) as usize;
            if have_slide {
                for s in 0..nsects {
                    let o = at + 72 + s * 80;
                    if o + 80 > at + size {
                        break;
                    }
                    let sect_addr = u64_at(o + 32).wrapping_add(slide);
                    let sect_size = u64_at(o + 40);
                    let flags = u32_at(o + 64);
                    let lo = sect_addr.wrapping_add(3) & !3u64;
                    let hi = sect_addr.wrapping_add(sect_size);
                    // S_ATTR_PURE_INSTRUCTIONS (0x80000000) or S_ATTR_SOME_INSTRUCTIONS (0x400)
                    if (flags & 0x8000_0400) != 0 && lo >= header && hi <= header.saturating_add(len) && lo < hi {
                        each(lo, hi);
                    }
                }
            }
        }
        at += size;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_form_rewrites_pauth_ldapr_cntpct_and_misc_v8() {
        let all = Lacks { address_pac: true, rcpc: true, cntpct: true, misc_v8: true, fphp: true };
        assert_eq!(plain_form(0xd65f_0fff, all), INSN_RET); // RETAB -> RET
        assert_eq!(plain_form(0xd65f_0bff, all), INSN_RET); // RETAA -> RET
        assert_eq!(plain_form(0xd71f_0909, all), 0xd61f_0100); // BRAA x8, x9 -> BR x8
        assert_eq!(plain_form(0xd73f_0909, all), 0xd63f_0100); // BLRAA x8, x9 -> BLR x8
        assert_eq!(plain_form(0xdac1_43e0, all), INSN_NOP); // XPACI x0 -> NOP
        assert_eq!(plain_form(0xdac1_47e0, all), INSN_NOP); // XPACD x0 -> NOP
        assert_eq!(plain_form(0xdac1_0020, all), INSN_NOP); // PACIA x0, x1 -> NOP
        assert_eq!(plain_form(0xf820_0420, all), 0xf940_0020); // LDRAA x0, [x1] -> LDR x0, [x1]
        assert_eq!(plain_form(0x38bf_c020, all), 0x08df_fc20); // LDAPRB w0, [x1] -> LDARB w0, [x1]
        assert_eq!(plain_form(0xf8bf_c020, all), 0xc8df_fc20); // LDAPR x0, [x1] -> LDAR x0, [x1]
        assert_eq!(plain_form(0xd53b_e025, all), 0xd53b_e045); // MRS x5, CNTPCT_EL0 -> CNTVCT_EL0
        assert_eq!(plain_form(0xd503_30ff, all), INSN_DSB_SY); // SB -> DSB SY
        assert_eq!(plain_form(0xd53b_42aa, all), 0xd280_000a); // MRS x10, DIT -> MOVZ x10, #0
        assert!(is_plain(plain_form(0xd65f_0fff, all)));
        assert!(is_plain(plain_form(0xd53b_e025, all)));
        assert!(is_plain(plain_form(0xf8bf_c020, all)));
    }

    #[test]
    fn half_moves_use_native_lane_zero_without_truncating_other_forms() {
        let missing = Lacks { fphp: true, ..Default::default() };
        for (op, native) in [(0x1ee6_0000, 0x0e02_3c00), (0x9ee6_0000, 0x0e02_3c00), (0x1ee0_4000, 0x5e02_0400)] {
            for regs in 0..1024 {
                assert_eq!(plain_form(op | regs, missing), native | regs);
                assert!(is_plain(native | regs));
                assert_eq!(plain_form(op | regs, Lacks::default()), 0);
            }
        }
        // A GP source needs masking. Neither it nor a single-precision move is this fast path.
        assert_eq!(plain_form(0x1ee7_0023, missing), 0);
        assert_eq!(plain_form(0x1e20_4167, missing), 0);
    }

    #[test]
    fn code_ranges_add_forget_and_copy() {
        let mut r = CodeRanges::new();
        r.add(0x1000, 0x2000);
        r.add(0x2000, 0x3000);
        assert_eq!(r.count, 1);
        assert!(r.contains(0x1500));
        r.forget(0x1800, 0x2200);
        assert!(r.contains(0x17fc));
        assert!(!r.contains(0x1800));
        assert!(!r.contains(0x21fc));
        assert!(r.contains(0x2200));
        r.copy(0x1000, 0x8000, 0x2000);
        assert!(r.contains(0x87fc));
        assert!(!r.contains(0x8800));
        assert!(r.contains(0x9200));
    }
}
