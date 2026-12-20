// SPDX-License-Identifier: GPL-3.0-or-later

//! On-demand ARMv8.0 LL/SC & RCpc2 stub emitter for CPUs lacking `HWCAP_ATOMICS` / `HWCAP_ILRCPC`
//! (such as Qualcomm SM6125 / Xiaomi Mi A3).
//!
//! Branching to a nearby stub avoids repeated `SIGILL` traps at hot atomic sites. A stub must
//! preserve the guest's non-result registers, `NZCV`, and the 128-byte Apple arm64e red zone.

use crate::pacga;

/// Maximum encoded stub size in bytes (32 A64 instructions = 128 bytes).
pub const MAX_STUB_BYTES: usize = 128;

const SP: u32 = 31;
const ZR: u32 = 31;

/// Stack frame: 128-byte Apple arm64e red zone + 64 bytes for saving `x0..x7`.
const FRAME: u32 = 128 + 64;

const CLREX: u32 = 0xd503_3f5f;
const DMB_ISH: u32 = 0xd503_3bbf;
const DMB_ISHLD: u32 = 0xd503_39bf;

const fn sub_sp(imm: u32) -> u32 {
    0xd100_03ff | ((imm & 0xfff) << 10)
}
const fn add_sp(imm: u32) -> u32 {
    0x9100_03ff | ((imm & 0xfff) << 10)
}
const fn add_imm(rd: u32, rn: u32, imm: u32) -> u32 {
    0x9100_0000 | ((imm & 0xfff) << 10) | (rn << 5) | rd
}
const fn stp(rt: u32, rt2: u32, rn: u32, off: u32) -> u32 {
    0xa900_0000 | (((off / 8) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt
}
const fn ldp(rt: u32, rt2: u32, rn: u32, off: u32) -> u32 {
    0xa940_0000 | (((off / 8) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt
}
const fn ldr_sp(rt: u32, off: u32) -> u32 {
    0xf940_03e0 | (((off / 8) & 0xfff) << 10) | rt
}
const fn str_sp(rt: u32, off: u32) -> u32 {
    0xf900_03e0 | (((off / 8) & 0xfff) << 10) | rt
}
const fn movz0(rd: u32) -> u32 {
    0xd280_0000 | rd
}
const fn mov_x(rd: u32, rm: u32) -> u32 {
    0xaa00_03e0 | (rm << 16) | rd
}
const fn mov_w(rd: u32, rm: u32) -> u32 {
    0x2a00_03e0 | (rm << 16) | rd
}
const fn uxtb(rd: u32, rn: u32) -> u32 {
    0x5300_1c00 | (rn << 5) | rd
}
const fn uxth(rd: u32, rn: u32) -> u32 {
    0x5300_3c00 | (rn << 5) | rd
}
const fn sxtb_x(rd: u32, rn: u32) -> u32 {
    0x9340_1c00 | (rn << 5) | rd
}
const fn sxth_x(rd: u32, rn: u32) -> u32 {
    0x9340_3c00 | (rn << 5) | rd
}
const fn sxtw_x(rd: u32, rn: u32) -> u32 {
    0x9340_7c00 | (rn << 5) | rd
}
const fn add_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8b00_0000 | (rm << 16) | (rn << 5) | rd
}
const fn bic_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8a20_0000 | (rm << 16) | (rn << 5) | rd
}
const fn eor_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0xca00_0000 | (rm << 16) | (rn << 5) | rd
}
const fn orr_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0xaa00_0000 | (rm << 16) | (rn << 5) | rd
}
const fn cmp_x(rn: u32, rm: u32) -> u32 {
    0xeb00_001f | (rm << 16) | (rn << 5)
}
const fn csel_x(rd: u32, rn: u32, rm: u32, cond: u32) -> u32 {
    0x9a80_0000 | (rm << 16) | (cond << 12) | (rn << 5) | rd
}
const fn mrs_nzcv(rd: u32) -> u32 {
    0xd53b_4200 | rd
}
const fn msr_nzcv(rn: u32) -> u32 {
    0xd51b_4200 | rn
}
const fn ldxr(size: u32, acq: u32, rt: u32, rn: u32) -> u32 {
    (size << 30) | 0x085f_7c00 | (acq << 15) | (rn << 5) | rt
}
const fn stxr(size: u32, rel: u32, ws: u32, rt: u32, rn: u32) -> u32 {
    (size << 30) | 0x0800_7c00 | (ws << 16) | (rel << 15) | (rn << 5) | rt
}
const fn ldxp(is_64: u32, acq: u32, rt: u32, rt2: u32, rn: u32) -> u32 {
    (is_64 << 30) | 0x887f_0000 | (acq << 15) | (rt2 << 10) | (rn << 5) | rt
}
const fn stxp(is_64: u32, rel: u32, ws: u32, rt: u32, rt2: u32, rn: u32) -> u32 {
    (is_64 << 30) | 0x8820_0000 | (ws << 16) | (rel << 15) | (rt2 << 10) | (rn << 5) | rt
}
const fn cbnz_w(rt: u32, delta_bytes: i32) -> u32 {
    0x3500_0000 | ((((delta_bytes >> 2) as u32) & 0x7_ffff) << 5) | rt
}
const fn cbnz_x(rt: u32, delta_bytes: i32) -> u32 {
    0xb500_0000 | ((((delta_bytes >> 2) as u32) & 0x7_ffff) << 5) | rt
}
const fn b_rel(delta_bytes: i32) -> u32 {
    0x1400_0000 | (((delta_bytes >> 2) as u32) & 0x03ff_ffff)
}

/// True when `insn` is an ARMv8.1 LSE atomic supported by [`emit_stub_into`].
pub fn is_lse(insn: u32) -> bool {
    if (insn & 0x3fa0_7c00) == 0x08a0_7c00 {
        return true; // CAS / CASB / CASH
    }
    if (insn & 0xbfa0_7c00) == 0x0820_7c00 {
        let rs = (insn >> 16) & 31;
        let rt = insn & 31;
        return (rs & 1) == 0 && (rt & 1) == 0; // CASP
    }
    if (insn & 0x3f20_0c00) == 0x3820_0000 {
        let op = (insn >> 12) & 0xf;
        return op <= 8; // LDADD..LDUMIN, SWP
    }
    false
}

/// True when `insn` is an ARMv8.4 RCpc2 `LDAPUR*` / `STLUR*` instruction supported by [`emit_stub_into`].
pub fn is_ilrcpc(insn: u32) -> bool {
    if (insn & 0x3f20_0c00) != 0x1900_0000 {
        return false;
    }
    let size = (insn >> 30) & 3;
    let opc = (insn >> 22) & 3;
    matches!((size, opc), (0..=3, 0 | 1) | (0..=2, 2) | (0 | 1, 3))
}

struct Buf<'a> {
    out: &'a mut [u32; MAX_STUB_BYTES / 4],
    len: usize,
}

impl<'a> Buf<'a> {
    fn new(out: &'a mut [u32; MAX_STUB_BYTES / 4]) -> Self {
        Self { out, len: 0 }
    }
    fn push(&mut self, w: u32) -> Option<()> {
        if self.len >= self.out.len() {
            return None;
        }
        self.out[self.len] = w;
        self.len += 1;
        Some(())
    }
    fn load_reg(&mut self, dst: u32, reg: u32, saved: u32) -> Option<()> {
        if reg == ZR {
            self.push(movz0(dst))
        } else if reg < saved {
            self.push(ldr_sp(dst, reg * 8))
        } else {
            self.push(mov_x(dst, reg))
        }
    }
    fn load_addr(&mut self, dst: u32, rn: u32, saved: u32) -> Option<()> {
        if rn == SP {
            self.push(add_imm(dst, SP, FRAME))
        } else {
            self.load_reg(dst, rn, saved)
        }
    }
    fn store_result(&mut self, reg: u32, src: u32, saved: u32) -> Option<()> {
        if reg == ZR {
            return Some(());
        }
        if reg < saved {
            self.push(str_sp(src, reg * 8))
        } else {
            self.push(mov_x(reg, src))
        }
    }
    fn zero_extend(&mut self, reg: u32, size: u32) -> Option<()> {
        match size {
            0 => self.push(uxtb(reg, reg)),
            1 => self.push(uxth(reg, reg)),
            2 => self.push(mov_w(reg, reg)),
            _ => Some(()),
        }
    }
    fn sign_extend(&mut self, reg: u32, size: u32) -> Option<()> {
        match size {
            0 => self.push(sxtb_x(reg, reg)),
            1 => self.push(sxth_x(reg, reg)),
            2 => self.push(sxtw_x(reg, reg)),
            _ => Some(()),
        }
    }
}

/// Emits a self-contained ARMv8.0 stub at `at` for LSE atomic or RCpc2 instruction `insn` from `site`,
/// ending with `B (site + 4)`. Returns the number of 32-bit words written, or `None` if unsupported
/// or if `B (site + 4)` is out of ±128 MiB branch range.
pub fn emit_stub_into(out: &mut [u32; MAX_STUB_BYTES / 4], at: u64, site: u64, insn: u32) -> Option<usize> {
    let mut b = Buf::new(out);

    if (insn & 0x3fa0_7c00) == 0x08a0_7c00 {
        // CAS / CASB / CASH: save x0..x5 (6 regs)
        let size = (insn >> 30) & 3;
        let acq = (insn >> 22) & 1;
        let rel = (insn >> 15) & 1;
        let rs = (insn >> 16) & 31;
        let rn = (insn >> 5) & 31;
        let rt = insn & 31;

        b.push(sub_sp(FRAME))?;
        b.push(stp(0, 1, SP, 0))?;
        b.push(stp(2, 3, SP, 16))?;
        b.push(stp(4, 5, SP, 32))?;

        b.load_addr(0, rn, 6)?; // x0 = addr
        b.load_reg(1, rs, 6)?; // x1 = expected (cmp)
        b.zero_extend(1, size)?;
        b.load_reg(2, rt, 6)?; // x2 = desired (new)

        let retry = b.len;
        b.push(ldxr(size, acq, 3, 0))?; // x3 = old (zero-extended)
        b.push(eor_x(4, 3, 1))?; // x4 = old ^ cmp (no flags!)
        b.push(cbnz_x(4, 16))?; // if != 0 -> mismatch (skip stxr, cbnz, b)
        b.push(stxr(size, rel, 4, 2, 0))?;
        b.push(cbnz_w(4, -((b.len - retry) as i32 * 4)))?;
        b.push(b_rel(8))?; // -> done (skip clrex)
        b.push(CLREX)?; // mismatch: clear exclusive monitor

        b.store_result(rs, 3, 6)?;

        b.push(ldp(4, 5, SP, 32))?;
        b.push(ldp(2, 3, SP, 16))?;
        b.push(ldp(0, 1, SP, 0))?;
        b.push(add_sp(FRAME))?;
        let ret_b = pacga::branch_to(at + (b.len as u64) * 4, site.wrapping_add(4))?;
        b.push(ret_b)?;
        return Some(b.len);
    }

    if (insn & 0xbfa0_7c00) == 0x0820_7c00 {
        // CASP: save x0..x7 (8 regs)
        let is_64 = (insn >> 30) & 1;
        let acq = (insn >> 22) & 1;
        let rel = (insn >> 15) & 1;
        let rs = (insn >> 16) & 31;
        let rn = (insn >> 5) & 31;
        let rt = insn & 31;
        if (rs & 1) != 0 || (rt & 1) != 0 {
            return None;
        }

        b.push(sub_sp(FRAME))?;
        b.push(stp(0, 1, SP, 0))?;
        b.push(stp(2, 3, SP, 16))?;
        b.push(stp(4, 5, SP, 32))?;
        b.push(stp(6, 7, SP, 48))?;

        b.load_addr(0, rn, 8)?; // x0 = addr
        b.load_reg(6, rs, 8)?; // x6 = cmp0
        b.load_reg(7, rs + 1, 8)?; // x7 = cmp1
        b.load_reg(3, rt, 8)?; // x3 = new0
        b.load_reg(4, rt + 1, 8)?; // x4 = new1
        if is_64 == 0 {
            b.push(mov_w(6, 6))?;
            b.push(mov_w(7, 7))?;
        }

        let retry = b.len;
        b.push(ldxp(is_64, acq, 1, 2, 0))?; // x1, x2 = old0, old1
        b.push(eor_x(5, 1, 6))?;
        b.push(cbnz_x(5, 20))?; // mismatch -> validate old pair
        b.push(eor_x(5, 2, 7))?;
        b.push(cbnz_x(5, 12))?; // mismatch -> validate old pair
        b.push(stxp(is_64, rel, 5, 3, 4, 0))?;
        b.push(b_rel(8))?; // test the store status on either path
                           // On ARMv8.0 the two 64-bit halves of LDXP can come from different writes. A successful
                           // exclusive store of the observed pair validates it even when the compare failed.
        b.push(stxp(is_64, 0, 5, 1, 2, 0))?;
        b.push(cbnz_w(5, -((b.len - retry) as i32 * 4)))?;

        b.store_result(rs, 1, 8)?;
        b.store_result(rs + 1, 2, 8)?;

        b.push(ldp(6, 7, SP, 48))?;
        b.push(ldp(4, 5, SP, 32))?;
        b.push(ldp(2, 3, SP, 16))?;
        b.push(ldp(0, 1, SP, 0))?;
        b.push(add_sp(FRAME))?;
        let ret_b = pacga::branch_to(at + (b.len as u64) * 4, site.wrapping_add(4))?;
        b.push(ret_b)?;
        return Some(b.len);
    }

    if (insn & 0x3f20_0c00) == 0x3820_0000 {
        // LDADD / LDCLR / LDEOR / LDSET / LDSMAX / LDSMIN / LDUMAX / LDUMIN / SWP
        let op = (insn >> 12) & 0xf;
        if op > 8 {
            return None;
        }
        let size = (insn >> 30) & 3;
        let rt = insn & 31;
        let acq = if rt == ZR { 0 } else { (insn >> 23) & 1 };
        let rel = (insn >> 22) & 1;
        let rs = (insn >> 16) & 31;
        let rn = (insn >> 5) & 31;
        let uses_flags = (4..=7).contains(&op);

        b.push(sub_sp(FRAME))?;
        b.push(stp(0, 1, SP, 0))?;
        b.push(stp(2, 3, SP, 16))?;
        b.push(stp(4, 5, SP, 32))?;

        if uses_flags {
            b.push(mrs_nzcv(5))?;
        }
        b.load_addr(0, rn, 6)?; // x0 = addr
        b.load_reg(1, rs, 6)?; // x1 = arg
        if op == 4 || op == 5 {
            b.sign_extend(1, size)?;
        } else if op == 6 || op == 7 {
            b.zero_extend(1, size)?;
        }

        let retry = b.len;
        b.push(ldxr(size, acq, 2, 0))?; // x2 = old (zero-extended)
        match op {
            0 => b.push(add_x(3, 2, 1))?,
            1 => b.push(bic_x(3, 2, 1))?,
            2 => b.push(eor_x(3, 2, 1))?,
            3 => b.push(orr_x(3, 2, 1))?,
            4 => {
                // LDSMAX
                b.sign_extend(2, size)?;
                b.push(cmp_x(2, 1))?;
                b.push(csel_x(3, 2, 1, 12))?; // GT
            }
            5 => {
                // LDSMIN
                b.sign_extend(2, size)?;
                b.push(cmp_x(2, 1))?;
                b.push(csel_x(3, 2, 1, 11))?; // LT
            }
            6 => {
                // LDUMAX
                b.push(cmp_x(2, 1))?;
                b.push(csel_x(3, 2, 1, 8))?; // HI
            }
            7 => {
                // LDUMIN
                b.push(cmp_x(2, 1))?;
                b.push(csel_x(3, 2, 1, 3))?; // LO
            }
            8 => b.push(mov_x(3, 1))?, // SWP
            _ => return None,
        }
        b.push(stxr(size, rel, 4, 3, 0))?;
        b.push(cbnz_w(4, -((b.len - retry) as i32 * 4)))?;

        if op == 4 || op == 5 {
            b.zero_extend(2, size)?;
        }
        if uses_flags {
            b.push(msr_nzcv(5))?;
        }
        b.store_result(rt, 2, 6)?;

        b.push(ldp(4, 5, SP, 32))?;
        b.push(ldp(2, 3, SP, 16))?;
        b.push(ldp(0, 1, SP, 0))?;
        b.push(add_sp(FRAME))?;
        let ret_b = pacga::branch_to(at + (b.len as u64) * 4, site.wrapping_add(4))?;
        b.push(ret_b)?;
        return Some(b.len);
    }

    if is_ilrcpc(insn) {
        // LDUR*/STUR* have the same size, opc (including sign extension), imm9 and register
        // fields as LDAPUR*/STLUR*. Use the original SP directly, avoiding any scratch spills
        // that could alias a negative offset from SP.
        let unscaled = (insn & !0x3f00_0000) | 0x3800_0000;
        if (insn >> 22) & 3 == 0 {
            b.push(DMB_ISH)?;
            b.push(unscaled)?;
        } else {
            b.push(unscaled)?;
            b.push(DMB_ISHLD)?;
        }
        let ret_b = pacga::branch_to(at + (b.len as u64) * 4, site.wrapping_add(4))?;
        b.push(ret_b)?;
        return Some(b.len);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_and_emits_all_lse_and_ilrcpc_families() {
        let samples = [
            0xc8e1_fc02, // casal x1, x2, [x0]
            0x08e1_fc02, // casalb w1, w2, [x0]
            0x48e1_fc02, // casalh w1, w2, [x0]
            0x88e1_fc02, // casal w1, w2, [x0]
            0x4866_fca8, // caspal x6, x7, x8, x9, [x5]
            0x0860_fc02, // caspal w0, w1, w2, w3, [x0]
            0xf8e1_0003, // ldaddal x1, x3, [x0]
            0xf8e1_1003, // ldclral x1, x3, [x0]
            0xf8e1_2003, // ldeoral x1, x3, [x0]
            0xf8e1_3003, // ldsetal x1, x3, [x0]
            0xf8e1_4003, // ldsmaxal x1, x3, [x0]
            0xf8e1_5003, // ldsminal x1, x3, [x0]
            0xf8e1_6003, // ldumaxal x1, x3, [x0]
            0xf8e1_7003, // lduminal x1, x3, [x0]
            0xf8e1_8003, // swpal x1, x3, [x0]
            0xb861_03ff, // staddl w1, [sp] (Rt=31, Rn=sp)
            0xd940_8020, // ldapur x0, [x1, #8]
            0xd91f_8020, // stlur x0, [x1, #-8]
            0x1980_4020, // ldapursb x0, [x1, #4]
            0x59c0_2020, // ldapursh w0, [x1, #2]
        ];
        for insn in samples {
            assert!(is_lse(insn) || is_ilrcpc(insn), "expected recognized: {insn:#x}");
            let mut buf = [0u32; MAX_STUB_BYTES / 4];
            let site = 0x1_8000_1000u64;
            let at = 0x1_8010_0000u64;
            let words = emit_stub_into(&mut buf, at, site, insn).expect("stub emit");
            assert!((3..=MAX_STUB_BYTES / 4).contains(&words), "unexpected len {words} for {insn:#x}");
            // Last instruction must branch to site + 4.
            let last_pc = at + ((words - 1) as u64) * 4;
            assert_eq!(pacga::decode_b(last_pc, buf[words - 1]), Some(site + 4));
        }
    }

    #[test]
    fn caspal_validates_mismatch_and_retries_both_exclusive_stores() {
        // Assembled independently for CASPAL x6, x7, x8, x9, [x5].
        let mut buf = [0; MAX_STUB_BYTES / 4];
        let words = emit_stub_into(&mut buf, 0x2000, 0x1000, 0x4866_fca8).unwrap();
        let retry = buf[..words].iter().position(|&w| w == 0xc87f_8801).unwrap(); // ldaxp x1, x2, [x0]
        assert_eq!(
            buf[retry + 1..retry + 9],
            [
                0xca06_0025, // eor x5, x1, x6
                0xb500_00a5, // cbnz x5, +20
                0xca07_0045, // eor x5, x2, x7
                0xb500_0065, // cbnz x5, +12
                0xc825_9003, // stlxp w5, x3, x4, [x0]
                0x1400_0002, // b +8
                0xc825_0801, // stxp w5, x1, x2, [x0]
                0x35ff_ff05, // cbnz w5, -32
            ]
        );
    }

    #[test]
    fn rcpc2_preserves_unscaled_operands_without_stack_spills() {
        let mut buf = [0; MAX_STUB_BYTES / 4];
        for (insn, expected) in [
            (0xd940_8020, [0xf840_8020, DMB_ISHLD]), // ldur x0, [x1, #8]
            (0xd914_03e0, [DMB_ISH, 0xf814_03e0]),   // stur x0, [sp, #-192]
            (0x1980_4020, [0x3880_4020, DMB_ISHLD]), // ldursb x0, [x1, #4]
            (0x59c0_2020, [0x78c0_2020, DMB_ISHLD]), // ldursh w0, [x1, #2]
        ] {
            assert_eq!(emit_stub_into(&mut buf, 0x2000, 0x1000, insn), Some(3));
            assert_eq!(buf[..2], expected);
        }
    }

    #[test]
    fn rejects_non_lse_and_odd_casp_registers() {
        assert!(!is_lse(0xd503_201f)); // NOP
        assert!(!is_lse(0x4861_fc02)); // odd Rs in CASP
        assert!(!is_ilrcpc(0xd503_201f));
        let mut buf = [0u32; MAX_STUB_BYTES / 4];
        assert!(emit_stub_into(&mut buf, 0x1_8010_0000, 0x1_8000_1000, 0xd503_201f).is_none());
    }
}
