// SPDX-License-Identifier: MIT
//! Hosted memory and system instructions. Register-only operations are shared with iKernel.
#[path = "arm64_emu_a13.rs"]
mod registers;
use super::{prepare_addr, AddrMode, EmuClass, EmuResult, MemFault, MemFaultKind, MemoryOps};
pub use registers::emulate_fp16;
use registers::{bits, emulate_registers, xget, xset};
#[cfg(test)]
use registers::{FPCR_FZ16, FPSR_IDC, FPSR_IOC, FPSR_IXC, FPSR_QC};
use xnuhost_abi::XhUserState;
#[cfg(test)]
use xnuhost_abi::XhVreg;
#[inline]
fn xsp(s: &XhUserState, r: usize) -> u64 {
    if r == 31 {
        s.sp
    } else {
        s.x[r]
    }
}

// ---- FEAT_LRCPC2 / FEAT_LOR (LDAPUR*, STLUR*, LDLAR*, STLLR*) ------------------------------------------------------

fn rcpc2_valid(i: u32) -> bool {
    if (i & 0x3f20_0c00) == 0x1900_0000 {
        let size = i >> 30;
        let opc = bits(i, 23, 22);
        return !(opc >= 2 && (size == 3 || (size == 2 && opc == 3)));
    }
    (i & 0x3fff_fc00) == 0x08df_7c00 || (i & 0x3fff_fc00) == 0x089f_7c00
}

fn rcpc2_run(s: &mut XhUserState, mem: &mut impl MemoryOps, mode: AddrMode, i: u32) -> EmuResult {
    let size = i >> 30;
    let bytes = 1u64 << size;
    let rn = bits(i, 9, 5) as usize;
    let rt = bits(i, 4, 0) as usize;
    let mut eff_va = xsp(s, rn);

    let (is_load, sx, to32) = if (i & 0x3fff_fc00) == 0x08df_7c00 {
        (true, false, false) // LDLAR{B,H}
    } else if (i & 0x3fff_fc00) == 0x089f_7c00 {
        (false, false, false) // STLLR{B,H}
    } else {
        // LDAPUR* / STLUR*
        let imm9 = bits(i, 20, 12) as i32;
        let off = ((imm9 << 23) >> 23) as i64;
        eff_va = eff_va.wrapping_add(off as u64);
        let opc = bits(i, 23, 22);
        match opc {
            0 => (false, false, false), // STLUR*
            1 => (true, false, false),  // LDAPUR*
            2 => (true, true, false),   // LDAPURS{B,H,W} -> 64-bit
            _ => (true, true, true),    // LDAPURS{B,H} -> 32-bit
        }
    };

    // Unaligned LSE2-crossing-16B check matching laurel_a64emu.c (aligned or within 16B block succeeds).
    if (eff_va & (bytes - 1)) != 0 && (eff_va & 15) + bytes > 16 {
        return EmuResult::Fault(MemFault { kind: MemFaultKind::Align, va: eff_va, write: !is_load });
    }
    let addr = match prepare_addr(eff_va, bytes, false, !is_load, mode) {
        Ok(a) => a,
        Err(f) => return EmuResult::Fault(f),
    };
    if is_load {
        let loaded = match size {
            0 => mem.read_u8(addr).map(u64::from),
            1 => mem.read_u16(addr).map(u64::from),
            2 => mem.read_u32(addr).map(u64::from),
            _ => mem.read_u64(addr),
        };
        let mut val = match loaded {
            Ok(v) => v,
            Err(mut f) => {
                f.va = eff_va;
                f.write = false;
                return EmuResult::Fault(f);
            }
        };
        if sx {
            let sh = 64 - (8 << size);
            val = (((val << sh) as i64) >> sh) as u64;
            if to32 {
                val &= 0xffff_ffff;
            }
        }
        xset(s, rt, val);
    } else {
        let v = xget(s, rt);
        let res = match size {
            0 => mem.write_u8(addr, v as u8),
            1 => mem.write_u16(addr, v as u16),
            2 => mem.write_u32(addr, v as u32),
            _ => mem.write_u64(addr, v),
        };
        if let Err(mut f) = res {
            f.va = eff_va;
            f.write = true;
            return EmuResult::Fault(f);
        }
    }
    s.pc = s.pc.wrapping_add(4);
    EmuResult::Handled(EmuClass::A13Ext)
}

// ---- System instructions (MRS/MSR DIT, SB, MRS S3_6_C15_C1_5) ------------------------------------------------------

const MRS_DIT: u32 = 0xd53b_42a0;
const MSR_DIT: u32 = 0xd51b_42a0;
const MRS_APPL_C15: u32 = 0xd53e_f1a0; // S3_6_C15_C1_5

fn sys_valid(i: u32) -> bool {
    (i & 0xffff_ffe0) == MRS_DIT
        || (i & 0xffff_ffe0) == MSR_DIT
        || (i & 0xffff_ffe0) == MRS_APPL_C15
        || (i & 0xffff_feff) == 0xd503_405f // MSR DIT, #0/#1
        || i == 0xd503_30ff // SB
}

/// Emulates A13 (ARMv8.1–v8.4) user instructions not already handled by the PAC/LSE/LDAPR fast paths.
/// Advances `state.pc` by 4 on `EmuResult::Handled(_)`; leaves `state` untouched on `Fault` or `Unhandled`.
pub fn emulate(state: &mut XhUserState, mem: &mut impl MemoryOps, mode: AddrMode, insn: u32) -> EmuResult {
    if let Some(fp16) = emulate_registers(state, insn) {
        return EmuResult::Handled(if fp16 { EmuClass::Fp16 } else { EmuClass::A13Ext });
    }
    if rcpc2_valid(insn) {
        return rcpc2_run(state, mem, mode, insn);
    }
    if sys_valid(insn) {
        if (insn & 0xffff_ffe0) == MRS_DIT || (insn & 0xffff_ffe0) == MRS_APPL_C15 {
            xset(state, bits(insn, 4, 0) as usize, 0);
        }
        state.pc = state.pc.wrapping_add(4);
        return EmuResult::Handled(EmuClass::A13Ext);
    }
    EmuResult::Unhandled
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct SimpleMem {
        bytes: BTreeMap<u64, u8>,
        ro_lo: u64,
        ro_hi: u64,
    }

    impl SimpleMem {
        fn new() -> Self {
            Self { bytes: BTreeMap::new(), ro_lo: 0, ro_hi: 0 }
        }
        fn put(&mut self, addr: u64, data: &[u8]) {
            for (i, &b) in data.iter().enumerate() {
                self.bytes.insert(addr + i as u64, b);
            }
        }
        fn read_n(&self, addr: u64, out: &mut [u8]) -> Result<(), MemFault> {
            for (i, slot) in out.iter_mut().enumerate() {
                let Some(&b) = self.bytes.get(&(addr + i as u64)) else {
                    return Err(MemFault { kind: MemFaultKind::Fault, va: addr, write: false });
                };
                *slot = b;
            }
            Ok(())
        }
        fn write_n(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
            for i in 0..data.len() as u64 {
                let a = addr + i;
                if a >= self.ro_lo && a < self.ro_hi {
                    return Err(MemFault { kind: MemFaultKind::Fault, va: addr, write: true });
                }
            }
            for (i, &b) in data.iter().enumerate() {
                self.bytes.insert(addr + i as u64, b);
            }
            Ok(())
        }
    }

    impl MemoryOps for SimpleMem {
        fn read_u8(&mut self, addr: u64) -> Result<u8, MemFault> {
            let mut b = [0u8; 1];
            self.read_n(addr, &mut b)?;
            Ok(b[0])
        }
        fn read_u16(&mut self, addr: u64) -> Result<u16, MemFault> {
            let mut b = [0u8; 2];
            self.read_n(addr, &mut b)?;
            Ok(u16::from_le_bytes(b))
        }
        fn read_u32(&mut self, addr: u64) -> Result<u32, MemFault> {
            let mut b = [0u8; 4];
            self.read_n(addr, &mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn read_u64(&mut self, addr: u64) -> Result<u64, MemFault> {
            let mut b = [0u8; 8];
            self.read_n(addr, &mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn write_u8(&mut self, addr: u64, val: u8) -> Result<(), MemFault> {
            self.write_n(addr, &[val])
        }
        fn write_u16(&mut self, addr: u64, val: u16) -> Result<(), MemFault> {
            self.write_n(addr, &val.to_le_bytes())
        }
        fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), MemFault> {
            self.write_n(addr, &val.to_le_bytes())
        }
        fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), MemFault> {
            self.write_n(addr, &val.to_le_bytes())
        }
    }

    #[test]
    fn fjcvtzs_edge_cases() {
        let mut mem = SimpleMem::new();
        let mode = AddrMode::User { va_limit: 0x7e_0000_0000 };
        let insn = 0x1e7e_0020u32; // fjcvtzs w0, d1

        let mut run_case = |d1: f64| -> (u64, u64, u32) {
            let mut s = XhUserState { pc: 0x1000, pstate: 0xfu64 << 28, ..Default::default() };
            s.x[0] = u64::MAX;
            s.v[1].lo = d1.to_bits();
            assert_eq!(emulate(&mut s, &mut mem, mode, insn), EmuResult::Handled(EmuClass::A13Ext));
            assert_eq!(s.pc, 0x1004);
            (s.x[0], (s.pstate >> 28) & 0xf, s.fpsr)
        };

        // +0.0: exact -> Wd = 0, Z = 1 (NZCV = 0b0100), no flags
        assert_eq!(run_case(0.0), (0, 0b0100, 0));
        // -0.0: NOT exact JS int -> Wd = 0, Z = 0, no flags
        assert_eq!(run_case(-0.0), (0, 0b0000, 0));
        // Exact negative integer -42 -> 0xffff_ffd6, Z = 1, no flags
        assert_eq!(run_case(-42.0), (u64::from((-42i32) as u32), 0b0100, 0));
        // i32::MIN (-2^31): exact -> 0x8000_0000, Z = 1, no flags
        assert_eq!(run_case(-2147483648.0), (0x8000_0000, 0b0100, 0));
        // +2^31: out of signed 32-bit range -> mod 2^32 = 0x8000_0000, Z = 0, IOC
        assert_eq!(run_case(2147483648.0), (0x8000_0000, 0b0000, FPSR_IOC));
        // 2^32 + 5: mod 2^32 = 5, Z = 0, IOC
        assert_eq!(run_case(4294967301.0), (5, 0b0000, FPSR_IOC));
        // Fraction 3.5 -> 3, Z = 0, IXC
        assert_eq!(run_case(3.5), (3, 0b0000, FPSR_IXC));
        // NaN and +/-Inf -> 0, Z = 0, IOC
        assert_eq!(run_case(f64::NAN), (0, 0b0000, FPSR_IOC));
        assert_eq!(run_case(f64::INFINITY), (0, 0b0000, FPSR_IOC));
        assert_eq!(run_case(f64::NEG_INFINITY), (0, 0b0000, FPSR_IOC));
    }

    #[test]
    fn fcma_fcadd_and_fcmla_rotations() {
        let mut mem = SimpleMem::new();
        let mode = AddrMode::User { va_limit: 0x7e_0000_0000 };
        let pack2f = |a: f32, b: f32| u64::from(a.to_bits()) | (u64::from(b.to_bits()) << 32);

        // FCADD V0.2S, V1.2S, V2.2S, #90: (1, 2) + i*(3, 4) = (-3, 5)
        let mut s = XhUserState { pc: 0x2000, ..Default::default() };
        s.v[1].lo = pack2f(1.0, 2.0);
        s.v[2].lo = pack2f(3.0, 4.0);
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x2e82_e420), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0].lo, pack2f(-3.0, 5.0));
        assert_eq!(s.v[0].hi, 0);

        // FCADD V0.2S, V1.2S, V2.2S, #270: (1, 2) - i*(3, 4) = (5, -1)
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x2e82_f420), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0].lo, pack2f(5.0, -1.0));

        // FCMLA V0.2S, V1.2S, V2.2S, #rot for rot = 0, 90, 180, 270
        // V1 = (2, 3), V2 = (4, 5), V0 init = (10, 20)
        // rot 0:   (10 + 2*4, 20 + 2*5) = (18, 30)
        // rot 90:  (10 - 3*5, 20 + 3*4) = (-5, 32)
        // rot 180: (10 - 2*4, 20 - 2*5) = (2, 10)
        // rot 270: (10 + 3*5, 20 - 3*4) = (25, 8)
        let expected = [(0u32, 18.0f32, 30.0f32), (1, -5.0, 32.0), (2, 2.0, 10.0), (3, 25.0, 8.0)];
        for (rot, er, ei) in expected {
            s.v[0].lo = pack2f(10.0, 20.0);
            s.v[1].lo = pack2f(2.0, 3.0);
            s.v[2].lo = pack2f(4.0, 5.0);
            let insn = 0x2e82_c420 | (rot << 11);
            assert_eq!(emulate(&mut s, &mut mem, mode, insn), EmuResult::Handled(EmuClass::A13Ext));
            assert_eq!(s.v[0].lo, pack2f(er, ei), "rot={rot}");
        }

        // FCMLA V0.4S, V1.4S, V2.S[1], #90 (by-element, Q=1, size=2, H=1 -> idx=1, rot=1)
        s.v[0] = XhVreg { lo: pack2f(1.0, 1.0), hi: pack2f(2.0, 2.0) };
        s.v[1] = XhVreg { lo: pack2f(2.0, 3.0), hi: pack2f(4.0, 5.0) };
        s.v[2] = XhVreg { lo: pack2f(10.0, 10.0), hi: pack2f(6.0, 7.0) };
        let fcmla_elem = 0x6f82_3820; // Q=1, size=2, L=0, Rm=2, rot=1 (bits 14:13=01), H=1 (bit 11=1), Rn=1, Rd=0
        assert_eq!(emulate(&mut s, &mut mem, mode, fcmla_elem), EmuResult::Handled(EmuClass::A13Ext));
        // pair0: (1 - 3*7, 1 + 3*6) = (-20, 19); pair1: (2 - 5*7, 2 + 5*6) = (-33, 32)
        assert_eq!(s.v[0], XhVreg { lo: pack2f(-20.0, 19.0), hi: pack2f(-33.0, 32.0) });
    }

    #[test]
    fn fhm_dotprod_rdm_and_sha3() {
        let mut mem = SimpleMem::new();
        let mode = AddrMode::User { va_limit: 0x7e_0000_0000 };

        // 1. FHM: FMLAL V0.2S, V1.2H, V2.2H (0 + 1.0 * 2.0 = 2.0f) and FMLSL2 (subtract upper halves)
        let mut s = XhUserState { pc: 0x3000, ..Default::default() };
        s.v[1].lo = 0x3c00_3c00; // [1.0h, 1.0h]
        s.v[2].lo = 0x4000_4000; // [2.0h, 2.0h]
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x0e22_ec20), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0].lo, 0x4000_0000_4000_0000); // [2.0f, 2.0f]
                                                      // FMLSL V0.2S, V1.2H, V2.H[0] (by-element: 2.0f - 1.0h * 2.0h = 0.0f)
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x0f82_4020), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0].lo, 0);

        // 2. DOTPROD: SDOT vector (with signed negative bytes) and UDOT by-element
        s = XhUserState { pc: 0x3100, ..Default::default() };
        s.v[0].lo = 100;
        s.v[1].lo = 0xfe_02_ff_03; // [3, -1, 2, -2]
        s.v[2].lo = 0x01_04_02_05; // [5, 2, 4, 1] -> 15 - 2 + 8 - 2 = 19; +100 = 119
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x0e82_9420), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0].lo & 0xffff_ffff, 119);
        // UDOT V0.2S, V1.8B, V2.4B[1] (U=1, byelem, L=1 -> idx=1: 0x02020202)
        s.v[0].lo = 0;
        s.v[1].lo = 0x0101_0101_0202_0202;
        s.v[2].lo = 0x0303_0303_0000_0000; // idx 1 = [3,3,3,3]
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x2fa2_e020), EmuResult::Handled(EmuClass::A13Ext));
        // lane0: 4*(2*3)=24; lane1: 4*(1*3)=12
        assert_eq!(s.v[0].lo, 24 | (12u64 << 32));

        // 3. RDM: SQRDMLAH V0.8H, V1.8H, V2.8H and saturation setting FPSR.QC
        s = XhUserState { pc: 0x3200, ..Default::default() };
        s.v[1] = XhVreg { lo: 0x4000_4000_4000_4000, hi: 0x4000_4000_4000_4000 };
        s.v[2] = XhVreg { lo: 0x4000_4000_4000_4000, hi: 0x4000_4000_4000_4000 };
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x6e42_8420), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0], XhVreg { lo: 0x2000_2000_2000_2000, hi: 0x2000_2000_2000_2000 });
        assert_eq!(s.fpsr & FPSR_QC, 0);
        // Scalar SQRDMLAH H0, H1, H2 with (-32768 * -32768) -> saturates to 0x7fff and sets FPSR.QC
        s.v[0].lo = 0;
        s.v[1].lo = 0x8000;
        s.v[2].lo = 0x8000;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x7e42_8420), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0].lo, 0x7fff);
        assert_ne!(s.fpsr & FPSR_QC, 0);
        // Scalar SQRDMLSH H0, H1, H2: 0x2000 - (0x4000 * 0x4000 * 2 >> 16) = 0
        s.fpsr = 0;
        s.v[0].lo = 0x2000;
        s.v[1].lo = 0x4000;
        s.v[2].lo = 0x4000;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x7e42_8c20), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0].lo, 0);

        // 4. SHA3 & SHA512: EOR3, BCAX, XAR, RAX1, SHA512SU0, SHA512SU1, SHA512H, SHA512H2 (and SM4E rejected!)
        s = XhUserState { pc: 0x3300, ..Default::default() };
        s.v[1] = XhVreg { lo: 0xf0f0_f0f0_f0f0_f0f0, hi: 0x01 };
        s.v[2] = XhVreg { lo: 0x0f0f_0f0f_0f0f_0f0f, hi: 0x02 };
        s.v[3] = XhVreg { lo: 0x0000_0000_0000_0000, hi: 0x04 };
        // EOR3 V0, V1, V2, V3
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xce02_0c20), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0], XhVreg { lo: u64::MAX, hi: 0x07 });
        // BCAX V0, V1, V2, V3: V1 ^ (V2 & ~V3)
        s.v[3] = XhVreg { lo: 0x0f0f_0f0f_0000_0000, hi: 0x02 };
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xce22_0c20), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0], XhVreg { lo: 0xf0f0_f0f0_ffff_ffff, hi: 0x01 });
        // XAR V0.2D, V1.2D, V2.2D, #4: ROR(V1 ^ V2, 4)
        s.v[1] = XhVreg { lo: 0x10, hi: 0x20 };
        s.v[2] = XhVreg { lo: 0x00, hi: 0x00 };
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xce82_1020), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0], XhVreg { lo: 0x1, hi: 0x2 });
        // RAX1 V0.2D, V1.2D, V2.2D: V1 ^ ROL(V2, 1)
        s.v[1] = XhVreg { lo: 0x01, hi: 0x00 };
        s.v[2] = XhVreg { lo: 0x01, hi: 1u64 << 63 };
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xce62_8c20), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.v[0], XhVreg { lo: 0x03, hi: 0x01 });
        // SHA512SU0, SHA512SU1, SHA512H, SHA512H2 smoke check
        s.v[0] = XhVreg { lo: 1, hi: 2 };
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xcec0_8020), EmuResult::Handled(EmuClass::A13Ext)); // SHA512SU0
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xce62_8820), EmuResult::Handled(EmuClass::A13Ext)); // SHA512SU1
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xce62_8020), EmuResult::Handled(EmuClass::A13Ext)); // SHA512H
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xce62_8420), EmuResult::Handled(EmuClass::A13Ext)); // SHA512H2
                                                                                                        // SM4E (0xcec0_8420) must NOT be misclassified as SHA512!
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xcec0_8420), EmuResult::Unhandled);
    }

    #[test]
    fn advsimd_fp16_rcpc2_and_sysregs() {
        let mut mem = SimpleMem::new();
        let mode = AddrMode::User { va_limit: 0x7e_0000_0000 };
        let mut s = XhUserState { pc: 0x4000, ..Default::default() };

        // 1. AdvSIMD FP16: FMOV V0.4H, #1.0 (imm8 = 0x70 -> abc = 011, defgh = 10000 -> bits 18:16=3, 9:5=16)
        let fmov_v = 0x0f03_fe00u32; // Q=0, a=0,b=1,c=1 (0x3<<16), d=1,e=0,f=0,g=0,h=0 (0x10<<5)
        assert_eq!(emulate(&mut s, &mut mem, mode, fmov_v), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[0], XhVreg { lo: 0x3c00_3c00_3c00_3c00, hi: 0 });

        // FADD V1.4H, V0.4H, V0.4H -> 4x 2.0h (0x4000)
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x0e40_1401), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[1], XhVreg { lo: 0x4000_4000_4000_4000, hi: 0 });

        // FMLA V0.4H, V1.4H, V1.4H -> 1.0 + 2.0*2.0 = 5.0h (0x4500)
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x0e41_0c20), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[0], XhVreg { lo: 0x4500_4500_4500_4500, hi: 0 });

        // FCMEQ V2.4H, V0.4H, V0.4H -> all 0xffff
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x0e40_2402), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[2], XhVreg { lo: u64::MAX, hi: 0 });

        // Scalar FRINTN H3, H0 (1.5 -> 2.0)
        s.v[0].lo = 0x3e00; // 1.5
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee4_4003), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[3].lo, 0x4000); // 2.0

        // Scalar FCCMP H0, H1, #0b0101, eq (with Z=0 -> takes nzcv immediate 0b0101)
        s.pstate = 0;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee1_0405), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!((s.pstate >> 28) & 0xf, 0b0101);

        // 2. RCpc2: STLUR + LDAPUR (signed negative offset, TBI0 tag) + LDAPURSB (sign-extend)
        let base = 0x1_0001_0000u64;
        mem.put(base, &[0u8; 32]);
        s.x[1] = 0xaa00_0000_0000_0000 | (base + 16);
        s.x[2] = 0x1122_3344_5566_7788;
        // STLUR X2, [X1, #-8]: size=3, opc=0, imm9=-8 (0x1f8)
        let stlur = (3 << 30) | 0x1900_0000 | (0x1f8 << 12) | (1 << 5) | 2;
        assert_eq!(emulate(&mut s, &mut mem, mode, stlur), EmuResult::Handled(EmuClass::A13Ext));
        // LDAPUR X3, [X1, #-8]
        let ldapur = (3 << 30) | 0x1940_0000 | (0x1f8 << 12) | (1 << 5) | 3;
        assert_eq!(emulate(&mut s, &mut mem, mode, ldapur), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.x[3], 0x1122_3344_5566_7788);
        // LDAPURSB X4, [X1, #-8]: reads 0x88 -> sign-extended -120 (0xffff_ffff_ffff_ff88)
        let ldapursb = 0x1980_0000 | (0x1f8 << 12) | (1 << 5) | 4;
        assert_eq!(emulate(&mut s, &mut mem, mode, ldapursb), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.x[4], (-120i64) as u64);

        // Fault on unmapped LDAPUR leaves register and PC untouched
        s.x[1] = 0x2_0000_0000;
        s.x[3] = 0xdead;
        let pc0 = s.pc;
        assert_eq!(
            emulate(&mut s, &mut mem, mode, ldapur),
            EmuResult::Fault(MemFault {
                kind: MemFaultKind::Fault,
                va: 0x2_0000_0000u64.wrapping_sub(8),
                write: false
            })
        );
        assert_eq!((s.x[3], s.pc), (0xdead, pc0));

        // 3. System words: MRS DIT, MSR DIT, MSR DIT #1, SB, MRS S3_6_C15_C1_5
        s.x[5] = 0x9999;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xd53b_42a5), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.x[5], 0);
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xd51b_42a5), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xd503_415f), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xd503_30ff), EmuResult::Handled(EmuClass::A13Ext));
        s.x[6] = 0x7777;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0xd53e_f1a6), EmuResult::Handled(EmuClass::A13Ext));
        assert_eq!(s.x[6], 0);
    }

    #[test]
    fn scalar_fp16_fmov_general_conversions_and_ieee_edge_cases() {
        let mut mem = SimpleMem::new();
        let mode = AddrMode::User { va_limit: 0x7e_0000_0000 };
        let mut s = XhUserState { pc: 0x5000, ..Default::default() };

        // 1. Exact Mi A3 word 0x1ee60128 = `fmov w8, h9` and all general-register <-> H siblings:
        //    - Upper 112 bits of V9 ignored; upper 48 bits of X8 zeroed; FPSR untouched.
        s.v[9] = XhVreg { lo: 0xdead_beef_cafe_3c00, hi: 0x1122_3344_5566_7788 };
        s.x[8] = u64::MAX;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee6_0128), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.x[8], 0x3c00);
        assert_eq!(s.pc, 0x5004);
        assert_eq!(s.fpsr, 0);

        // `fmov x8, h9` (sf=1 -> 0x9ee6_0128): 16-bit half zero-extended to 64 bits (including SNaN bits unmodified)
        s.v[9].lo = 0xffff_ffff_ffff_7d01;
        s.x[8] = u64::MAX;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x9ee6_0128), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.x[8], 0x7d01);
        assert_eq!(s.fpsr, 0);

        // `fmov wzr, h9` (rd=31 -> 0x1ee6_013f): succeeds and discards write
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee6_013f), EmuResult::Handled(EmuClass::Fp16));

        // `fmov h4, w3` (0x1ee7_0064) and `fmov h4, x3` (0x9ee7_0064): low 16 bits, upper 112 bits cleared
        s.v[4] = XhVreg { lo: u64::MAX, hi: u64::MAX };
        s.x[3] = 0x1234_5678_9abc_bc00;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee7_0064), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[4], XhVreg { lo: 0xbc00, hi: 0 });
        s.v[4] = XhVreg { lo: u64::MAX, hi: u64::MAX };
        s.x[3] = 0xaaaa_bbbb_cccc_4500;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x9ee7_0064), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[4], XhVreg { lo: 0x4500, hi: 0 });

        // `fmov h4, wzr` (rn=31 -> 0x1ee7_03e4): reads 0, clears V4
        s.v[4] = XhVreg { lo: u64::MAX, hi: u64::MAX };
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee7_03e4), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[4], XhVreg { lo: 0, hi: 0 });

        // Unallocated rmode != 0 with opcode 6/7 (e.g. 0x1ef6_0128, 0x1ef7_0064) must stay Unhandled
        let pc0 = s.pc;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ef6_0128), EmuResult::Unhandled);
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ef7_0064), EmuResult::Unhandled);
        assert_eq!(s.pc, pc0);

        // Unallocated FCMP/FCMPE Hn, #0.0 with Rm != 0 (0x1ee1_2008) must stay Unhandled
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee1_2008), EmuResult::Unhandled);

        // 2. Integer & fixed-point conversions + FPSR flags:
        //    FCVTNS/FCVTPS/FCVTMS/FCVTZS/FCVTAS on 1.5 (0x3e00) and -1.5 (0xbe00)
        s.v[1].lo = 0x3e00; // +1.5
        s.fpsr = 0;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee0_0020), EmuResult::Handled(EmuClass::Fp16)); // fcvtns w0, h1 -> 2
        assert_eq!((s.x[0], s.fpsr), (2, FPSR_IXC));
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee8_0020), EmuResult::Handled(EmuClass::Fp16)); // fcvtps w0, h1 -> 2
        assert_eq!(s.x[0], 2);
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ef0_0020), EmuResult::Handled(EmuClass::Fp16)); // fcvtms w0, h1 -> 1
        assert_eq!(s.x[0], 1);
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ef8_0020), EmuResult::Handled(EmuClass::Fp16)); // fcvtzs w0, h1 -> 1
        assert_eq!(s.x[0], 1);
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee4_0020), EmuResult::Handled(EmuClass::Fp16)); // fcvtas w0, h1 -> 2
        assert_eq!(s.x[0], 2);

        // Fixed-point SCVTF H0, W1, #4 (sf=0, fbits=4 -> scale=60=0x3c: 0x1ec2_f020): 6 / 16 = 0.375 (0x3600)
        s.x[1] = 6;
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ec2_f020), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[0].lo, 0x3600);
        // Fixed-point FCVTZS W2, H0, #4 (0x1ed8_f002): 0.375 * 16 = 6
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ed8_f002), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.x[2], 6);
        // Fixed-point 32-bit with scale < 32 is unallocated
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ec2_7c20), EmuResult::Unhandled);

        // 3. FMAXNM with SNaN must quiet and raise FPSR.IOC (unlike QNaN which loses to the number without IOC)
        s.fpsr = 0;
        s.v[1].lo = 0x7d01; // SNaN
        s.v[2].lo = 0x4200; // 3.0
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee2_6820), EmuResult::Handled(EmuClass::Fp16)); // fmaxnm h0, h1, h2
        assert_eq!(s.v[0].lo, 0x7f01); // quieted SNaN
        assert_eq!(s.fpsr & FPSR_IOC, FPSR_IOC);

        s.fpsr = 0;
        s.v[1].lo = 0x7e01; // QNaN
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee2_6820), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[0].lo, 0x4200); // number wins over QNaN
        assert_eq!(s.fpsr & FPSR_IOC, 0);

        // 4. Exact fused FMADD: 64.0 + (2^-24 * 2^-24) under RP (+inf) must round up to 64.0 + 2^-4 (0x5401),
        //    and QNaN + Inf * 0.0 must raise IOC and return DefaultNaN (0x7e00).
        s.fpcr = 1 << 22; // RMode::P (+inf)
        s.fpsr = 0;
        s.v[1].lo = 0x0001; // 2^-24
        s.v[2].lo = 0x0001; // 2^-24 -> product = 2^-48
        s.v[3].lo = 0x5400; // 64.0

        // fmadd h0, h1, h2, h3: 0x1fc0_0000 | (2<<16) | (3<<10) | (1<<5) | 0
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1fc2_0c20), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[0].lo, 0x5401);
        assert_eq!(s.fpsr & FPSR_IXC, FPSR_IXC);

        s.fpcr = 0;
        s.fpsr = 0;
        s.v[1].lo = 0x7c00; // +Inf
        s.v[2].lo = 0x0000; // +0.0
        s.v[3].lo = 0x7e55; // QNaN with payload
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1fc2_0c20), EmuResult::Handled(EmuClass::Fp16));
        assert_eq!(s.v[0].lo, 0x7e00);
        assert_eq!(s.fpsr & FPSR_IOC, FPSR_IOC);

        // 5. FPCR.FZ16 flushes subnormals to zero without setting IDC
        s.fpcr = FPCR_FZ16;
        s.fpsr = 0;
        s.v[1].lo = 0x0001; // smallest subnormal
        assert_eq!(emulate(&mut s, &mut mem, mode, 0x1ee0_2028), EmuResult::Handled(EmuClass::Fp16)); // fcmp h1, #0.0
        assert_eq!((s.pstate >> 28) & 0xf, 0b0110); // equal to 0.0 under FZ16
        assert_eq!(s.fpsr & FPSR_IDC, 0);
    }
}
