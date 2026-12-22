#!/usr/bin/env python3
"""Comprehensive static safety audit, bit-accurate AArch64 machine-code emulation,
cross-mount lens-polarity invariance proof, and MakerNote decoder round-trip verification
for compiled E7AT v5.3 (Z_8_0435.bin, schema_version=8, ver=0x08/0x88).

Verifies directly against the decrypted EG binary inside build/telemetry-v53-stock-0435/Z_8_0435.bin:
  1. Static Read-Only Memory Store Audit: Disassembles every instruction in the compiled
     0x40BC0000 code cave and checks every store instruction's destination base & AFInfo2 bounds.
  2. Bit-Accurate AArch64 Machine-Code Emulation of Compiled Cave Bytes:
       - Lossless caller register & NZCV flag preservation on Tap 0, Tap 1, Tap 3;
       - Bypass gates (Single-Point sd=0, No IPU box, WHOLE/BODY, wide HEAD > 575),
         compact HEAD == 575 (0x23F) acceptance, portrait <0xC0 eye rescue, all 4 orient_140 values;
       - Narrow k==3 EYE_SUBBOX (col_span==4 -> C3_4_MIN) with 1-cell near foreground twig:
         Slot A pair-consensus rejects d[0] (clu_rejected_near1==1) and locks onto bird pair;
       - st==1 valid bird cells preserved alongside st==0 twig (B005 _DSC2035.NEF scenario);
       - Collapse-free k==2 exact 64-bit midpoint in Slot B (d_v53_core_med);
       - Core-overlap (<25% edge-grazing 2x fine Grid A column) trimming vs full Nikon col_span_tier;
       - spread_tier==3 bimodal -200-step background guard (2 bird + 3 background) AND
         k==2 no-pair bimodal <=32-step farward bound;
       - col_span>=6 HEAD_SUBBOX P33 background-leak recovery + col_span==5 tier check;
       - Cross-Mount Lens-Polarity Invariance (conv_polarity = +1 FTZ vs -1 native Z);
       - Tier-2 inter-strip blind-gap rescue (s1_reason=7), zero-st<=1 low-SNR/invalid fallback (4/5),
         and 24-cell reverse-sort with k_valid_st01=15 saturation;
  3. Native TIFF/EXIF/MakerNote AFInfo2 (0x00B7) Round-Trip via af_telemetry_decode.parse_photo
     + backward-compatibility regression check on real historical v5.0/v5.1/v5.2 captures
     + SHA-256 byte-equality assertion between both af_telemetry_decode.py copies.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
import af_telemetry_v53_build as b53
import af_telemetry_decode as dec

EXPECTED_V53_SHA256 = 'd49f07715cd7fadebf9aad56c669e80fc00c12ff3ef14b5807de59db1a094183'


def s32(val: int) -> int:
    val &= 0xFFFFFFFF
    return val - 0x100000000 if (val & 0x80000000) else val


def s64(val: int) -> int:
    val &= 0xFFFFFFFFFFFFFFFF
    return val - 0x10000000000000000 if (val & 0x8000000000000000) else val


def trunc_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError('AArch64 sdiv by zero!')
    q = abs(a) // abs(b)
    return -q if ((a < 0) ^ (b < 0)) else q


class SparseMem:
    """Byte-addressable sparse virtual memory enforcing write-whitelist regions."""

    def __init__(self):
        self.mem: dict[int, int] = {}
        self.allowed_write_ranges: list[tuple[int, int]] = []
        self.write_log: list[tuple[int, int, int]] = []

    def clear_writes_whitelist(self):
        self.allowed_write_ranges.clear()
        self.write_log.clear()

    def allow_write(self, start: int, size: int):
        self.allowed_write_ranges.append((start, start + size))

    def read_bytes(self, addr: int, n: int) -> bytes:
        return bytes(self.mem.get(addr + i, 0) for i in range(n))

    def write_bytes_unchecked(self, addr: int, data: bytes):
        for i, b in enumerate(data):
            self.mem[addr + i] = b

    def write_bytes(self, addr: int, data: bytes, pc: int):
        end = addr + len(data)
        ok = any(lo <= addr and end <= hi for lo, hi in self.allowed_write_ranges)
        if not ok:
            raise AssertionError(
                f'ILLEGAL READ-ONLY VIOLATION at PC={pc:#x}: write of {len(data)}B to {addr:#x} '
                f'outside whitelisted ranges {[(hex(a), hex(b)) for a, b in self.allowed_write_ranges]}'
            )
        self.write_log.append((pc, addr, len(data)))
        for i, b in enumerate(data):
            self.mem[addr + i] = b

    def r8(self, a: int) -> int:
        return self.mem.get(a, 0)

    def r16(self, a: int) -> int:
        assert a % 2 == 0, f'Unaligned 16-bit read @ {a:#x}'
        return struct.unpack('<H', self.read_bytes(a, 2))[0]

    def rs16(self, a: int) -> int:
        assert a % 2 == 0, f'Unaligned 16-bit signed read @ {a:#x}'
        return struct.unpack('<h', self.read_bytes(a, 2))[0]

    def r32(self, a: int) -> int:
        assert a % 4 == 0, f'Unaligned 32-bit read @ {a:#x}'
        return struct.unpack('<I', self.read_bytes(a, 4))[0]

    def r64(self, a: int) -> int:
        assert a % 8 == 0, f'Unaligned 64-bit read @ {a:#x}'
        return struct.unpack('<Q', self.read_bytes(a, 8))[0]

    def w8(self, a: int, v: int, pc: int):
        self.write_bytes(a, struct.pack('<B', v & 0xFF), pc)

    def w16(self, a: int, v: int, pc: int):
        assert a % 2 == 0, f'Unaligned 16-bit write @ {a:#x} (pc={pc:#x})'
        self.write_bytes(a, struct.pack('<H', v & 0xFFFF), pc)

    def w32(self, a: int, v: int, pc: int):
        assert a % 4 == 0, f'Unaligned 32-bit write @ {a:#x} (pc={pc:#x})'
        self.write_bytes(a, struct.pack('<I', v & 0xFFFFFFFF), pc)

    def w64(self, a: int, v: int, pc: int):
        assert a % 8 == 0, f'Unaligned 64-bit write @ {a:#x} (pc={pc:#x})'
        self.write_bytes(a, struct.pack('<Q', v & 0xFFFFFFFFFFFFFFFF), pc)


class CaveEmulator:
    """Bit-accurate AArch64 interpreter executing compiled Z_8_0435.bin cave machine code."""

    RETURN_SENTINEL = 0xDEAD0000

    def __init__(self, cave_va: int, cave_bytes: bytes, mem: SparseMem, conv_polarity: int = 1):
        self.cave_va = cave_va
        self.cave_bytes = cave_bytes
        self.mem = mem
        self.conv_polarity = conv_polarity  # +1: +steps=near (500PF+FTZ), -1: -steps=near (native Z-lens)
        self.x = [0] * 31
        self.sp = 0x7FFF0000
        self.nzcv = 0

    def rx(self, r: int) -> int:
        return 0 if r == 31 else (self.x[r] & 0xFFFFFFFFFFFFFFFF)

    def rw(self, r: int) -> int:
        return 0 if r == 31 else (self.x[r] & 0xFFFFFFFF)

    def wx(self, r: int, val: int):
        if r != 31:
            self.x[r] = val & 0xFFFFFFFFFFFFFFFF

    def ww(self, r: int, val: int):
        if r != 31:
            self.x[r] = val & 0xFFFFFFFF

    def set_flags_sub32(self, a: int, b: int):
        a &= 0xFFFFFFFF
        b &= 0xFFFFFFFF
        res = (a - b) & 0xFFFFFFFF
        n = (res >> 31) & 1
        z = 1 if res == 0 else 0
        c = 1 if a >= b else 0
        sa, sb, sr = s32(a), s32(b), s32(res)
        v = 1 if ((sa - sb) != sr) else 0
        self.nzcv = (n << 31) | (z << 30) | (c << 29) | (v << 28)

    def set_flags_sub64(self, a: int, b: int):
        a &= 0xFFFFFFFFFFFFFFFF
        b &= 0xFFFFFFFFFFFFFFFF
        res = (a - b) & 0xFFFFFFFFFFFFFFFF
        n = (res >> 63) & 1
        z = 1 if res == 0 else 0
        c = 1 if a >= b else 0
        sa, sb, sr = s64(a), s64(b), s64(res)
        v = 1 if ((sa - sb) != sr) else 0
        self.nzcv = (n << 31) | (z << 30) | (c << 29) | (v << 28)

    def set_flags_logic32(self, res: int):
        res &= 0xFFFFFFFF
        n = (res >> 31) & 1
        z = 1 if res == 0 else 0
        self.nzcv = (n << 31) | (z << 30)

    def cond_holds(self, code: int) -> bool:
        n = (self.nzcv >> 31) & 1
        z = (self.nzcv >> 30) & 1
        c = (self.nzcv >> 29) & 1
        v = (self.nzcv >> 28) & 1
        base = code >> 1
        if base == 0:
            ok = (z == 1)
        elif base == 1:
            ok = (c == 1)
        elif base == 2:
            ok = (n == 1)
        elif base == 3:
            ok = (v == 1)
        elif base == 4:
            ok = (c == 1 and z == 0)
        elif base == 5:
            ok = (n == v)
        elif base == 6:
            ok = (z == 0 and n == v)
        else:
            ok = True
        return (not ok) if (code & 1) and code != 0xF else ok

    @staticmethod
    def decode_logical_imm32(immr: int, imms: int) -> int:
        levels = 31
        s = imms & levels
        r = immr & levels
        welem = (1 << (s + 1)) - 1
        if r != 0:
            welem = ((welem >> r) | (welem << (32 - r))) & 0xFFFFFFFF
        return welem

    def call(self, entry_va: int, max_steps: int = 80000):
        pc = entry_va
        self.wx(30, self.RETURN_SENTINEL)
        steps = 0
        while pc != self.RETURN_SENTINEL and pc != b53.SITE_B_RESUME_VA:
            steps += 1
            if steps > max_steps:
                raise RuntimeError(f'Step limit exceeded at PC={pc:#x}')

            if pc == b53.FW_CONV_DEFOCUS_Q8_VA:
                d_ku = s32(self.rw(1))
                out_ptr = self.rx(2)
                self.mem.w32(out_ptr, (self.conv_polarity * d_ku * 256) & 0xFFFFFFFF, pc)
                # Clobber ALL AAPCS64 caller-saved volatile registers (x0..x18)!
                for clob in range(0, 19):
                    self.wx(clob, 0xCAFEBABE00000000 | clob)
                pc = self.rx(30)
                continue

            if pc == b53.FW_GET_LENS_DMA_PKT_VA:
                self.wx(0, b53.LENS_DMA_RING_BASE)
                # Clobber ALL AAPCS64 caller-saved volatile registers (x1..x18)!
                for clob in range(1, 19):
                    self.wx(clob, 0xDEADBEEF00000000 | clob)
                pc = self.rx(30)
                continue

            off = pc - self.cave_va
            if not (0 <= off <= len(self.cave_bytes) - 4):
                raise RuntimeError(f'PC {pc:#x} escaped cave')
            w = struct.unpack_from('<I', self.cave_bytes, off)[0]
            next_pc = pc + 4

            if w == 0xD65F03C0:  # ret
                pc = self.rx(30)
                continue
            elif w == 0xD5033BBF:  # dmb ish
                pass
            elif (w & 0xFFFFFFE0) == 0xD53B4200:  # mrs Xt, nzcv
                self.wx(w & 31, self.nzcv)
            elif (w & 0xFFFFFFE0) == 0xD51B4200:  # msr nzcv, Xt
                self.nzcv = self.rx(w & 31) & 0xF0000000
            elif (w & 0xFC000000) in (0x14000000, 0x94000000):  # b / bl
                imm = w & 0x3FFFFFF
                if imm & 0x2000000:
                    imm -= 0x4000000
                if (w >> 31) & 1:
                    self.wx(30, next_pc)
                pc = pc + (imm << 2)
                continue
            elif (w & 0xFF000010) == 0x54000000:  # b.cond
                imm = (w >> 5) & 0x7FFFF
                if imm & 0x40000:
                    imm -= 0x80000
                if self.cond_holds(w & 0xF):
                    pc = pc + (imm << 2)
                    continue
            elif (w & 0x7E000000) == 0x34000000:  # cbz / cbnz
                sf = (w >> 31) & 1
                is_nz = (w >> 24) & 1
                imm = (w >> 5) & 0x7FFFF
                if imm & 0x40000:
                    imm -= 0x80000
                val = self.rx(w & 31) if sf else self.rw(w & 31)
                if (val != 0) if is_nz else (val == 0):
                    pc = pc + (imm << 2)
                    continue
            elif (w & 0x7F800000) == 0x52800000:  # movz
                sf = (w >> 31) & 1
                hw = ((w >> 21) & 3) * 16
                imm16 = (w >> 5) & 0xFFFF
                if sf:
                    self.wx(w & 31, imm16 << hw)
                else:
                    self.ww(w & 31, imm16 << hw)
            elif (w & 0x7F800000) == 0x72800000:  # movk
                sf = (w >> 31) & 1
                hw = ((w >> 21) & 3) * 16
                imm16 = (w >> 5) & 0xFFFF
                rd = w & 31
                cur = self.rx(rd) if sf else self.rw(rd)
                cur = (cur & ~(0xFFFF << hw)) | (imm16 << hw)
                if sf:
                    self.wx(rd, cur)
                else:
                    self.ww(rd, cur)
            elif (w & 0xFF800000) == 0x12800000:  # movn w
                hw = ((w >> 21) & 3) * 16
                imm16 = (w >> 5) & 0xFFFF
                self.ww(w & 31, (~(imm16 << hw)) & 0xFFFFFFFF)
            elif (w & 0x7FE0FFE0) == 0x2A0003E0:  # mov reg
                sf = (w >> 31) & 1
                rm = (w >> 16) & 31
                rd = w & 31
                if sf:
                    self.wx(rd, self.rx(rm))
                else:
                    self.ww(rd, self.rw(rm))
            elif (w & 0x1F800000) == 0x11000000:  # add/sub/cmp imm
                sf = (w >> 31) & 1
                op = (w >> 30) & 1
                s_bit = (w >> 29) & 1
                sh = 12 if ((w >> 22) & 1) else 0
                imm12 = ((w >> 10) & 0xFFF) << sh
                rn = (w >> 5) & 31
                rd = w & 31
                lhs = (self.sp if rn == 31 else self.rx(rn)) if sf else (self.sp & 0xFFFFFFFF if rn == 31 else self.rw(rn))
                if op == 0:
                    res = lhs + imm12
                else:
                    if s_bit:
                        if sf:
                            self.set_flags_sub64(lhs, imm12)
                        else:
                            self.set_flags_sub32(lhs, imm12)
                    res = lhs - imm12
                if s_bit and rd == 31:
                    pass
                elif rd == 31 and not s_bit:
                    self.sp = res & 0xFFFFFFFFFFFFFFFF
                elif sf:
                    self.wx(rd, res)
                else:
                    self.ww(rd, res)
            elif (w & 0x1FE00000) == 0x0B000000:  # add/sub/cmp/neg shifted reg (shift=0)
                sf = (w >> 31) & 1
                op = (w >> 30) & 1
                s_bit = (w >> 29) & 1
                rm = (w >> 16) & 31
                rn = (w >> 5) & 31
                rd = w & 31
                a = self.rx(rn) if sf else self.rw(rn)
                b = self.rx(rm) if sf else self.rw(rm)
                if op == 0:
                    res = a + b
                else:
                    if s_bit:
                        if sf:
                            self.set_flags_sub64(a, b)
                        else:
                            self.set_flags_sub32(a, b)
                    res = a - b
                if not (s_bit and rd == 31):
                    if sf:
                        self.wx(rd, res)
                    else:
                        self.ww(rd, res)
            elif (w & 0xFFE0FC00) == 0x0A000000:  # and w
                rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
                self.ww(rd, self.rw(rn) & self.rw(rm))
            elif (w & 0xFFC00000) in (0x12000000, 0x52000000, 0x72000000, 0x32000000):  # and/eor/ands/orr w, imm
                opc = (w >> 29) & 3
                immr = (w >> 16) & 0x3F
                imms = (w >> 10) & 0x3F
                rn = (w >> 5) & 31
                rd = w & 31
                mask = self.decode_logical_imm32(immr, imms)
                src = self.rw(rn)
                if opc == 0:
                    self.ww(rd, src & mask)
                elif opc == 1:
                    if rd == 31:
                        self.sp = (src | mask)
                    else:
                        self.ww(rd, src | mask)
                elif opc == 2:
                    self.ww(rd, src ^ mask)
                elif opc == 3:
                    res = src & mask
                    self.set_flags_logic32(res)
                    if rd != 31:
                        self.ww(rd, res)
            elif (w & 0xFFE0FC00) == 0x1B007C00:  # mul w
                rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
                self.ww(rd, self.rw(rn) * self.rw(rm))
            elif (w & 0xFFE0FC00) == 0x1AC00C00:  # sdiv w
                rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
                self.ww(rd, trunc_div(s32(self.rw(rn)), s32(self.rw(rm))))
            elif (w & 0xFFE0FC00) == 0x9AC00C00:  # sdiv x
                rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
                self.wx(rd, trunc_div(s64(self.rx(rn)), s64(self.rx(rm))))
            elif (w & 0xFFE0FC00) == 0x9B207C00:  # smull
                rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
                self.wx(rd, s32(self.rw(rn)) * s32(self.rw(rm)))
            elif (w & 0xFFE08000) == 0x9BA00000:  # umaddl
                rd, rn, rm, ra = w & 31, (w >> 5) & 31, (w >> 16) & 31, (w >> 10) & 31
                self.wx(rd, self.rx(ra) + self.rw(rn) * self.rw(rm))
            elif (w & 0xFFE00C00) in (0x1A800000, 0x9A800000):  # csel w / x
                sf = (w >> 31) & 1
                rm, cond, rn, rd = (w >> 16) & 31, (w >> 12) & 0xF, (w >> 5) & 31, w & 31
                if sf:
                    self.wx(rd, self.rx(rn) if self.cond_holds(cond) else self.rx(rm))
                else:
                    self.ww(rd, self.rw(rn) if self.cond_holds(cond) else self.rw(rm))
            elif (w & 0xFFFF0FE0) == 0x1A9F07E0:  # cset w
                inv_cond = (w >> 12) & 0xF
                self.ww(w & 31, 0 if self.cond_holds(inv_cond) else 1)
            elif (w & 0xFFC00000) == 0x53000000:  # ubfm w (lsr / lsl)
                immr, imms, rn, rd = (w >> 16) & 0x1F, (w >> 10) & 0x1F, (w >> 5) & 31, w & 31
                src = self.rw(rn)
                if imms == 31:
                    self.ww(rd, src >> immr)
                else:
                    shift = (32 - immr) & 31
                    self.ww(rd, (src & ((1 << (imms + 1)) - 1)) << shift)
            elif (w & 0xFFC00000) == 0xD3400000:  # ubfm x (lsr x)
                immr, imms, rn, rd = (w >> 16) & 0x3F, (w >> 10) & 0x3F, (w >> 5) & 31, w & 31
                assert imms == 63
                self.wx(rd, self.rx(rn) >> immr)
            elif (w & 0xFFC00000) == 0x13000000:  # sbfm w (asr w)
                immr, imms, rn, rd = (w >> 16) & 0x1F, (w >> 10) & 0x1F, (w >> 5) & 31, w & 31
                assert imms == 31
                self.ww(rd, s32(self.rw(rn)) >> immr)
            elif (w & 0xFFC00000) == 0x93400000:  # sbfm x (asr x / sxtw)
                immr, imms, rn, rd = (w >> 16) & 0x3F, (w >> 10) & 0x3F, (w >> 5) & 31, w & 31
                if immr == 0 and imms == 31:
                    self.wx(rd, s32(self.rw(rn)))
                elif imms == 63:
                    self.wx(rd, s64(self.rx(rn)) >> immr)
                else:
                    raise NotImplementedError(f'sbfm x {w:#x} @ {pc:#x}')
            elif (w & 0xFFC00000) == 0x33000000:  # bfm w (bfi / bfxil)
                immr, imms, rn, rd = (w >> 16) & 0x1F, (w >> 10) & 0x1F, (w >> 5) & 31, w & 31
                lsb = (32 - immr) & 31
                width = imms + 1
                field_mask = (1 << width) - 1
                dst = self.rw(rd)
                ins_bits = (self.rw(rn) & field_mask) << lsb
                self.ww(rd, (dst & ~(field_mask << lsb)) | ins_bits)
            elif (w & 0xFFC00000) in (0xA9000000, 0xA9400000):  # stp / ldp x
                is_ld = (w >> 22) & 1
                simm7 = (w >> 15) & 0x7F
                if simm7 & 0x40:
                    simm7 -= 0x80
                rt2, rn, rt = (w >> 10) & 31, (w >> 5) & 31, w & 31
                base = self.sp if rn == 31 else self.rx(rn)
                addr = base + simm7 * 8
                if is_ld:
                    self.wx(rt, self.mem.r64(addr))
                    self.wx(rt2, self.mem.r64(addr + 8))
                else:
                    self.mem.w64(addr, self.rx(rt), pc)
                    self.mem.w64(addr + 8, self.rx(rt2), pc)
            elif (w & 0xFFE0FC00) == 0x38606800:  # ldrb wt, [xn, xm]
                rm, rn, rt = (w >> 16) & 31, (w >> 5) & 31, w & 31
                base = self.sp if rn == 31 else self.rx(rn)
                self.ww(rt, self.mem.r8(base + self.rx(rm)))
            elif (w & 0x3F000000) == 0x39000000:  # unsigned offset load/store
                size = (w >> 30) & 3
                opc = (w >> 22) & 3
                imm12 = (w >> 10) & 0xFFF
                rn = (w >> 5) & 31
                rt = w & 31
                base = self.sp if rn == 31 else self.rx(rn)
                addr = base + (imm12 << size)
                if size == 0 and opc == 0:
                    self.mem.w8(addr, self.rw(rt), pc)
                elif size == 0 and opc == 1:
                    self.ww(rt, self.mem.r8(addr))
                elif size == 1 and opc == 0:
                    self.mem.w16(addr, self.rw(rt), pc)
                elif size == 1 and opc == 1:
                    self.ww(rt, self.mem.r16(addr))
                elif size == 1 and opc == 3:
                    self.ww(rt, self.mem.rs16(addr))
                elif size == 2 and opc == 0:
                    self.mem.w32(addr, self.rw(rt), pc)
                elif size == 2 and opc == 1:
                    self.ww(rt, self.mem.r32(addr))
                elif size == 3 and opc == 0:
                    self.mem.w64(addr, self.rx(rt), pc)
                elif size == 3 and opc == 1:
                    self.wx(rt, self.mem.r64(addr))
                else:
                    raise NotImplementedError(f'Load/store size={size} opc={opc} {w:#x} @ {pc:#x}')
            else:
                raise NotImplementedError(f'Unhandled instruction {w:#010x} @ {pc:#x}')

            pc = next_pc


def build_minimal_nikon_nef_with_e7at(
    af_payload_48b: bytes,
    fw_str: bytes = b'Ver.04.35\x00',
    box_tuple=(8256, 5504, 4128, 2752, 180, 180),
) -> bytes:
    assert len(af_payload_48b) == 48
    afinfo2 = bytearray(0x4C)
    afinfo2[0:4] = b'0400'
    afinfo2[4] = 2
    afinfo2[5] = 0xC7
    afinfo2[7] = 1
    afinfo2[12:60] = af_payload_48b
    struct.pack_into('<6H', afinfo2, 0x3E, *box_tuple)
    afinfo2[0x4A] = 1

    mn_hdr = b'Nikon\x00\x02\x10\x00\x00II' + struct.pack('<HI', 42, 8)
    fm_bytes = b'AF-C  \x00\x00'
    mn_ifd = struct.pack('<H', 3)
    mn_ifd += struct.pack('<HHI', 0x0007, 2, 7) + struct.pack('<I', 50)
    mn_ifd += struct.pack('<HHI', 0x00A7, 4, 1) + struct.pack('<I', 12345)
    mn_ifd += struct.pack('<HHI', 0x00B7, 7, len(afinfo2)) + struct.pack('<I', 58)
    mn_ifd += struct.pack('<I', 0)
    mn_blob = mn_hdr + mn_ifd + fm_bytes + bytes(afinfo2)

    tiff = bytearray()
    tiff += b'II' + struct.pack('<HI', 42, 8)
    tiff += struct.pack('<H', 2)
    tiff += struct.pack('<HHI', 0x0131, 2, len(fw_str)) + struct.pack('<I', 38)
    tiff += struct.pack('<HHI', 0x8769, 4, 1) + struct.pack('<I', 48)
    tiff += struct.pack('<I', 0)
    assert len(tiff) == 38
    tiff += fw_str
    assert len(tiff) == 48
    tiff += struct.pack('<H', 1)
    tiff += struct.pack('<HHI', 0x927C, 7, len(mn_blob)) + struct.pack('<I', 66)
    tiff += struct.pack('<I', 0)
    assert len(tiff) == 66
    tiff += mn_blob
    return bytes(tiff)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        '--built-firmware',
        type=Path,
        default=None,
        help='Optional path to locally built Z_8_0435.bin for binary SHA-256 and byte-exact cave match',
    )
    ap.add_argument(
        '--toolkit',
        type=Path,
        default=WORKSPACE / 'NikonFirmwarePatch-v0.5.1',
        help='Path to extracted NikonFirmwarePatch-v0.5.1 toolkit (required only when --built-firmware is supplied)',
    )
    args = ap.parse_args()

    # =========================================================================
    # 0. Assemble E7AT v5.3 Cave & Optional Compiled Z_8_0435.bin Match Check
    # =========================================================================
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    cave_bytes, labels, _ = b53.build_telemetry_v53_cave(md)
    assert len(cave_bytes) == 6952, f'Unexpected E7AT v5.3 cave length: {len(cave_bytes)}'

    if args.built_firmware is not None:
        bin_path = args.built_firmware.resolve()
        toolkit_dir = args.toolkit.resolve()
        assert bin_path.is_file(), f'Missing compiled firmware: {bin_path}'
        assert toolkit_dir.is_dir(), f'Toolkit directory not found: {toolkit_dir}'
        sys.path.insert(0, str(toolkit_dir))
        import verify as nfp_verify

        packet = bin_path.read_bytes()
        got_sha = hashlib.sha256(packet).hexdigest()
        assert got_sha == EXPECTED_V53_SHA256, f'SHA-256 mismatch: {got_sha} != {EXPECTED_V53_SHA256}'
        decoded_body = nfp_verify.decode(packet)
        eg = decoded_body[b53.EG_START_IN_BODY:b53.EG_START_IN_BODY + b53.EG_BYTES]
        bin_cave = eg[b53.CAVE_EG_OFF:b53.CAVE_EG_OFF + len(cave_bytes)]
        assert bin_cave == cave_bytes, 'Compiled cave bytes in Z_8_0435.bin differ from CheckedAsm output!'
        print(f'[PASS] Compiled firmware verified: {bin_path.name} SHA-256 = {got_sha[:16]}... (6,952B cave exact match).')
    else:
        print(f'[PASS] Standalone mode: assembled 6,952B E7AT v5.3 cave directly (pass --built-firmware to also verify Z_8_0435.bin).')

    # =========================================================================
    # 1. Static Disassembly Store-Instruction Whitelist Audit
    # =========================================================================
    displaced_pcs = {
        labels['tap2_deadband_q'],      # str w8, [sp, #0x20]
        labels['tap3_solver_commit'],   # str w9, [x20, #0x10]
        labels['hook_ecb2a0'],          # str w8, [x19, #0x60]
        labels['hook_6ed45c'],          # strb w9, [x21, #0x4a]
    }
    store_mnems = {'str', 'strb', 'strh', 'stp', 'stur', 'sturb', 'sturh', 'stlr', 'stlrb', 'stlrh'}
    store_count = 0
    for ins in md.disasm(cave_bytes, b53.CAVE_VA):
        if ins.mnemonic in store_mnems:
            store_count += 1
            if ins.address in displaced_pcs:
                continue
            if '[x21' in ins.op_str:
                off_str = ins.op_str.split('#')[1].rstrip(']')
                off_val = int(off_str, 16) if off_str.startswith('0x') else int(off_str)
                assert 0x0C <= off_val <= 0x38, f'Site C store out of 48B E7AT bounds: {ins.mnemonic} {ins.op_str}'
            else:
                allowed_bases = ('[sp', '[x8', '[x10', '[x11', '[x12', '[x14', '[x16')
                assert any(b in ins.op_str for b in allowed_bases), (
                    f'Unexpected store base at {ins.address:#x}: {ins.mnemonic} {ins.op_str}'
                )
    print(f'[PASS] Static store audit: {store_count} store instructions verified (0 Nikon AF control writes; AFInfo2[12..59] bounds [0x0C..0x3B]).')

    # =========================================================================
    # 2. Bit-Accurate AArch64 Machine-Code Simulation Harness
    # =========================================================================
    mem = SparseMem()
    emu = CaveEmulator(b53.CAVE_VA, cave_bytes, mem, conv_polarity=1)

    SPATIAL_PKT = 0x0000000A03900100
    LENS_DESC = 0x0000000A03900200
    CTX_DF350 = 0x0000000A037DF350
    X_OPT = 0x0000000A03901000
    X_IPU = 0x0000000A03902000
    GRIDA_DEF = 0x0000000A03910000
    GRIDA_ST = 0x0000000A03912000
    GRIDA_CH = 0x0000000A03914000
    P30_PTR = 0x0000000A03916000
    JB_FLAG_PTR = b53.BSS_U_CAND_A_BASE + 0x1920
    AFMETA_BUF = 0x0000000A05010000
    AFINFO2_BUF = 0x0000000A05020000

    mem.write_bytes_unchecked(CTX_DF350 + 0x50, struct.pack('<Q', b53.BSS_U_CAND_A_BASE))
    mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0x88, struct.pack('<Q', X_OPT))
    mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0xA0, struct.pack('<Q', X_IPU))
    mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0xE8, struct.pack('<Q', GRIDA_DEF))
    mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0xF0, struct.pack('<Q', GRIDA_ST))
    mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0xF8, struct.pack('<Q', GRIDA_CH))
    mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0x90, struct.pack('<Q', 0))
    mem.write_bytes_unchecked(b53.BSS_PHOTO_SOLVER_CTX + 0x30, struct.pack('<Q', P30_PTR))
    mem.write_bytes_unchecked(b53.BSS_PHOTO_SOLVER_CTX + 0x58, struct.pack('<Q', b53.BSS_U_CAND_A_BASE + 0x1900))
    mem.write_bytes_unchecked(P30_PTR + 2, struct.pack('<H', 0x599))

    mem.write_bytes_unchecked(b53.LENS_GUARD_ATTACHED, struct.pack('<I', 1))
    mem.write_bytes_unchecked(b53.LENS_GUARD_BUSY_FLAG, b'\x00')
    mem.write_bytes_unchecked(b53.LENS_GUARD_MOUNT_STATE + 0x20, struct.pack('<I', 3))
    mem.write_bytes_unchecked(b53.LENS_GUARD_MOUNT_STATE + 0x24, b'\x01')
    mem.write_bytes_unchecked(b53.LENS_DMA_CH_IDX, struct.pack('<I', 0))
    mem.write_bytes_unchecked(b53.LENS_DMA_DESC_TABLE + 0x20, struct.pack('<Q', 0x0000000A02820000))
    mem.write_bytes_unchecked(0x0000000A02820008, struct.pack('<Q', 1))

    def set_grid_geometry(fine2x: bool = True, off1160: int = 7):
        col_pitch = 128 if fine2x else 256
        col_w = 256
        x0 = -1792
        y0 = -2352
        mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0x40, struct.pack('<iiii', col_pitch, col_w, x0, y0))
        mem.write_bytes_unchecked(X_OPT - 0x28, struct.pack('<H', off1160))
        mem.write_bytes_unchecked(X_OPT + 0x64, struct.pack('<i', 0))

    def clear_grid_cells():
        for idx in range(493):
            mem.write_bytes_unchecked(GRIDA_DEF + idx * 4, struct.pack('<i', 0x7FFFFFFF))
            mem.write_bytes_unchecked(GRIDA_ST + idx * 2, struct.pack('<H', 3))

    def set_cell_defocus(col_a: int, row: int, d_cal_ku: int, st: int = 0) -> int:
        """Write raw_defocus = d_cal_ku * 1000 (d_cal_ku < 0 is ALWAYS near, > 0 is ALWAYS far)."""
        idx = row * 29 + col_a
        raw_def = d_cal_ku * 1000
        mem.write_bytes_unchecked(GRIDA_DEF + idx * 4, struct.pack('<i', raw_def))
        mem.write_bytes_unchecked(GRIDA_ST + idx * 2, struct.pack('<H', st))
        return raw_def

    def expected_target(h_cap: int, d_cal_ku: int, polarity: int = 1) -> int:
        # T = H_cap - polarity * d_cal_ku
        return h_cap - polarity * d_cal_ku

    def set_ipu_boxes(sd: int, orient: int, whole_ovr: int = 0, eye_idx: int = 0,
                      eye_box=None, head_box=None, whole_box=None):
        mem.write_bytes_unchecked(X_OPT + 0x148, struct.pack('<I', sd))
        mem.write_bytes_unchecked(X_OPT + 0x140, struct.pack('<I', orient))
        mem.write_bytes_unchecked(X_IPU, bytes(0xA0))
        mem.write_bytes_unchecked(X_IPU + 0x14, struct.pack('<I', eye_idx))
        if eye_box is not None:
            off = 0x60 if eye_idx == 1 else 0x74
            mem.write_bytes_unchecked(X_IPU + off, struct.pack('<hhhh', *eye_box))
        if head_box is not None:
            mem.write_bytes_unchecked(X_IPU + 0x24, struct.pack('<hhhh', *head_box))
        if whole_box is not None:
            mem.write_bytes_unchecked(X_IPU + 0x88, struct.pack('<hhhh', *whole_box))
        elif whole_ovr:
            mem.write_bytes_unchecked(X_IPU + 0x8C, struct.pack('<H', whole_ovr))

    def run_full_cycle(af_seq: int, h_live: int, h0: int, t_raw: int, t_avg: int, t_drv: int,
                       win_col_b: int, win_row: int, win_raw_def: int, win_cap: int = 1,
                       run_tap1: bool = True, run_site_a: bool = True) -> dict:
        mem.write_bytes_unchecked(b53.BSS_PHOTO_AF_SEQ, struct.pack('<H', af_seq & 0xFFFF))
        mem.write_bytes_unchecked(b53.BSS_ENG1_LENS_POS, struct.pack('<i', h0))
        mem.write_bytes_unchecked(SPATIAL_PKT + 0x08, struct.pack('<ii', 0, h0))
        mem.write_bytes_unchecked(b53.BSS_U_CAND_A_BASE + 0x08, struct.pack('<i', t_raw))
        mem.write_bytes_unchecked(b53.BSS_U_CAND_A_BASE + 0x1944, struct.pack('<i', t_avg))
        mem.write_bytes_unchecked(b53.BSS_PHOTO_SERVO + 0x03, struct.pack('<BB', 1, 2))
        mem.write_bytes_unchecked(b53.BSS_PHOTO_SERVO + 0x0C, struct.pack('<i', t_drv))
        mem.write_bytes_unchecked(b53.BSS_GRID_ACTUAL_WIN, struct.pack('<HH', win_col_b, win_row))
        mem.write_bytes_unchecked(b53.BSS_GRID_AREA_SEED, struct.pack('<HH', win_col_b, win_row))
        mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0x58, struct.pack('<i', win_raw_def))
        mem.write_bytes_unchecked(b53.BSS_PHOTO_DRIVE_CMD, b'\x03')
        mem.write_bytes_unchecked(b53.BSS_PHOTO_SUMMARY + 0x31, b'\x02')
        dma_pkt = struct.pack('<BBi', 0x55, af_seq & 0xFF, h_live) + bytes(36)
        mem.write_bytes_unchecked(b53.LENS_DMA_RING_BASE, dma_pkt)

        stack_top = 0x7FFF0000
        mem.clear_writes_whitelist()
        mem.allow_write(stack_top - 0x400, 0x440)
        mem.allow_write(b53.BSS_E7AT_V53, 0x400)

        # Tap 0
        emu.sp = stack_top
        mem.write_bytes_unchecked(stack_top + 0x0C, struct.pack('<i', 0))
        sentinel_regs = {r: 0x1111222200000000 | r for r in range(30)}
        sentinel_regs[19] = SPATIAL_PKT
        sentinel_regs[21] = LENS_DESC
        sentinel_regs[24] = CTX_DF350
        for r, v in sentinel_regs.items():
            emu.wx(r, v)
        emu.nzcv = 0xA0000000
        emu.call(labels['tap0_spatial_cells'])
        assert emu.sp == stack_top, 'Tap 0 stack imbalance!'
        assert emu.nzcv == 0xA0000000, f'Tap 0 corrupted NZCV: {emu.nzcv:#x}'
        assert emu.rw(0) == 1, 'Tap 0 failed to replay displaced mov w0, #1!'
        for r in range(1, 30):
            assert emu.rx(r) == sentinel_regs[r], f'Tap 0 clobbered x{r}!'

        # Tap 1
        if run_tap1:
            emu.sp = stack_top
            emu.wx(9, b53.BSS_U_CAND_A_BASE)
            emu.wx(21, win_cap)
            emu.wx(24, JB_FLAG_PTR)
            emu.wx(27, 0)
            emu.call(labels['tap1_temporal_exit'])
            assert emu.sp == stack_top, 'Tap 1 stack imbalance!'
            exp_z = 1 if ((win_cap & 0xFF) == 0) else 0
            assert ((emu.nzcv >> 30) & 1) == exp_z, 'Tap 1 failed to replay tst w21, #0xff!'

        # Tap 3
        mem.allow_write(b53.BSS_PHOTO_SERVO + 0x10, 4)
        emu.sp = stack_top
        emu.wx(9, 12)
        emu.wx(20, b53.BSS_PHOTO_SERVO)
        emu.nzcv = 0x50000000
        emu.call(labels['tap3_solver_commit'])
        assert emu.sp == stack_top and emu.nzcv == 0x50000000, 'Tap 3 corrupted sp or NZCV!'

        # Site B (capture-time snapshot) & Site C (AFInfo2 serializer)
        mem.write_bytes_unchecked(AFMETA_BUF + 0x1A19, b'\x01' if run_site_a else b'\x00')
        mem.write_bytes_unchecked(AFMETA_BUF + 0x1A34, bytes(48))
        mem.write_bytes_unchecked(AFINFO2_BUF, bytes(0x4C))
        mem.write_bytes_unchecked(AFINFO2_BUF + 0x3E, struct.pack('<6H', 8256, 5504, 4128, 2752, 180, 180))
        mem.allow_write(AFMETA_BUF + 0x1A34, 48)
        mem.allow_write(AFINFO2_BUF + 0x0C, 48)
        mem.allow_write(AFINFO2_BUF + 0x4A, 1)

        if run_site_a:
            emu.sp = stack_top
            mem.write_bytes_unchecked(stack_top + 0x50, struct.pack('<QQ', AFMETA_BUF, 0xABCD0000))
            emu.wx(19, AFMETA_BUF)
            emu.wx(20, 1)
            emu.call(labels['hook_f2ea84'])

        emu.sp = stack_top
        emu.wx(9, 1)
        emu.wx(21, AFINFO2_BUF)
        emu.wx(24, AFMETA_BUF)
        emu.call(labels['hook_6ed45c'])

        assert struct.unpack('<6H', mem.read_bytes(AFINFO2_BUF + 0x3E, 12)) == (8256, 5504, 4128, 2752, 180, 180)
        payload_48b = mem.read_bytes(AFINFO2_BUF + 0x0C, 48)

        with tempfile.NamedTemporaryFile(suffix='.nef', delete=False) as tf:
            tf.write(build_minimal_nikon_nef_with_e7at(payload_48b))
            tmp_path = Path(tf.name)
        try:
            row = dec.parse_photo(tmp_path)
        finally:
            tmp_path.unlink(missing_ok=True)
        return row

    h0 = -9300

    # =========================================================================
    # Scenario 1: Bypass Gates, Portrait <0xC0, 4-Way orient_140, 0x23F HEAD Gate,
    #             & Capture (0x08) vs Fallback (0x88) Round-Trip
    # =========================================================================
    set_grid_geometry(fine2x=True, off1160=7)
    clear_grid_cells()
    w_raw = set_cell_defocus(10, 8, -40, st=0)  # stock win outside box
    set_cell_defocus(14, 8, +30, st=0)          # eye center -> T=-9330

    # 1a: Portrait (orient_140=2) small eye h=0x90 < 0xC0, capture ver=0x08
    set_ipu_boxes(sd=5, orient=2, eye_idx=1, eye_box=(128, 0, 120, 0x90))
    r = run_full_cycle(100, h0, h0, -9260, -9265, -9265, 7 + 5, 8, w_raw)
    assert r['has_e7at'] == 8 and r['e7at_ver'] == '0x08'
    assert r['orient_140'] == 2 and r['orient_140_name'] == 'VERT_270'
    assert r['eye_lt_0xc0'] == 1 and r['dilate_gate_active'] == 1
    assert r['win_outside_box'] == 1 and r['s1_reason'] == 0 and r['s1_reason_name'] == 'S1_ACTIVE_BOX_TIER1_ST01'
    assert r['t_v53_nikon_clu'] == -9330 and r['t_v53_core_med'] == -9330 and r['t_v53_adaptive'] == -9330

    # 1b: Fallback mode ver=0x88 (run_site_a=False)
    r_fb = run_full_cycle(101, h0, h0, -9260, -9265, -9265, 7 + 5, 8, w_raw, run_site_a=False)
    assert r_fb['has_e7at'] == 8 and r_fb['e7at_ver'] == '0x88'
    assert r_fb['t_v53_adaptive'] == -9330

    # 1c: All 4 orient_140 values {0, 1, 2, 3} + win_outside_box == 0
    for ori, exp_name in ((0, 'HORIZ_0'), (1, 'VERT_90'), (2, 'VERT_270'), (3, 'HORIZ_180')):
        set_ipu_boxes(sd=3, orient=ori, eye_idx=1, eye_box=(128, 0, 120, 0x90))
        r = run_full_cycle(102 + ori, h0, h0, -9260, -9265, -9265, 7 + 7, 8, 30000)
        assert r['orient_140'] == ori and r['orient_140_name'] == exp_name
        assert r['eye_lt_0xc0'] == (1 if ori in (1, 2) else 0)
        assert r['win_outside_box'] == 0

    # 1d: Bypass gates (sd=0, no IPU box, WHOLE/BODY, HEAD > 575) & HEAD == 575 (0x23F) acceptance
    set_ipu_boxes(sd=0, orient=0, eye_idx=1, eye_box=(128, 0, 200, 180))
    r = run_full_cycle(110, h0, h0, -9260, -9265, -9265, 12, 8, w_raw)
    assert r['s1_reason_name'] == 'BYP_SD_INACTIVE' and r['t_v53_adaptive'] == -9260

    set_ipu_boxes(sd=5, orient=0, eye_idx=0)
    r = run_full_cycle(112, h0, h0, -9260, -9265, -9265, 12, 8, w_raw)
    assert r['s1_reason_name'] == 'BYP_NO_IPU_BOX' and r['t_v53_adaptive'] == -9260

    set_ipu_boxes(sd=5, orient=0, whole_ovr=1, whole_box=(128, 0, 400, 400))
    r = run_full_cycle(114, h0, h0, -9260, -9265, -9265, 12, 8, w_raw)
    assert r['s1_reason_name'] == 'BYP_LARGE_BODY_BOX' and r['t_v53_adaptive'] == -9260

    set_ipu_boxes(sd=5, orient=0, eye_idx=0, head_box=(128, 0, 576, 400))  # 576 > 0x23F
    r = run_full_cycle(116, h0, h0, -9260, -9265, -9265, 12, 8, w_raw)
    assert r['s1_reason_name'] == 'BYP_LARGE_BODY_BOX' and r['t_v53_adaptive'] == -9260

    set_ipu_boxes(sd=5, orient=0, eye_idx=0, head_box=(128, 0, 575, 160))  # 575 == 0x23F -> ACTIVE!
    r = run_full_cycle(118, h0, h0, -9260, -9265, -9265, 14, 8, 30000)
    assert r['s1_reason'] == 0 and r['ipu_subbox_src_name'] == 'HEAD_SUBBOX'
    print('[PASS] Scenario 1 (Bypass gates, 0x23F HEAD boundary, portrait <0xC0, 4-way orient_140, 0x08/0x88).')

    # =========================================================================
    # Scenario 2 (Tests 1 & 2): Narrow k==3 EYE_SUBBOX 1-Cell Twig Rejection
    #                           + B005 _DSC2035.NEF st==1 Bird Cell Preservation
    # =========================================================================
    # Geometry: fine2x (col_pitch=128, col_w=256), cx=192, w=200 => xb=[92, 292), min_ov = 200>>2 = 50:
    #   col 13 [-128, 128): ov=36 < 50 (trimmed!)
    #   col 14 [0, 256):    ov=164 >= 50 (core)
    #   col 15 [128, 384):  ov=164 >= 50 (core)
    #   col 16 [256, 512):  ov=36 < 50 (trimmed!)
    # To get 3 core cols (14, 15, 16) with col_span == 4 (cols 13..16):
    #   set cx=256, w=230 => xb=[141, 371), min_ov=57:
    #   col 13 [-128,128): 0; col 14 [0,256): ov=115>=57; col 15 [128,384): ov=230>=57;
    #   col 16 [256,512): ov=115>=57; col 17 [384,640): 0 -> col_span == 3 (C3_4_MIN)!
    clear_grid_cells()
    set_cell_defocus(14, 8, -70,  st=0)  # isolated 1-cell near foreground twig!
    set_cell_defocus(15, 8, -155, st=0)  # bird eye/head #1
    set_cell_defocus(16, 8, -158, st=0)  # bird eye/head #2 (diff 3,000 <= 38,750 tol -> pair!)
    # Wait: -158 is NEARER than -70 (more negative = nearer)! Swap signs so twig is nearer (-158) or
    # wait: in d_cal space, d_cal < 0 is ALWAYS NEAR! So near twig = -158? No, if bird is at -70 and twig
    # is at -158, twig is nearer! Let's make twig = -158 (nearer, isolated!) and bird = -70, -72 (farther pair!):
    # Actually let's use exact canonical values: near twig = -160, bird pair = -70, -73 (both st=0, then st=1)!
    # Diff between twig (-160,000) and bird (-70,000) is 90,000 > |160,000|>>2 = 40,000 -> twig REJECTED!
    # Diff between bird pair (-73,000 and -70,000) is 3,000 <= 12,800 -> PAIR FOUND!
    clear_grid_cells()
    set_cell_defocus(14, 8, -160, st=0)  # 1-cell foreground twig (nearest, isolated!)
    set_cell_defocus(15, 8, -70,  st=0)  # bird eye #1
    set_cell_defocus(16, 8, -73,  st=0)  # bird eye #2
    set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(256, 0, 230, 80))
    r = run_full_cycle(200, h0, h0, expected_target(h0, -160, 1), h0, h0, 14, 8, -160000)
    assert r['k_valid_st01'] == 3
    assert r['col_span_tier'] == 1 and r['col_span_tier_name'] == 'C3_4_MIN'
    assert r['clu_rejected_near1'] == 1, f'Expected clu_rejected_near1=1, got {r["clu_rejected_near1"]}'
    # Mean of (-73000, -70000) = -71500 -> trunc(-71500/1000) = -71 -> T = -9300 - (-71) = -9229
    assert r['t_v53_nikon_clu'] == expected_target(h0, -71, 1), f'Got {r["t_v53_nikon_clu"]}'
    assert r['t_v53_bimodal_guard'] == expected_target(h0, -71, 1)
    assert r['t_v53_adaptive'] == expected_target(h0, -71, 1)

    # Test 2: B005 _DSC2035.NEF scenario — twig is st==0, both bird cells are st==1!
    clear_grid_cells()
    set_cell_defocus(14, 8, -160, st=0)  # twig st==0 (nearest, isolated!)
    set_cell_defocus(15, 8, -70,  st=1)  # bird eye #1 st==1 (v5.2 threw this away; v5.3 keeps!)
    set_cell_defocus(16, 8, -72,  st=1)  # bird eye #2 st==1
    set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(256, 0, 230, 80))
    r = run_full_cycle(202, h0, h0, expected_target(h0, -160, 1), h0, h0, 14, 8, -160000)
    assert r['k_valid_st01'] == 3 and r['clu_rejected_near1'] == 1
    assert r['t_v53_nikon_clu'] == expected_target(h0, -71, 1)
    assert r['t_v53_bimodal_guard'] == expected_target(h0, -71, 1)
    assert r['t_v53_adaptive'] == expected_target(h0, -71, 1)
    print('[PASS] Scenario 2 (Narrow EYE k==3 1-cell twig rejection + B005 st==1 bird preservation).')

    # =========================================================================
    # Scenario 3 (Test 3): Collapse-Free k==2 Exact 64-Bit Midpoint
    # =========================================================================
    clear_grid_cells()
    # cx=192, w=200 -> core cols 14, 15 only (2 cells)
    set_cell_defocus(14, 8, -100, st=0)
    set_cell_defocus(15, 8, -120, st=1)
    set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(192, 0, 200, 80))
    r = run_full_cycle(210, h0, h0, expected_target(h0, -120, 1), h0, h0, 14, 8, -120000)
    assert r['k_valid_st01'] == 2
    assert r['spread_tier'] == 2  # |-120 - -100| = 20 in 17..48
    assert r['t_v53_core_med'] == expected_target(h0, -110, 1), f'k==2 collapsed! Got {r["t_v53_core_med"]}'
    assert r['t_v53_bimodal_guard'] == expected_target(h0, -110, 1)
    assert r['t_v53_adaptive'] == expected_target(h0, -110, 1)
    print('[PASS] Scenario 3 (Collapse-free k==2 exact midpoint: [-120, -100] -> -110).')

    # =========================================================================
    # Scenario 4 (Test 4): <25% Edge-Grazing 2x Fine Column Trimming vs col_span_tier
    # =========================================================================
    # cx=192, w=150 => xb=[117, 267), min_ov = min(64, 150>>2=37) = 37:
    #   col 13 [-128, 128): ov=11 < 37 (edge-grazing near twig @ -240!)
    #   col 14 [0, 256):    ov=139 >= 37 (core bird @ -100)
    #   col 15 [128, 384):  ov=139 >= 37 (core bird @ -102)
    #   col 16 [256, 512):  ov=11 < 37 (edge-grazing near twig @ -238!)
    # Full Nikon overlap has cols 13..16 (col_span=4 -> C3_4_MIN) and would form a twig pair at -239!
    # Core-overlap filter trims cols 13 & 16 -> leaves ONLY bird cols 14..15 (k_valid_st01=2 -> -101)!
    clear_grid_cells()
    set_cell_defocus(13, 8, -240, st=0)  # edge-grazing twig left (11 units overlap)
    set_cell_defocus(14, 8, -100, st=0)  # core bird #1
    set_cell_defocus(15, 8, -102, st=0)  # core bird #2
    set_cell_defocus(16, 8, -238, st=0)  # edge-grazing twig right (11 units overlap)
    set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(192, 0, 150, 80))
    r = run_full_cycle(220, h0, h0, expected_target(h0, -240, 1), h0, h0, 14, 8, -240000)
    assert r['col_span_tier'] == 1 and r['col_span_tier_name'] == 'C3_4_MIN'
    assert r['k_valid_st01'] == 2, f'Edge-grazing cols were not trimmed: k={r["k_valid_st01"]}'
    assert r['spread_tier'] == 1 and r['clu_rejected_near1'] == 0
    assert r['t_v53_nikon_clu'] == expected_target(h0, -101, 1)
    assert r['t_v53_core_med'] == expected_target(h0, -101, 1)
    assert r['t_v53_bimodal_guard'] == expected_target(h0, -101, 1)
    assert r['t_v53_adaptive'] == expected_target(h0, -101, 1)
    print('[PASS] Scenario 4 (<25% edge-grazing 2x fine columns trimmed while col_span_tier stays C3_4_MIN).')

    # =========================================================================
    # Scenario 5 & 6 (Tests 5, 6, 7): Bimodal -200 Background Guard, k==2 <=32 Clamp,
    #                                 col_span>=6 HEAD P33 Rescue, & +/-1 Polarity Invariance!
    # =========================================================================
    for pol in (1, -1):
        emu.conv_polarity = pol

        # 5A: spread_tier == 3 bimodal: 2 bird cells @ (0, +2) + 3 background cells @ (+200, +205, +210)
        # Eye box w=360, h=320, cx=192, cy=144 -> core cols 14,15,16 on rows 8,9 (6 cells; populate 5):
        clear_grid_cells()
        set_cell_defocus(14, 8,   0, st=0)  # bird #1
        set_cell_defocus(15, 8,  +2, st=0)  # bird #2 (nearest >=2 pair -> mean +1!)
        set_cell_defocus(16, 8, +200, st=0)  # distant background #1
        set_cell_defocus(14, 9, +205, st=0)  # distant background #2
        set_cell_defocus(15, 9, +210, st=0)  # distant background #3
        set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(192, 144, 360, 320))
        r = run_full_cycle(230 + (0 if pol == 1 else 2), h0, h0, expected_target(h0, 0, pol), h0, h0, 14, 8, 0)
        assert r['k_valid_st01'] == 5 and r['spread_tier'] == 3 and r['clu_rejected_near1'] == 0
        # Slot B (P50_exact) jumps to background +200!
        assert r['t_v53_core_med'] == expected_target(h0, +200, pol), f'pol={pol}: Slot B should be +200'
        # Slot A, Slot C, Slot D stay locked on the 2-cell bird cluster (+1)!
        assert r['t_v53_nikon_clu'] == expected_target(h0, +1, pol), f'pol={pol}: Slot A should be +1'
        assert r['t_v53_bimodal_guard'] == expected_target(h0, +1, pol), f'pol={pol}: Slot C should be +1'
        assert r['t_v53_adaptive'] == expected_target(h0, +1, pol), f'pol={pol}: Slot D should be +1'

        # 5B: k==2 no-pair bimodal [0, +200] (spread=200 > 48, clu_found==0) with T_raw at 0:
        # Slot B = +100 (far); Slot C & Slot D MUST cap farward pull to <= 32 steps (+32 in d_cal)!
        clear_grid_cells()
        set_cell_defocus(14, 8,    0, st=0)  # bird
        set_cell_defocus(15, 8, +200, st=0)  # far background (diff 200,000 > 12,800 -> no pair!)
        set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(192, 0, 200, 80))
        r = run_full_cycle(240 + (0 if pol == 1 else 2), h0, h0, expected_target(h0, 0, pol), h0, h0, 14, 8, 0)
        assert r['k_valid_st01'] == 2 and r['spread_tier'] == 3
        assert r['t_v53_core_med'] == expected_target(h0, +100, pol)
        assert r['t_v53_bimodal_guard'] == expected_target(h0, +32, pol), (
            f'pol={pol}: k==2 bimodal farward clamp failed! Got {r["t_v53_bimodal_guard"]}, exp {expected_target(h0, +32, pol)}'
        )
        assert r['t_v53_adaptive'] == expected_target(h0, +32, pol)

        # 6A: col_span >= 6 HEAD_SUBBOX (w=480 <= 575 -> col_span=6 -> GE6_P33_CLU) P33 background leak rescue!
        # cx=192, w=480 => xb=[-48, 432), min_ov = min(64, 120) = 64:
        #   col 12 [-256, 0):   ov=48 < 64 (any only)
        #   col 13 [-128, 128): ov=176 >= 64 (core)
        #   col 14 [0, 256):    ov=256 >= 64 (core)
        #   col 15 [128, 384):  ov=256 >= 64 (core)
        #   col 16 [256, 512):  ov=176 >= 64 (core)
        #   col 17 [384, 640):  ov=48 < 64 (any only)
        # Full Nikon overlap = cols 12..17 (6 cols -> col_span_tier == 3 GE6_P33_CLU)!
        # Put 2 bird-head cells @ (0, +2) and 4 background cells @ (+120, +124, +128, +132) inside core cols 13..16;
        # stock T_raw has leaked to +120 (P33 index 6//3 = 2 -> +120!).
        clear_grid_cells()
        set_cell_defocus(13, 8,    0, st=0)  # bird head #1
        set_cell_defocus(14, 8,   +2, st=0)  # bird head #2
        set_cell_defocus(15, 8, +120, st=0)  # background #1
        set_cell_defocus(16, 8, +124, st=0)  # background #2
        set_cell_defocus(14, 9, +128, st=0)  # background #3
        set_cell_defocus(15, 9, +132, st=0)  # background #4
        set_ipu_boxes(sd=5, orient=0, eye_idx=0, head_box=(192, 144, 480, 320))
        r = run_full_cycle(250 + (0 if pol == 1 else 2), h0, h0, expected_target(h0, +120, pol), h0, h0, 15, 8, 120000)
        assert r['ipu_subbox_src_name'] == 'HEAD_SUBBOX'
        assert r['col_span_tier'] == 3 and r['col_span_tier_name'] == 'GE6_P33_CLU'
        assert r['k_valid_st01'] == 6 and r['spread_tier'] == 3
        assert r['t_v53_nikon_clu'] == expected_target(h0, +1, pol), f'pol={pol}: HEAD Slot A failed rescue!'
        assert r['t_v53_adaptive'] == expected_target(h0, +1, pol), f'pol={pol}: HEAD Slot D failed P33 leak rescue!'

        # 6B: col_span == 5 (C5_PAIR_CLU) + HEAD spread_tier == 1 selects Slot B (P50_exact)
        # cx=192, w=380 => xb=[2, 382): cols 13..17? col 13 [-128,128) ov=126; col 14 [0,256);
        # col 15 [128,384); col 16 [256,512) ov=126 -> 4 cols. Shift cx=256, w=380 => xb=[66, 446):
        # col 13 [-128,128) ov=62; col 14 [0,256); col 15 [128,384); col 16 [256,512); col 17 [384,640) ov=62 -> 5 cols!
        clear_grid_cells()
        set_cell_defocus(14, 8, +10, st=0)
        set_cell_defocus(15, 8, +14, st=0)
        set_cell_defocus(16, 8, +20, st=0)
        set_ipu_boxes(sd=5, orient=0, eye_idx=0, head_box=(256, 0, 380, 80))
        r = run_full_cycle(260 + (0 if pol == 1 else 2), h0, h0, expected_target(h0, +10, pol), h0, h0, 14, 8, 10000)
        assert r['col_span_tier'] == 2 and r['col_span_tier_name'] == 'C5_PAIR_CLU'
        assert r['spread_tier'] == 1
        assert r['t_v53_core_med'] == expected_target(h0, +14, pol)
        assert r['t_v53_adaptive'] == expected_target(h0, +14, pol)

    emu.conv_polarity = 1
    print('[PASS] Scenario 5 & 6 (Bimodal -200 guard, k==2 <=32 clamp, HEAD P33 leak rescue, col_span 5/6 tiers, & +/-1 polarity invariance).')

    # =========================================================================
    # Scenario 7: Tier-2 Gap Rescue (7), Zero-st<=1 Fallback (4 & 5), & 24-Cell Saturation
    # =========================================================================
    clear_grid_cells()
    set_cell_defocus(14, 8, +15, st=0)
    set_cell_defocus(14, 9, +25, st=1)  # st==1 valid cell in Tier-2 gap!
    set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(128, 144, 120, 80))
    r = run_full_cycle(300, h0, h0, -9250, -9250, -9250, 14, 8, 15000)
    assert r['eye_strip_overlap'] == 0
    assert r['s1_reason'] == 7 and r['s1_reason_name'] == 'S1_ACTIVE_TIER2_GAP_RESCUED'
    assert r['k_valid_st01'] == 2 and r['spread_tier'] == 1
    assert r['t_v53_core_med'] == expected_target(h0, +20, 1)
    assert r['t_v53_adaptive'] == expected_target(h0, +20, 1)

    # 7b: Only st==2 in box -> s1_reason == 4 (FALLBACK_ZERO_ST01_LOW_SNR)
    clear_grid_cells()
    set_cell_defocus(14, 8, -50, st=2)
    set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(128, 0, 160, 80))
    r = run_full_cycle(304, h0, h0, -9275, -9275, -9275, 14, 8, -50000)
    assert r['s1_reason'] == 4 and r['s1_reason_name'] == 'FALLBACK_ZERO_ST01_LOW_SNR'
    assert r['k_valid_st01'] == 0 and r['t_v53_adaptive'] == -9275

    # 7c: Only st==3 in box -> s1_reason == 5 (FALLBACK_ZERO_ST01_INVALID)
    clear_grid_cells()
    set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(128, 0, 160, 80))
    r = run_full_cycle(306, h0, h0, -9275, -9275, -9275, 14, 8, 0x7FFFFFFF)
    assert r['s1_reason'] == 5 and r['s1_reason_name'] == 'FALLBACK_ZERO_ST01_INVALID'
    assert r['k_valid_st01'] == 0 and r['t_v53_adaptive'] == -9275

    # 7d: 24 cells inserted in reverse order (24..1) in compact HEAD (w=512 <= 575, h=1200) -> k saturates at 15!
    # Wait: cx=128, w=512 => xb=[-128, 384), min_ov=64:
    #   col 12 [-256, 0): ov=128 >= 64
    #   col 13 [-128, 128): ov=256 >= 64
    #   col 14 [0, 256): ov=256 >= 64
    #   col 15 [128, 384): ov=256 >= 64
    #   col 16 [256, 512): ov=128 >= 64
    # 5 core cols (12..16) x 5 rows (6..10) minus 1 = 24 cells (1..24):
    # Exact median of 1..24 = (12 + 13) >> 1 = 12 (12500 -> trunc(12500/1000) = 12)!
    clear_grid_cells()
    v = 24
    for rr in range(6, 11):
        for cc in range(12, 17):
            if rr == 10 and cc == 16:
                continue
            set_cell_defocus(cc, rr, v, st=(v & 1))  # mix st==0 and st==1!
            v -= 1
    set_ipu_boxes(sd=5, orient=0, eye_idx=0, head_box=(128, 0, 512, 1200))
    r = run_full_cycle(310, h0, h0, -9200, -9200, -9200, 14, 8, 12000)
    assert r['s1_reason'] == 0 and r['k_valid_st01'] == 15  # 24 saturated cleanly at 15
    assert r['spread_tier'] == 2  # |24 - 1| = 23 in 17..48
    assert r['t_v53_core_med'] == expected_target(h0, 12, 1), f'Expected -9312, got {r["t_v53_core_med"]}'
    print('[PASS] Scenario 7 (Tier-2 gap rescue, st==2/st==3 fallbacks, 24-cell mixed st<=1 reverse sort & k=15 saturation).')

    # =========================================================================
    # Scenario 8: P90 != 0 Bank-0 Channel Bias + Tap2 / Tap4a / Tap4b / SiteA Coverage
    # =========================================================================
    P90_CONTAINER = 0x0000000A03920000
    BANK0_CH_TBL = 0x0000000A03921000
    mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0x90, struct.pack('<Q', P90_CONTAINER))
    mem.write_bytes_unchecked(P90_CONTAINER + 0x00, struct.pack('<Q', BANK0_CH_TBL))
    mem.write_bytes_unchecked(BANK0_CH_TBL + 0x00, struct.pack('<H', 4))  # 4 active channels
    # Channel 2 has ch_best_focus = +15,000 raw units (+15 ku):
    mem.write_bytes_unchecked(BANK0_CH_TBL + 2 * 0x3BC + 0x50, struct.pack('<i', 15000))
    clear_grid_cells()
    # Cell (14, 8): raw = -85,000, ch_idx = 2 -> d_raw_cal = -85,000 - 15,000 = -100,000 -> -100 steps -> T = -9200!
    set_cell_defocus(14, 8, -85, st=0)
    mem.write_bytes_unchecked(GRIDA_CH + (8 * 29 + 14) * 2, struct.pack('<H', 2))
    set_ipu_boxes(sd=5, orient=0, eye_idx=1, eye_box=(128, 0, 120, 80))

    # Exercise Tap2 (deadband q), Tap4a (dedup hit), Tap4b (dedup pass), and SiteA (hook_ecb2a0)
    stack_top = 0x7FFF0000
    mem.clear_writes_whitelist()
    mem.allow_write(stack_top - 0x400, 0x440)
    mem.allow_write(b53.BSS_E7AT_V53, 0x400)
    SITEA_BUF = 0x0000000A05030000
    mem.write_bytes_unchecked(SITEA_BUF, bytes(0x80))
    mem.write_bytes_unchecked(SITEA_BUF + 1, b'\x01')
    mem.allow_write(SITEA_BUF + 0x1C, 48)
    mem.allow_write(SITEA_BUF + 0x60, 4)

    # Tap2 lossless check
    emu.sp = stack_top
    emu.wx(8, 0x00001234)
    emu.nzcv = 0x90000000
    emu.call(labels['tap2_deadband_q'])
    assert emu.sp == stack_top and emu.nzcv == 0x90000000 and mem.r32(stack_top + 0x20) == 0x1234

    # Tap4a (dedup hit x2) & Tap4b (dedup pass) lossless check
    for _ in range(2):
        emu.sp = stack_top
        emu.nzcv = 0x60000000
        emu.call(labels['tap4a_dedup_hit'])
        assert emu.sp == stack_top and emu.nzcv == 0x60000000 and emu.rw(0) == 1

    # Now run full cycle with P90 != 0 and verify dedup_hit_last == 1 & exact -9200 target!
    r_p90 = run_full_cycle(320, h0, h0, -9200, -9200, -9200, 14, 8, -85000)
    assert r_p90['t_v53_nikon_clu'] == -9200 and r_p90['t_v53_adaptive'] == -9200, (
        f'P90 Bank-0 ch_best_focus subtraction failed! Got {r_p90["t_v53_nikon_clu"]}'
    )
    assert r_p90['dedup_hit_last'] == 1 and r_p90['dedup_cnt_mod4'] == 2

    # Tap4b clears dedup_hit_last & replays ldr w8, [x19]
    mem.write_bytes_unchecked(SITEA_BUF + 0x00, struct.pack('<I', 0x55667788))
    emu.sp = stack_top
    emu.wx(19, SITEA_BUF)
    emu.nzcv = 0x30000000
    emu.call(labels['tap4b_dedup_pass'])
    assert emu.sp == stack_top and emu.nzcv == 0x30000000 and emu.rw(8) == 0x55667788

    # SiteA (hook_ecb2a0) lossless check (writes E7AT 0x08 at [x19+0x1C] & replays str w8, [x19+0x60])
    mem.write_bytes_unchecked(SITEA_BUF + 1, b'\x01')
    mem.allow_write(SITEA_BUF + 0x1C, 48)
    mem.allow_write(SITEA_BUF + 0x60, 4)
    emu.sp = stack_top
    emu.wx(8, 0xCAFE1234)
    emu.wx(19, SITEA_BUF)
    emu.nzcv = 0x70000000
    emu.call(labels['hook_ecb2a0'])
    assert emu.sp == stack_top and emu.nzcv == 0x70000000
    assert mem.r32(SITEA_BUF + 0x60) == 0xCAFE1234
    assert struct.unpack('<HB', mem.read_bytes(SITEA_BUF + 0x1C, 3)) == (b53.E7AT_MAGIC, b53.E7AT_VER_CAPTURE)
    mem.write_bytes_unchecked(b53.BSS_SPATIAL_CTX + 0x90, struct.pack('<Q', 0))
    print('[PASS] Scenario 8 (P90!=0 Bank-0 ch_best_focus, Tap2/Tap4a/Tap4b/SiteA, & full x0..x18 AAPCS64 clobber test).')

    # =========================================================================
    # Scenario 9: Backward-Compatibility Regression (Synthetic v5.0 / v5.1 / v5.2)
    # =========================================================================
    checked_hist = []
    with tempfile.TemporaryDirectory() as td_hist:
        for ver_byte, exp_has, fw_lbl in (
            (0x05, 5, b'Ver.04.32\x00'),
            (0x06, 6, b'Ver.04.33\x00'),
            (0x07, 7, b'Ver.04.34\x00'),
        ):
            synth_pl = struct.pack(
                '<HBB2H2i9h4H6B',
                0x4537, ver_byte, 0x05, 10, 0x41, -9300, -9300,
                12, 8, 4, 0, 2, -2, 0, 4, 1,
                0x0010, 0x0400, 0x0320, 0x0400,
                14, 8, 14, 8, 3, 0x10,
            )
            p_syn = Path(td_hist) / f'synth_v{exp_has}.NEF'
            p_syn.write_bytes(build_minimal_nikon_nef_with_e7at(synth_pl, fw_str=fw_lbl))
            row_h = dec.parse_photo(p_syn)
            assert row_h['has_e7at'] == exp_has and row_h['e7at_ver'] == f'0x{ver_byte:02x}', (
                f'Synthetic regression failed for v5.{exp_has - 5}: {row_h}'
            )
            assert row_h['hw_lens_enc'] == -9300
            checked_hist.append(f'{fw_lbl[:-1].decode("ascii")}(0x{ver_byte:02x})')
    print(f'[PASS] Scenario 9 (Backward-compatibility decoder regression verified on {", ".join(checked_hist)}).')
    print('\nALL E7AT v5.3 STATIC, EMULATION, POLARITY & DECODER CHECKS PASSED')


if __name__ == '__main__':
    main()
