#!/usr/bin/env python3
"""Build Nikon Z8 C 3.11 firmware with zero-risk read-only Photo-AF telemetry (E7AT v3, 04.24).

Injects a strictly read-only 48-byte snapshot of EXPEED 7 internal 32-bit Photo AF
(still-photo engine) and 1000 Hz lens servo state into the unused mirrorless padding
window AFInfo2[12..59] (0x0C..0x3B) on every NEF and JPEG/HEIF capture, without
altering any AF control flow, thresholds, timers, registers, or processor flags.

Requirements:
  1. Official Nikon Z8 C 3.11 firmware file `Z_8_0311.bin` (99,051,117 bytes,
     SHA-256: d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96),
     obtained directly from Nikon by the user.
  2. Extracted `NikonFirmwarePatch v0.5.1` toolkit directory (`--toolkit`) for
     container unpacking, CRC/SHA-1 repackaging, and independent verification:
     https://github.com/XinmiaoZhao/NikonFirmwarePatch/releases/tag/v0.5.1
  3. Python 3.10+ with `capstone==5.0.7` (`pip install -r requirements.txt`).

Expected deterministic output (--version 04.24 --tag t2):
  - Z_8_0424.bin (99,051,117 bytes)
  - SHA-256: b4a8134fd480c8c379c84e51f37b1a2d5dfd35bb574361f7dcd39a6bcbcd8129
"""
import argparse
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
EG_BASE_VA = 0x40160000
EG_START_IN_BODY = 581844
EG_BYTES = 81807711

# Code cave in unused zero gap of first .text segment [0x40200000..0x40C00000)
CAVE_VA = 0x40BC0000
CAVE_EG_OFF = CAVE_VA - EG_BASE_VA              # 0x0A60000
LOADER_CEIL_VA = 0x40BC1000
LOADER_SITE_VA = 0x41184D8C
LOADER_SITE_OFF = LOADER_SITE_VA - EG_BASE_VA   # 0x1024D8C
STOCK_LOADER_BYTES = bytes.fromhex('081e9fd26811a8f2')

# Three 4-byte hook sites in Z8 C 3.11 MAIN (eg2070_0311b0.bi):
SITE_A_VA = 0x40ECB2A0                          # Inside 0x40ECB1C0 per-shot CapInfo AF snapshot
SITE_A_OFF = SITE_A_VA - EG_BASE_VA             # 0x0D6B2A0: str w8, [x19, #0x60]
SITE_A_ORIG = 0xB9006268

SITE_B_VA = 0x40F2EA84                          # Epilogue of 0x40F2E6E0 per-shot AF metadata snapshot
SITE_B_OFF = SITE_B_VA - EG_BASE_VA             # 0x0DCEA84: ldp x19, x30, [sp, #0x50]
SITE_B_ORIG = 0xA9457BF3
SITE_B_RESUME_VA = 0x40F2EA88

SITE_C_VA = 0x406ED45C                          # Inside 0x406ED338 AFInfo2 (0x00B7) mirrorless branch
SITE_C_OFF = SITE_C_VA - EG_BASE_VA             # 0x058D45C: strb w9, [x21, #0x4a]
SITE_C_ORIG = 0x39012AA9

# Pure read-only firmware helper returning latest 42-byte packet ptr in 1kHz lens DMA ring:
FW_GET_LENS_DMA_PKT_VA = 0x4117A320
LENS_DMA_RING_BASE = 0x0000000A161E82C0         # 1000 slots * 0x2A bytes (last slot +0xA3E6)
LENS_DMA_LAST_OFF = 0xA3E6
LENS_GUARD_ATTACHED = 0x0000000A045A58E0        # u32 != 0 when lens attached (verified @ 0x41079F58)
LENS_GUARD_BUSY_FLAG = 0x0000000A045B6B20       # u8  == 0 when lens comm ready
LENS_GUARD_MOUNT_STATE = 0x0000000A045A5960     # u32[+0x20] = mount (1=Z, 3=FTZ); u8[+0x24] != 0 when CPU lens ready
LENS_DMA_CH_IDX = 0x0000000A04975C58            # u32 DMA channel index (< 16)
LENS_DMA_DESC_TABLE = 0x0000000A028135F0        # 0xE8-byte DMA channel descriptors

# Compile-time static BSS addresses for Photo / Stills AF read by E7AT v3 (strictly read-only):
BSS_PHOTO_RING_SLOT = 0x0000000A0291FC28        # u16 Photo AF 8-slot evaluation ring index (0..7)
BSS_PHOTO_AF_SEQ = 0x0000000A037513AC           # u16 Photo AF master evaluation frame counter (+1 per frame)
BSS_PHOTO_SUMMARY = 0x0000000A03547DC0          # Nikon Photo AF summary (+0x18 drive_ms, +0x1C pos_at_drive, +0x20 pos, +0x24 eval_ms, +0x31 focus_st, +0x35 op, +0xF5 hold, +0xFA range)
BSS_PHOTO_PDAF_PKT = 0x0000000A037668FC         # 28B winning Photo AF channel & PDAF defocus packet (+0x00 det, +0x02 final_def, +0x04 ch, +0x08 def_q8, +0x0C def_01, +0x14 rel, +0x16 cspan)
BSS_PHOTO_SERVO = 0x0000000A037DBC08            # Photo AF-C servo solver & deadband (+0x03 db_substate, +0x04 decision_mode, +0x0C target_pos, +0x10 pred_step, +0x2C pred_lock)
BSS_PHOTO_PREDICTOR = 0x0000000A037DB940        # Photo AF-C velocity predictor (+0x00 target_velocity)
BSS_PHOTO_DRIVE_CMD = 0x0000000A037D2040        # 0x94B issued lens focus motor command (+0x00 opcode, +0x14 step_delta, +0x20 speed_arg, +0x24 cmd_target_pos)
BSS_DRIVE_RING_SLOT = 0x0000000A03755D74        # u16 4-slot lens motor drive ring index (0..3, +1 per motor packet)

# Cross-engine fallbacks & dispatch monitors:
BSS_MASTER_OUT = 0x0000000A037567E8             # All-mode AF output (+0x98 = 0xA03756880 hybrid_mode)
BSS_DISPATCH_MASK = 0x0000000A03E1CAD8          # Top-level AF engine bitmask (bit6=Engine1 PDAF, bit0=Engine2)
BSS_ENG2_LENS_POS = 0x0000000A038FFED8          # i32 cached lens encoder fallback #1
BSS_ENG1_LENS_POS = 0x0000000A037D1F20          # i32 cached lens encoder fallback #2
BSS_ISP_PDAF_DEF = 0x0000000A03BBACA0           # i32 ISP hardware raw Q8 PDAF defocus fallback
BSS_HYBRID_PDAF_CTX = 0x0000000A034F7968        # Hybrid PDAF context (+0x10 scaled 0.1-unit defocus fallback)

E7AT_MAGIC = 0x4537
E7AT_VER_CAPTURE = 0x03
E7AT_VER_FALLBACK = 0x83


class CheckedAsm:
    """Deterministic AArch64 assembler with per-instruction Capstone verification."""

    def __init__(self, base_va: int):
        self.base_va = base_va
        self.items = []
        self.labels = {}

    @property
    def pc(self) -> int:
        return self.base_va + 4 * len(self.items)

    def label(self, name: str):
        if name in self.labels:
            raise ValueError(f'Duplicate label: {name}')
        self.labels[name] = self.pc

    def target(self, ref) -> int:
        return self.labels[ref] if isinstance(ref, str) else int(ref)

    def emit(self, word: int, mnem: str, op_check: str = ''):
        self.items.append((self.pc, word & 0xFFFFFFFF, mnem, op_check))

    def emit_rel(self, fn, mnem: str, op_check: str = ''):
        self.items.append((self.pc, fn, mnem, op_check))

    @staticmethod
    def _uimm(val: int, bits: int) -> int:
        if not (0 <= val < (1 << bits)):
            raise ValueError(f'Unsigned immediate {val:#x} out of {bits}-bit range')
        return val

    @staticmethod
    def _simm(val: int, bits: int) -> int:
        lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
        if not (lo <= val <= hi):
            raise ValueError(f'Signed immediate {val:#x} out of {bits}-bit range')
        return val & ((1 << bits) - 1)

    # ---- Stack & frame helpers ----
    def sub_sp(self, imm12: int):
        self.emit(0xD1000000 | (self._uimm(imm12, 12) << 10) | (31 << 5) | 31, 'sub', 'sp, sp')

    def add_sp(self, imm12: int):
        self.emit(0x91000000 | (self._uimm(imm12, 12) << 10) | (31 << 5) | 31, 'add', 'sp, sp')

    def stp_sp(self, rt: int, rt2: int, off: int):
        if off % 8 != 0:
            raise ValueError(f'stp offset {off} not multiple of 8')
        self.emit(0xA9000000 | (self._simm(off // 8, 7) << 15) | (rt2 << 10) | (31 << 5) | rt, 'stp', '[sp')

    def ldp_sp(self, rt: int, rt2: int, off: int):
        if off % 8 != 0:
            raise ValueError(f'ldp offset {off} not multiple of 8')
        self.emit(0xA9400000 | (self._simm(off // 8, 7) << 15) | (rt2 << 10) | (31 << 5) | rt, 'ldp', '[sp')

    def str_x_sp(self, rt: int, off: int = 0):
        if off % 8 != 0:
            raise ValueError(f'str_x_sp offset {off} not multiple of 8')
        self.emit(0xF9000000 | (self._uimm(off // 8, 12) << 10) | (31 << 5) | rt, 'str', f'x{rt}, [sp')

    def ldr_x_sp(self, rt: int, off: int = 0):
        if off % 8 != 0:
            raise ValueError(f'ldr_x_sp offset {off} not multiple of 8')
        self.emit(0xF9400000 | (self._uimm(off // 8, 12) << 10) | (31 << 5) | rt, 'ldr', f'x{rt}, [sp')

    def mrs_nzcv(self, rt: int):
        self.emit(0xD53B4200 | rt, 'mrs', 'nzcv')

    def msr_nzcv(self, rt: int):
        self.emit(0xD51B4200 | rt, 'msr', 'nzcv')

    def emit_save_context(self):
        """Allocate 112-byte (16B-aligned) frame and save x0, x1, x8..x17, NZCV, x30."""
        self.sub_sp(0x70)
        self.stp_sp(0, 1, 0x00)
        self.stp_sp(8, 9, 0x10)
        self.stp_sp(10, 11, 0x20)
        self.stp_sp(12, 13, 0x30)
        self.stp_sp(14, 15, 0x40)
        self.stp_sp(16, 17, 0x50)
        self.mrs_nzcv(16)
        self.stp_sp(16, 30, 0x60)

    def emit_restore_context(self):
        """Restore NZCV, x30, x0, x1, x8..x17 and release 112-byte frame."""
        self.ldp_sp(16, 30, 0x60)
        self.msr_nzcv(16)
        self.ldp_sp(16, 17, 0x50)
        self.ldp_sp(14, 15, 0x40)
        self.ldp_sp(12, 13, 0x30)
        self.ldp_sp(10, 11, 0x20)
        self.ldp_sp(8, 9, 0x10)
        self.ldp_sp(0, 1, 0x00)
        self.add_sp(0x70)

    # ---- Moves & arithmetic ----
    def mov_w(self, rd: int, imm16: int):
        self.emit(0x52800000 | (self._uimm(imm16, 16) << 5) | rd, 'mov', f'w{rd}, ')

    def mov_w_zero(self, rd: int):
        self.emit(0x2A1F03E0 | rd, 'mov', f'w{rd}, wzr')

    def mov_wr(self, rd: int, rm: int):
        self.emit(0x2A0003E0 | (rm << 16) | rd, 'mov', f'w{rd}, w{rm}')

    def mov_xr(self, rd: int, rm: int):
        self.emit(0xAA0003E0 | (rm << 16) | rd, 'mov', f'x{rd}, x{rm}')

    def mov_x64(self, rd: int, val: int):
        self.emit(0xD2800000 | ((val & 0xFFFF) << 5) | rd, 'mov', f'x{rd}, ')
        for shift_idx in (1, 2, 3):
            chunk = (val >> (16 * shift_idx)) & 0xFFFF
            self.emit(0xF2800000 | (shift_idx << 21) | (chunk << 5) | rd, 'movk', f'x{rd}, ')

    def add_xi(self, rd: int, rn: int, imm12: int):
        self.emit(0x91000000 | (self._uimm(imm12, 12) << 10) | (rn << 5) | rd, 'add', f'x{rd}, x{rn}')

    def sub_xi(self, rd: int, rn: int, imm12: int):
        self.emit(0xD1000000 | (self._uimm(imm12, 12) << 10) | (rn << 5) | rd, 'sub', f'x{rd}, x{rn}')

    def add_x(self, rd: int, rn: int, rm: int):
        self.emit(0x8B000000 | (rm << 16) | (rn << 5) | rd, 'add', f'x{rd}, x{rn}, x{rm}')

    def sub_w(self, rd: int, rn: int, rm: int):
        self.emit(0x4B000000 | (rm << 16) | (rn << 5) | rd, 'sub', f'w{rd}, w{rn}, w{rm}')

    def cmp_wi(self, rn: int, imm12: int):
        self.emit(0x7100001F | (self._uimm(imm12, 12) << 10) | (rn << 5), 'cmp', f'w{rn}, ')

    def cmp_w(self, rn: int, rm: int):
        self.emit(0x6B00001F | (rm << 16) | (rn << 5), 'cmp', f'w{rn}, w{rm}')

    def cmp_x(self, rn: int, rm: int):
        self.emit(0xEB00001F | (rm << 16) | (rn << 5), 'cmp', f'x{rn}, x{rm}')

    def csel_x_eq(self, rd: int, rn: int, rm: int):
        self.emit(0x9A800000 | (rm << 16) | (0 << 12) | (rn << 5) | rd, 'csel', f'x{rd}, x{rn}, x{rm}, eq')

    def umaddl(self, rd: int, rn: int, rm: int, ra: int):
        self.emit(0x9BA00000 | (rm << 16) | (ra << 10) | (rn << 5) | rd, 'umaddl', f'x{rd}, w{rn}, w{rm}, x{ra}')

    def and_w_imm7(self, rd: int, rn: int):
        self.emit(0x12000800 | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, ')

    def and_w_imm_f(self, rd: int, rn: int):
        self.emit(0x12000C00 | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, #0xf')

    def lsr_wi(self, rd: int, rn: int, shift: int):
        self.emit(0x53007C00 | (self._uimm(shift, 5) << 16) | (rn << 5) | rd, 'lsr', f'w{rd}, w{rn}, #{shift}')

    def bfi_w(self, rd: int, rn: int, lsb: int, width: int):
        if not (1 <= lsb <= 31 and 1 <= width <= 32 - lsb):
            raise ValueError(f'Invalid bfi lsb={lsb}, width={width}')
        immr = (32 - lsb) & 31
        imms = width - 1
        self.emit(0x33000000 | (immr << 16) | (imms << 10) | (rn << 5) | rd, 'bfi', f'w{rd}, w{rn}, ')

    # ---- Loads & stores (all naturally aligned) ----
    def ldrb(self, rt: int, rn: int, off: int = 0):
        self.emit(0x39400000 | (self._uimm(off, 12) << 10) | (rn << 5) | rt, 'ldrb', f'w{rt}, [x{rn}')

    def strb(self, rt: int, rn: int, off: int = 0):
        self.emit(0x39000000 | (self._uimm(off, 12) << 10) | (rn << 5) | rt, 'strb', f'w{rt}, [x{rn}')

    def ldrb_reg(self, rt: int, rn: int, rm: int):
        self.emit(0x38606800 | (rm << 16) | (rn << 5) | rt, 'ldrb', f'w{rt}, [x{rn}, x{rm}]')

    def ldrh(self, rt: int, rn: int, off: int = 0):
        if off % 2 != 0:
            raise ValueError(f'ldrh offset {off:#x} not 2-byte aligned')
        self.emit(0x79400000 | (self._uimm(off // 2, 12) << 10) | (rn << 5) | rt, 'ldrh', f'w{rt}, [x{rn}')

    def strh(self, rt: int, rn: int, off: int = 0):
        if off % 2 != 0:
            raise ValueError(f'strh offset {off:#x} not 2-byte aligned')
        self.emit(0x79000000 | (self._uimm(off // 2, 12) << 10) | (rn << 5) | rt, 'strh', f'w{rt}, [x{rn}')

    def ldr_w(self, rt: int, rn: int, off: int = 0):
        if off % 4 != 0:
            raise ValueError(f'ldr_w offset {off:#x} not 4-byte aligned')
        self.emit(0xB9400000 | (self._uimm(off // 4, 12) << 10) | (rn << 5) | rt, 'ldr', f'w{rt}, [x{rn}')

    def str_w(self, rt: int, rn: int, off: int = 0):
        if off % 4 != 0:
            raise ValueError(f'str_w offset {off:#x} not 4-byte aligned')
        self.emit(0xB9000000 | (self._uimm(off // 4, 12) << 10) | (rn << 5) | rt, 'str', f'w{rt}, [x{rn}')

    def ldr_x(self, rt: int, rn: int, off: int = 0):
        if off % 8 != 0:
            raise ValueError(f'ldr_x offset {off:#x} not 8-byte aligned')
        self.emit(0xF9400000 | (self._uimm(off // 8, 12) << 10) | (rn << 5) | rt, 'ldr', f'x{rt}, [x{rn}')

    # ---- Control flow ----
    def b(self, target):
        self.emit_rel(
            lambda pc: 0x14000000 | self._simm((self.target(target) - pc) >> 2, 26),
            'b', '#',
        )

    def bl(self, target):
        self.emit_rel(
            lambda pc: 0x94000000 | self._simm((self.target(target) - pc) >> 2, 26),
            'bl', '#',
        )

    def b_cond(self, cond: str, target):
        cond_map = {'eq': 0, 'ne': 1, 'hs': 2, 'lo': 3, 'hi': 8, 'ls': 9}
        code = cond_map[cond]
        self.emit_rel(
            lambda pc: 0x54000000 | (self._simm((self.target(target) - pc) >> 2, 19) << 5) | code,
            f'b.{cond}', '#',
        )

    def cbz_x(self, rt: int, target):
        self.emit_rel(
            lambda pc: 0xB4000000 | (self._simm((self.target(target) - pc) >> 2, 19) << 5) | rt,
            'cbz', f'x{rt}, #',
        )

    def cbz_w(self, rt: int, target):
        self.emit_rel(
            lambda pc: 0x34000000 | (self._simm((self.target(target) - pc) >> 2, 19) << 5) | rt,
            'cbz', f'w{rt}, #',
        )

    def cbnz_w(self, rt: int, target):
        self.emit_rel(
            lambda pc: 0x35000000 | (self._simm((self.target(target) - pc) >> 2, 19) << 5) | rt,
            'cbnz', f'w{rt}, #',
        )

    def ret(self):
        self.emit(0xD65F03C0, 'ret', '')

    def assemble_and_verify(self, md) -> tuple:
        """Resolve labels, pack bytes, and verify every instruction via Capstone."""
        raw = bytearray()
        resolved = []
        for pc, item, mnem, op_check in self.items:
            word = item(pc) if callable(item) else item
            raw.extend(struct.pack('<I', word))
            resolved.append((pc, word, mnem, op_check))

        disassembled = list(md.disasm(bytes(raw), self.base_va))
        if len(disassembled) != len(resolved):
            raise ValueError(
                f'Capstone decoded {len(disassembled)} instructions, expected {len(resolved)}'
            )

        rev_labels = {}
        for name, addr in self.labels.items():
            rev_labels.setdefault(addr, []).append(name)

        lines = []
        for (pc, word, exp_mnem, exp_op), ins in zip(resolved, disassembled):
            if ins.address != pc:
                raise ValueError(f'Disassembly PC mismatch at {pc:#x}: got {ins.address:#x}')
            if ins.mnemonic != exp_mnem or (exp_op and exp_op not in ins.op_str):
                raise ValueError(
                    f'Instruction verification failed at {pc:#x} ({word:#010x}): '
                    f'got "{ins.mnemonic} {ins.op_str}", expected "{exp_mnem} ...{exp_op}..."'
                )
            for lbl in rev_labels.get(pc, ()):
                lines.append(f'\n{lbl}:')
            lines.append(f'  0x{pc:08X} (eg+0x{pc - EG_BASE_VA:07X}): {word:08x}  {ins.mnemonic:8s} {ins.op_str}')
        return bytes(raw), '\n'.join(lines)


def encode_branch(src_va: int, dst_va: int, link: bool) -> bytes:
    delta = dst_va - src_va
    if delta % 4 != 0:
        raise ValueError(f'Unaligned branch {src_va:#x} -> {dst_va:#x}')
    imm26 = CheckedAsm._simm(delta >> 2, 26)
    opcode = (0x94000000 if link else 0x14000000) | imm26
    return struct.pack('<I', opcode)


def build_telemetry_cave(md) -> tuple:
    """Assemble E7AT v3 Photo-AF snapshotter + 3 hook wrappers at CAVE_VA (0x40BC0000)."""
    asm = CheckedAsm(CAVE_VA)

    asm.label('e7at_snapshot')
    asm.sub_sp(0x10)
    asm.str_x_sp(30, 0)
    asm.mov_xr(16, 8)
    asm.mov_wr(17, 9)

    # ---- Part 1: Guarded 1000 Hz Live Hardware Lens Focus Encoder Read ----
    asm.mov_w_zero(14)
    asm.mov_w_zero(15)

    asm.mov_x64(10, LENS_GUARD_ATTACHED)
    asm.ldr_w(11, 10, 0)
    asm.cbz_w(11, 'lens_fallback')

    asm.mov_x64(10, LENS_GUARD_BUSY_FLAG)
    asm.ldrb(11, 10, 0)
    asm.cbnz_w(11, 'lens_fallback')

    asm.mov_x64(10, LENS_GUARD_MOUNT_STATE)
    asm.ldrb(11, 10, 0x24)
    asm.cbz_w(11, 'lens_fallback')

    asm.mov_x64(10, LENS_DMA_CH_IDX)
    asm.ldr_w(11, 10, 0)
    asm.cmp_wi(11, 16)
    asm.b_cond('hs', 'lens_fallback')

    asm.mov_x64(10, LENS_DMA_DESC_TABLE)
    asm.mov_w(12, 0xE8)
    asm.umaddl(10, 11, 12, 10)
    asm.ldr_w(12, 10, 0x40)
    asm.cmp_wi(12, 5)
    asm.b_cond('eq', 'lens_fallback')
    asm.ldr_x(10, 10, 0x20)
    asm.cbz_x(10, 'lens_fallback')
    asm.ldr_x(10, 10, 0x08)
    asm.cbz_x(10, 'lens_fallback')

    asm.bl(FW_GET_LENS_DMA_PKT_VA)

    asm.mov_x64(10, LENS_DMA_RING_BASE)
    asm.cmp_x(0, 10)
    asm.b_cond('lo', 'lens_fallback')
    asm.mov_w(11, LENS_DMA_LAST_OFF)
    asm.add_x(11, 10, 11)
    asm.cmp_x(0, 11)
    asm.b_cond('hi', 'lens_fallback')

    asm.ldrb(12, 0, 0)
    asm.cmp_wi(12, 0x55)
    asm.b_cond('eq', 'lens_pkt_ok')

    asm.sub_xi(12, 0, 0x2A)
    asm.cmp_x(0, 10)
    asm.csel_x_eq(0, 11, 12)
    asm.ldrb(12, 0, 0)
    asm.cmp_wi(12, 0x55)
    asm.b_cond('ne', 'lens_fallback')

    asm.label('lens_pkt_ok')
    asm.ldrb(15, 0, 1)
    asm.ldrb(14, 0, 2)
    asm.ldrb(11, 0, 3)
    asm.bfi_w(14, 11, 8, 8)
    asm.ldrb(11, 0, 4)
    asm.bfi_w(14, 11, 16, 8)
    asm.ldrb(11, 0, 5)
    asm.bfi_w(14, 11, 24, 8)
    asm.b('lens_store')

    asm.label('lens_fallback')
    asm.mov_w_zero(15)
    asm.mov_x64(10, BSS_ENG2_LENS_POS)
    asm.ldr_w(14, 10, 0)
    asm.cbnz_w(14, 'lens_store')
    asm.mov_x64(10, BSS_ENG1_LENS_POS)
    asm.ldr_w(14, 10, 0)
    asm.cbnz_w(14, 'lens_store')
    asm.mov_x64(10, BSS_PHOTO_SUMMARY)
    asm.ldr_w(14, 10, 0x20)

    asm.label('lens_store')
    asm.str_w(14, 16, 0x08)
    asm.strb(15, 16, 0x2E)

    # ---- Part 2: Header, Ring Slots, Hardware Mount & Photo AF Frame Seq ----
    asm.mov_w(15, E7AT_MAGIC)
    asm.strh(15, 16, 0x00)
    asm.strb(17, 16, 0x02)

    asm.mov_x64(10, BSS_PHOTO_RING_SLOT)
    asm.ldrh(10, 10, 0)
    asm.and_w_imm7(14, 10)
    asm.mov_x64(10, BSS_DRIVE_RING_SLOT)
    asm.ldrh(11, 10, 0)
    asm.bfi_w(14, 11, 3, 2)
    asm.mov_x64(10, LENS_GUARD_MOUNT_STATE)
    asm.ldr_w(11, 10, 0x20)
    asm.bfi_w(14, 11, 5, 3)
    asm.strb(14, 16, 0x03)

    asm.mov_x64(10, BSS_PHOTO_AF_SEQ)
    asm.ldrh(14, 10, 0)
    asm.strh(14, 16, 0x04)

    # ---- Part 3: Nikon All-in-One Photo AF Summary (0xA03547DC0) ----
    asm.mov_x64(11, BSS_PHOTO_SUMMARY)
    asm.ldr_w(14, 11, 0x24)
    asm.ldr_w(15, 11, 0x18)
    asm.mov_w(13, 0xFFFF)
    asm.cbz_w(15, 'drive_age_sat')
    asm.sub_w(14, 14, 15)
    asm.cmp_w(14, 13)
    asm.b_cond('ls', 'drive_age_ok')
    asm.label('drive_age_sat')
    asm.mov_wr(14, 13)
    asm.label('drive_age_ok')
    asm.strh(14, 16, 0x06)

    asm.ldr_w(14, 11, 0x1C)
    asm.str_w(14, 16, 0x0C)

    asm.ldrb(14, 11, 0x31)
    asm.and_w_imm_f(14, 14)
    asm.ldrb(15, 11, 0xF5)
    asm.bfi_w(14, 15, 4, 1)
    asm.ldrb(15, 11, 0xFA)
    asm.bfi_w(14, 15, 5, 3)
    asm.strb(14, 16, 0x28)

    # ---- Part 4: Photo AF-C Servo Solver, Predictor & Issued Motor Command ----
    asm.mov_x64(12, BSS_PHOTO_SERVO)
    asm.mov_x64(13, BSS_PHOTO_DRIVE_CMD)

    asm.ldr_w(14, 12, 0x0C)
    asm.cbnz_w(14, 'store_target_pos')
    asm.ldr_w(14, 13, 0x24)
    asm.label('store_target_pos')
    asm.str_w(14, 16, 0x10)

    asm.ldr_w(14, 13, 0x20)
    asm.cbnz_w(14, 'store_cmd_step')
    asm.ldr_w(14, 13, 0x14)
    asm.label('store_cmd_step')
    asm.str_w(14, 16, 0x14)

    asm.ldrb(14, 13, 0x00)
    asm.cbnz_w(14, 'store_drive_op')
    asm.ldrb(14, 11, 0x35)
    asm.label('store_drive_op')
    asm.strb(14, 16, 0x2A)

    asm.ldrb(14, 12, 0x03)
    asm.and_w_imm_f(14, 14)
    asm.ldrb(15, 12, 0x04)
    asm.bfi_w(14, 15, 4, 3)
    asm.ldrb(15, 12, 0x2C)
    asm.bfi_w(14, 15, 7, 1)
    asm.strb(14, 16, 0x2B)

    asm.mov_x64(10, BSS_PHOTO_PREDICTOR)
    asm.ldr_w(14, 10, 0x00)
    asm.cbnz_w(14, 'store_target_vel')
    asm.ldr_w(14, 12, 0x10)
    asm.label('store_target_vel')
    asm.str_w(14, 16, 0x20)

    # ---- Part 5: Winning Photo AF Channel & Raw/Scaled PDAF Defocus (0xA037668FC) ----
    asm.mov_x64(12, BSS_PHOTO_PDAF_PKT)

    asm.ldr_w(14, 12, 0x08)
    asm.cbnz_w(14, 'store_def_q8')
    asm.mov_x64(10, BSS_ISP_PDAF_DEF)
    asm.ldr_w(14, 10, 0x00)
    asm.label('store_def_q8')
    asm.str_w(14, 16, 0x18)

    asm.ldr_w(14, 12, 0x0C)
    asm.cbnz_w(14, 'store_def_01')
    asm.mov_x64(10, BSS_HYBRID_PDAF_CTX)
    asm.ldr_w(14, 10, 0x10)
    asm.label('store_def_01')
    asm.str_w(14, 16, 0x1C)

    asm.ldrh(14, 12, 0x02)
    asm.strh(14, 16, 0x24)
    asm.ldrh(14, 12, 0x14)
    asm.strh(14, 16, 0x26)
    asm.ldrb(14, 12, 0x04)
    asm.strb(14, 16, 0x29)
    asm.ldrh(14, 12, 0x16)
    asm.strh(14, 16, 0x2C)

    # ---- Part 6: Hybrid AF State & Engine Dispatch Bitmask ----
    asm.mov_x64(13, BSS_MASTER_OUT)
    asm.ldrb(14, 13, 0x98)
    asm.and_w_imm_f(14, 14)
    asm.mov_x64(15, BSS_DISPATCH_MASK)
    asm.ldr_w(15, 15, 0)
    asm.lsr_wi(10, 15, 6)
    asm.bfi_w(14, 10, 4, 1)
    asm.bfi_w(14, 15, 5, 1)
    asm.ldrb(15, 12, 0x00)
    asm.bfi_w(14, 15, 6, 2)
    asm.strb(14, 16, 0x2F)

    asm.ldr_x_sp(30, 0)
    asm.add_sp(0x10)
    asm.ret()

    # Hook A: 0x40ECB2A0 (BL hook_ecb2a0)
    asm.label('hook_ecb2a0')
    asm.emit(SITE_A_ORIG, 'str', 'w8, [x19, #0x60]')
    asm.emit_save_context()
    asm.cbz_x(19, 'hook_ecb2a0_done')
    asm.ldrb(10, 19, 1)
    asm.cmp_wi(10, 1)
    asm.b_cond('ne', 'hook_ecb2a0_done')
    asm.add_xi(8, 19, 0x1C)
    asm.mov_w(9, E7AT_VER_CAPTURE)
    asm.bl('e7at_snapshot')
    asm.label('hook_ecb2a0_done')
    asm.emit_restore_context()
    asm.ret()

    # Hook B: 0x40F2EA84 (B hook_f2ea84)
    asm.label('hook_f2ea84')
    asm.cbz_x(20, 'hook_f2ea84_epilogue')
    asm.cbz_x(19, 'hook_f2ea84_epilogue')
    asm.emit_save_context()
    asm.mov_w(10, 0x1A19)
    asm.ldrb_reg(10, 19, 10)
    asm.cmp_wi(10, 1)
    asm.b_cond('ne', 'hook_f2ea84_restore')
    asm.mov_w(10, 0x1A34)
    asm.add_x(8, 19, 10)
    asm.mov_w(9, E7AT_VER_CAPTURE)
    asm.bl('e7at_snapshot')
    asm.label('hook_f2ea84_restore')
    asm.emit_restore_context()
    asm.label('hook_f2ea84_epilogue')
    asm.emit(SITE_B_ORIG, 'ldp', 'x19, x30, [sp, #0x50]')
    asm.b(SITE_B_RESUME_VA)

    # Hook C: 0x406ED45C (BL hook_6ed45c)
    asm.label('hook_6ed45c')
    asm.emit(SITE_C_ORIG, 'strb', 'w9, [x21, #0x4a]')
    asm.emit_save_context()
    asm.cbz_x(24, 'hook_6ed45c_done')
    asm.cbz_x(21, 'hook_6ed45c_done')
    asm.mov_w(10, 0x1A34)
    asm.add_x(10, 24, 10)
    asm.ldrh(11, 10, 0)
    asm.mov_w(12, E7AT_MAGIC)
    asm.cmp_w(11, 12)
    asm.b_cond('ne', 'hook_6ed45c_fallback')

    for word_idx in range(12):
        src_off = word_idx * 4
        dst_off = 0x0C + src_off
        asm.ldr_w(11, 10, src_off)
        asm.str_w(11, 21, dst_off)
    asm.b('hook_6ed45c_done')

    asm.label('hook_6ed45c_fallback')
    asm.add_xi(8, 21, 0x0C)
    asm.mov_w(9, E7AT_VER_FALLBACK)
    asm.bl('e7at_snapshot')

    asm.label('hook_6ed45c_done')
    asm.emit_restore_context()
    asm.ret()

    cave_bytes, listing = asm.assemble_and_verify(md)
    return cave_bytes, asm.labels, listing


def verify_exact_diff_spans(base: bytes, candidate: bytes, allowed_spans: list, label: str, require):
    require(len(base) == len(candidate), f'{label}: length mismatch')
    spans = sorted(allowed_spans)
    cursor = 0
    for lo, hi in spans:
        require(0 <= cursor <= lo <= hi <= len(base), f'{label}: overlapping or out-of-range span ({lo:#x}, {hi:#x})')
        require(base[cursor:lo] == candidate[cursor:lo],
                f'{label}: unexpected byte difference outside declared spans in [{cursor:#x}, {lo:#x})')
        cursor = hi
    require(base[cursor:] == candidate[cursor:],
            f'{label}: unexpected trailing byte difference in [{cursor:#x}, {len(base):#x})')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--firmware', type=Path, default=REPO_ROOT / 'Z_8_0311.bin',
                    help='User-supplied official Nikon Z8 C 3.11 firmware (Z_8_0311.bin)')
    ap.add_argument('--toolkit', type=Path, default=REPO_ROOT / 'NikonFirmwarePatch-v0.5.1',
                    help='Path to extracted NikonFirmwarePatch v0.5.1 toolkit directory')
    ap.add_argument('--version', default='04.24', help='Output firmware version NN.NN (default: 04.24)')
    ap.add_argument('--tag', default='t2', help='Internal revision suffix: lowercase letter + digit (default: t2)')
    ap.add_argument('--output', type=Path, required=True, help='New output directory (must not already exist)')
    args = ap.parse_args()

    firmware_path = args.firmware.resolve()
    toolkit_dir = args.toolkit.resolve()
    output_dir = args.output.resolve()

    if not toolkit_dir.is_dir():
        raise ValueError(
            f'Toolkit directory not found: {toolkit_dir}\n'
            'Download and extract NikonFirmwarePatch-v0.5.1-toolkit.zip from '
            'https://github.com/XinmiaoZhao/NikonFirmwarePatch/releases/tag/v0.5.1'
        )

    sys.path.insert(0, str(toolkit_dir))
    os.chdir(toolkit_dir)

    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from z8prores.package import Package, PACKAGE_BYTES, require, require_official_input, sha
    from z8prores.patcher import public_words
    from z8prores.menu import Image
    import verify as nfp_verify

    require(re.fullmatch(r'[0-9]{2}\.[0-9]{2}', args.version), 'Version must match NN.NN')
    require(re.fullmatch(r'[a-z][0-9]', args.tag), 'Tag must be one lowercase letter plus one digit')
    require(not output_dir.exists(), f'Output directory already exists: {output_dir}')
    require(firmware_path.is_file(), f'Official firmware file not found: {firmware_path}')
    require(firmware_path.stat().st_size == PACKAGE_BYTES,
            f'Unsupported firmware size: {firmware_path.stat().st_size} != {PACKAGE_BYTES}')

    raw = firmware_path.read_bytes()
    require_official_input(raw)
    package = Package(raw)
    eg = package.eg
    require(len(eg) == EG_BYTES, f'Unexpected EG length: {len(eg)}')
    input_identity = eg[0x14EAA90:0x14EAA98].decode('ascii')

    require(all(b == 0 for b in eg[CAVE_EG_OFF:CAVE_EG_OFF + 0x1000]),
            'Target code cave 0x40BC0000..0x40BC1000 is not all-zero in stock EG')

    helper_off = FW_GET_LENS_DMA_PKT_VA - EG_BASE_VA
    require(eg[helper_off:helper_off + 8] == bytes.fromhex('fe0f1ff8088b8bd2'),
            'Unexpected bytes at 0x4117A320 lens DMA ring helper')

    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    cave_bytes, labels, cave_listing = build_telemetry_cave(md)
    require(len(cave_bytes) <= 0x1000, f'Telemetry code cave overflow: {len(cave_bytes)} > 4096')

    hook_a_bytes = encode_branch(SITE_A_VA, labels['hook_ecb2a0'], link=True)
    hook_b_bytes = encode_branch(SITE_B_VA, labels['hook_f2ea84'], link=False)
    hook_c_bytes = encode_branch(SITE_C_VA, labels['hook_6ed45c'], link=True)

    loader_words = struct.pack(
        '<II',
        0xD2800008 | ((LOADER_CEIL_VA & 0xFFFF) << 5),
        0xF2A00008 | ((LOADER_CEIL_VA >> 16) << 5),
    )

    hook_audit_lines = ['=== Hook Call Sites & Boot Text Loader (E7AT v3) ===']
    for name, site_va, site_off, orig_word, patch_bytes, exp_mnem, exp_target in (
        ('SiteA_CapInfoSnap', SITE_A_VA, SITE_A_OFF, SITE_A_ORIG, hook_a_bytes, 'bl', labels['hook_ecb2a0']),
        ('SiteB_AFMetaSnap', SITE_B_VA, SITE_B_OFF, SITE_B_ORIG, hook_b_bytes, 'b', labels['hook_f2ea84']),
        ('SiteC_AFInfo2Build', SITE_C_VA, SITE_C_OFF, SITE_C_ORIG, hook_c_bytes, 'bl', labels['hook_6ed45c']),
    ):
        orig_bytes = struct.pack('<I', orig_word)
        require(eg[site_off:site_off + 4] == orig_bytes,
                f'{name}: unexpected stock instruction at {site_va:#x}')
        orig_ins = list(md.disasm(orig_bytes, site_va))[0]
        new_ins = list(md.disasm(patch_bytes, site_va))[0]
        require(new_ins.mnemonic == exp_mnem and hex(exp_target) in new_ins.op_str,
                f'{name}: branch target verification failed ({new_ins.mnemonic} {new_ins.op_str})')
        hook_audit_lines.append(
            f'  {name:20s} @ 0x{site_va:08X} (eg+0x{site_off:07X}): '
            f'{orig_bytes.hex()} ({orig_ins.mnemonic} {orig_ins.op_str})  ==>  '
            f'{patch_bytes.hex()} ({new_ins.mnemonic} {new_ins.op_str})'
        )

    ldr_ins = list(md.disasm(loader_words, LOADER_SITE_VA))
    require(len(ldr_ins) == 2 and ldr_ins[0].mnemonic == 'mov' and ldr_ins[1].mnemonic == 'movk',
            'Loader boundary instruction disassembly check failed')
    hook_audit_lines.append(
        f'  {"BootTextCopyCeil":20s} @ 0x{LOADER_SITE_VA:08X} (eg+0x{LOADER_SITE_OFF:07X}): '
        f'{STOCK_LOADER_BYTES.hex()} (0x408BF8F0)  ==>  {loader_words.hex()} (0x{LOADER_CEIL_VA:08X})'
    )

    img = Image(eg)
    img.put(CAVE_EG_OFF, cave_bytes, 'af-telemetry: E7AT v3 code cave', expect_zero=True)
    img.put(SITE_A_OFF, hook_a_bytes, 'af-telemetry: hook A (0x40ECB2A0)', expect=struct.pack('<I', SITE_A_ORIG))
    img.put(SITE_B_OFF, hook_b_bytes, 'af-telemetry: hook B (0x40F2EA84)', expect=struct.pack('<I', SITE_B_ORIG))
    img.put(SITE_C_OFF, hook_c_bytes, 'af-telemetry: hook C (0x406ED45C)', expect=struct.pack('<I', SITE_C_ORIG))
    img.put(LOADER_SITE_OFF, loader_words, 'af-telemetry: text copy ceiling 0x40BC1000',
            expect=STOCK_LOADER_BYTES)

    pub_words = public_words(args.version)
    identity_text = f'{args.version}.{args.tag}'.encode('ascii')
    for at, raw_val, why in (
        (0xEB29FC, pub_words, 'public version'),
        (0x14EAA90, identity_text, 'runtime identity'),
        (len(eg) - 11, identity_text, 'trailer identity'),
    ):
        img.put(at, raw_val, why)

    eg_crc = binascii.crc_hqx(img.new[:-2], 0).to_bytes(2, 'big')
    img.put(len(eg) - 2, eg_crc, 'EG CRC16')
    result_eg = bytes(img.new)
    require(binascii.crc_hqx(result_eg, 0) == 0, 'Invalid final EG CRC16')

    module_name = 'eg2070_' + args.version.replace('.', '') + args.tag + '.bi'
    packet, _ = package.replace_eg(result_eg, module_name)

    # --- Independent self-checks ---
    decoded_body = nfp_verify.decode(packet)
    decoded_eg = decoded_body[EG_START_IN_BODY:EG_START_IN_BODY + EG_BYTES]
    require(decoded_eg == result_eg, 'Decoded EG mismatch after independent verify.decode')
    require(
        package.body[:112] == decoded_body[:112]
        and package.body[128:EG_START_IN_BODY] == decoded_body[128:EG_START_IN_BODY]
        and package.body[EG_START_IN_BODY + EG_BYTES:-16] == decoded_body[EG_START_IN_BODY + EG_BYTES:-16],
        'Non-EG module or container header changed unexpectedly',
    )

    require(decoded_eg[CAVE_EG_OFF:CAVE_EG_OFF + len(cave_bytes)] == cave_bytes, 'Cave readback mismatch')
    require(decoded_eg[SITE_A_OFF:SITE_A_OFF + 4] == hook_a_bytes, 'Hook A readback mismatch')
    require(decoded_eg[SITE_B_OFF:SITE_B_OFF + 4] == hook_b_bytes, 'Hook B readback mismatch')
    require(decoded_eg[SITE_C_OFF:SITE_C_OFF + 4] == hook_c_bytes, 'Hook C readback mismatch')
    require(decoded_eg[LOADER_SITE_OFF:LOADER_SITE_OFF + 8] == loader_words, 'Loader readback mismatch')

    allowed_spans = [
        (SITE_C_OFF, SITE_C_OFF + 4),
        (CAVE_EG_OFF, CAVE_EG_OFF + len(cave_bytes)),
        (SITE_A_OFF, SITE_A_OFF + 4),
        (SITE_B_OFF, SITE_B_OFF + 4),
        (LOADER_SITE_OFF, LOADER_SITE_OFF + 8),
        (0xEB29FC, 0xEB2A08),
        (0x14EAA90, 0x14EAA98),
        (len(eg) - 11, len(eg) - 3),
        (len(eg) - 2, len(eg)),
    ]
    verify_exact_diff_spans(eg, decoded_eg, allowed_spans, 'stock+telemetry vs stock EG', require)

    out_name = 'Z_8_' + args.version.replace('.', '') + '.bin'
    out_sha = sha(packet)
    audit_text = '\n'.join(hook_audit_lines) + '\n\n=== Code Cave Disassembly (Capstone Round-Trip Verified) ===' + cave_listing + '\n'

    report = dict(
        status='BUILT_AND_LOCALLY_VERIFIED',
        patch='E7AT_v3_AF_Telemetry_PhotoMode_ReadOnly',
        schema_version=3,
        mode='stock',
        bird_profile='stock',
        nfp_features=[],
        input_filename=firmware_path.name,
        input_bytes=len(raw),
        input_sha256=package.sha256,
        input_identity=input_identity,
        output_filename=out_name,
        output_bytes=len(packet),
        output_sha256=out_sha,
        output_identity=identity_text.decode('ascii'),
        output_module_name=module_name,
        output_eg_sha256=sha(result_eg),
        telemetry=dict(
            magic=hex(E7AT_MAGIC),
            version_capture=hex(E7AT_VER_CAPTURE),
            version_fallback=hex(E7AT_VER_FALLBACK),
            schema_bytes=48,
            afinfo2_window='AFInfo2[12..59] (0x0C..0x3B)',
            capture_record_window='capture_record + 0x1A34..0x1A63',
            cave_va=hex(CAVE_VA),
            cave_eg_offset=hex(CAVE_EG_OFF),
            cave_bytes=len(cave_bytes),
            cave_instructions=len(cave_bytes) // 4,
            loader_ceiling_va=hex(LOADER_CEIL_VA),
            labels={k: hex(v) for k, v in labels.items()},
            hooks=dict(
                site_a=dict(va=hex(SITE_A_VA), eg_offset=hex(SITE_A_OFF), target=hex(labels['hook_ecb2a0'])),
                site_b=dict(va=hex(SITE_B_VA), eg_offset=hex(SITE_B_OFF), target=hex(labels['hook_f2ea84'])),
                site_c=dict(va=hex(SITE_C_VA), eg_offset=hex(SITE_C_OFF), target=hex(labels['hook_6ed45c'])),
            ),
        ),
        models=[],
        nfp_baseline_verification=None,
        self_checks=dict(
            capstone_roundtrip_disasm_verified=True,
            cave_zero_precheck_verified=True,
            lens_dma_helper_signature_verified=True,
            independent_container_decode_passed=True,
            all_patch_windows_readback_verified=True,
            exact_diff_isolation_verified=True,
        ),
    )

    output_dir.mkdir(parents=True, exist_ok=False)
    out_bin = output_dir / out_name
    with out_bin.open('xb') as f:
        f.write(packet)
        f.flush()
        os.fsync(f.fileno())
    require(out_bin.stat().st_size == PACKAGE_BYTES, 'Output file size readback mismatch')
    require(sha(out_bin.read_bytes()) == out_sha, 'Output file SHA-256 readback mismatch')
    require(sha(firmware_path.read_bytes()) == package.sha256, 'Input firmware changed during build')

    with (output_dir / 'SHA256SUMS.txt').open('x', encoding='utf-8') as f:
        f.write(f'{out_sha}  {out_name}\n')
    with (output_dir / 'manifest.json').open('x', encoding='utf-8') as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
        f.write('\n')
    with (output_dir / 'disasm_audit.txt').open('x', encoding='utf-8') as f:
        f.write(audit_text)

    summary = dict(
        status=report['status'],
        patch=report['patch'],
        output=str(out_bin),
        output_bytes=len(packet),
        sha256=out_sha,
        output_identity=report['output_identity'],
        cave_bytes=len(cave_bytes),
        self_checks=report['self_checks'],
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, ImportError, KeyError) as exc:
        raise SystemExit('ERROR: ' + str(exc))
