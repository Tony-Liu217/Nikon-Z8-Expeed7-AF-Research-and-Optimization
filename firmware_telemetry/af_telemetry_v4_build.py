#!/usr/bin/env python3
"""Build Nikon Z8 C 3.11 firmware with zero-risk read-only cycle-coherent AF telemetry
and isolated-memory Shadow-S2 evaluator (E7AT v4).

Injects a strictly read-only 48-byte cycle-coherent snapshot of EXPEED 7 Photo AF-C
upstream 29x17 spatial grid selection, 64-frame temporal history ring, 32-bit deadband
q_scaled gate, motor command deduplication, and isolated Shadow-S2 state into the unused
mirrorless padding window AFInfo2[12..59] (0x0C..0x3B) on every NEF and JPEG/HEIF capture.

Safety invariants:
  1. 100% Zero AF Control Mutation: Does NOT modify any Nikon AF threshold, deadband,
     spatial selection, temporal window, gain, motor command, or NZCV flag. (The 7 BL
     hook entries write x30 = hook_site + 4 inside non-leaf functions that reload x30
     from their own stack frame before returning; inside each cave wrapper x0, x1,
     x8..x17, NZCV, and x30 are preserved on a 16B-aligned frame, leaving x2..x7 and
     x18..x29 untouched.)
  2. Isolated Boot-Zeroed BSS Only: Runtime tap hooks write exclusively to the verified
     zero-xref top-of-.bss window [0xA04B88000..0xA04B880FF] (mapped RW attr=0xC and
     zero-filled at boot via segment descriptor @ 0x401680E0..0x401680F8).
  3. Ping-Pong Coherent Transaction: Tap 3 (@ 0x40E104E0) commits each AF-C solver cycle
     into an atomic 2-slot buffer so shutter-instant snapshots never tear fields across
     different solver ticks.

Supported modes:
  - stock       : Official Nikon Z8 C 3.11 + E7AT v4 AF telemetry only (primary baseline).
  - models-only : Official C 3.11 + 7 optimized EXPEED 7 subject models + E7AT v4.
  - full        : NikonFirmwarePatch v0.5.1 (all 4 feature groups) + 7 models + E7AT v4.

Expected deterministic outputs (--tag t5):
  - Z_8_0428.bin (--mode stock --version 04.28 --tag t5):
    SHA-256: cb6cc3c7ee32fd8bb5d887eb66694f22c57b4b10a62cac52c64a4665e8ec7c6d
  - Z_8_0429.bin (--mode models-only --bird v3 --version 04.29 --tag t5):
    SHA-256: 9db3730105cedf288a8664164279ebf8ca72a2f76f61bd7c1d44482e7d0174b8

Does not modify any existing NikonFirmwarePatch, e7af, or E7AT v3 builder files.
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
import zlib

sys.dont_write_bytecode = True

WORKSPACE = Path(__file__).resolve().parents[1]
EG_BASE_VA = 0x40160000
EG_START_IN_BODY = 581844
EG_BYTES = 81807711

# Code cave in unused zero gap of first .text segment [0x40200000..0x40C00000),
# above NFP v0.5.1's highest loader ceiling (0x40BA0000).
CAVE_VA = 0x40BC0000
CAVE_EG_OFF = CAVE_VA - EG_BASE_VA              # 0x0A60000
CAVE_CAP_BYTES = 0x2000                         # 8 KB ceiling (256 KB zeros available)
LOADER_CEIL_VA = CAVE_VA + CAVE_CAP_BYTES       # 0x40BC2000
LOADER_SITE_VA = 0x41184D8C
LOADER_SITE_OFF = LOADER_SITE_VA - EG_BASE_VA   # 0x1024D8C
STOCK_LOADER_BYTES = bytes.fromhex('081e9fd26811a8f2')

# Isolated RW boot-zeroed .bss window for E7AT v4 (95 KB above highest firmware ref 0xA04B70AD8,
# inside .bss [0xA02AFB000..0xA04B89000) verified @ 0x401680E0..0x401680F8):
BSS_E7AT_V4 = 0x0000000A04B88000
V4_OFF_SOLVER_SEQ = 0x00        # u16: +1 per Tap 3 solver commit
V4_OFF_COMMITTED_SLOT = 0x02    # u8 : 0 or 1 ping-pong index
V4_OFF_HAS_COMMITTED = 0x03     # u8 : 1 once >=1 solver commit occurred
V4_OFF_STG_T_RAW = 0x04         # i32: [U+0x08] captured at Tap 1
V4_OFF_STG_WIN_CAP = 0x08       # u8 : w21 & 0x7F captured at Tap 1
V4_OFF_STG_AVG_CNT = 0x09       # u8 : w11 & 0x7F captured at Tap 1
V4_OFF_STG_JUMP_BYPASS = 0x0A   # u8 : u8[U+0x1920] & 1 captured at Tap 1
V4_OFF_STG_STATE_IDX = 0x0B     # u8 : x27 & 1 captured at Tap 1
V4_OFF_STG_Q_SCALED = 0x0C      # i32: signed q*1000 captured at Tap 2
V4_OFF_STG_Q_VALID = 0x10       # u8 : 1 when Tap 2 ran this solver cycle, cleared by Tap 3
V4_OFF_S2_PREV_NEAR = 0x11      # u8 : Shadow-S2 1-cycle static near-step memory
V4_OFF_SHADOW_HOLD_CNT = 0x12   # u8 : wrapping count of Shadow-S2 held ticks
V4_OFF_DEDUP_CNT = 0x13         # u8 : wrapping count of 0x40DEDFC0 dedup hits
V4_OFF_DEDUP_LAST = 0x14        # u8 : 1 if last 0x40DEDC00 call hit dedup, else 0
V4_OFF_STG_TAP1_VALID = 0x15    # u8 : 1 when Tap 1 ran this solver cycle, cleared by Tap 3

V4_SLOT0_OFF = 0x40             # 36-byte coherent transaction slot 0 (stride 0x40)
V4_SLOT_STRIDE = 0x40
SLOT_SOLVER_SEQ = 0x00          # u16
SLOT_F_Q8_GATE = 0x02           # u16 (u16[P30+2] raw gate constant; Q8 F-number hypothesis unverified upstream)
SLOT_H0 = 0x04                  # i32
SLOT_T_RAW = 0x08               # i32 (0x7FFFFFFF when Tap 1 did not run or invalid)
SLOT_T_AVG = 0x0C               # i32
SLOT_DRV_TARGET = 0x10          # i32
SLOT_Q_SCALED = 0x14            # i32
SLOT_SHADOW_DELTA = 0x18        # i16
SLOT_CAND_B_Q_DIV4096 = 0x1A    # i8  (i32[0xA038FBE60+4] >> 12 clamped [-128..126], 0x7F invalid)
SLOT_STATE_IDX_TMP = 0x1B       # u8  (consumed Tap 1 state_idx scratch)
SLOT_GRID_BOX = 0x1C            # u16
SLOT_GRID_WIN = 0x1E            # u16
SLOT_WIN_CAP_BYTE = 0x20        # u8
SLOT_AVG_CNT_BYTE = 0x21        # u8
SLOT_DB_SUB = 0x22              # u8
SLOT_DRV_DEC = 0x23             # u8

# Five read-only AF solver / dedup tap hook sites in Z8 C 3.11 MAIN:
TAP1_VA = 0x40E14D2C                            # Temporal ring exit in 0x40E121A8
TAP1_OFF = TAP1_VA - EG_BASE_VA                 # tst w21, #0xff
TAP1_ORIG = 0x72001EBF

TAP2_VA = 0x40E0E804                            # Static deadband q_scaled gate in 0x40E0E530
TAP2_OFF = TAP2_VA - EG_BASE_VA                 # str w8, [sp, #0x20]
TAP2_ORIG = 0xB90023E8

TAP3_VA = 0x40E104E0                            # Photo AF-C solver commit in 0x40E104A0
TAP3_OFF = TAP3_VA - EG_BASE_VA                 # str w9, [x20, #0x10]
TAP3_ORIG = 0xB9001289

TAP4A_VA = 0x40DEDFC0                           # Motor command dedup hit exit in 0x40DEDC00
TAP4A_OFF = TAP4A_VA - EG_BASE_VA               # mov w0, #1
TAP4A_ORIG = 0x320003E0

TAP4B_VA = 0x40DEDFD8                           # Motor command normal dispatch path in 0x40DEDC00
TAP4B_OFF = TAP4B_VA - EG_BASE_VA               # ldr w8, [x19]
TAP4B_ORIG = 0xB9400268

# Three battle-tested shutter capture & AFInfo2 hook sites (identical to E7AT v3):
SITE_A_VA = 0x40ECB2A0                          # Inside 0x40ECB1C0 per-shot CapInfo AF snapshot
SITE_A_OFF = SITE_A_VA - EG_BASE_VA             # str w8, [x19, #0x60]
SITE_A_ORIG = 0xB9006268

SITE_B_VA = 0x40F2EA84                          # Epilogue of 0x40F2E6E0 per-shot AF metadata snapshot
SITE_B_OFF = SITE_B_VA - EG_BASE_VA             # ldp x19, x30, [sp, #0x50]
SITE_B_ORIG = 0xA9457BF3
SITE_B_RESUME_VA = 0x40F2EA88

SITE_C_VA = 0x406ED45C                          # Inside 0x406ED338 AFInfo2 (0x00B7) mirrorless branch
SITE_C_OFF = SITE_C_VA - EG_BASE_VA             # strb w9, [x21, #0x4a]
SITE_C_ORIG = 0x39012AA9

# Pure read-only firmware helper returning latest 42-byte packet ptr in 1kHz lens DMA ring:
FW_GET_LENS_DMA_PKT_VA = 0x4117A320
LENS_DMA_RING_BASE = 0x0000000A161E82C0
LENS_DMA_LAST_OFF = 0xA3E6
LENS_GUARD_ATTACHED = 0x0000000A045A58E0
LENS_GUARD_BUSY_FLAG = 0x0000000A045B6B20
LENS_GUARD_MOUNT_STATE = 0x0000000A045A5960
LENS_DMA_CH_IDX = 0x0000000A04975C58
LENS_DMA_DESC_TABLE = 0x0000000A028135F0

# Read-only Photo AF (mode == 3) & upstream 29x17 spatial grid BSS addresses:
BSS_PHOTO_RING_SLOT = 0x0000000A0291FC28        # u16 Photo AF 8-slot evaluation ring index (0..7)
BSS_PHOTO_AF_SEQ = 0x0000000A037513AC           # u16 Photo AF master evaluation frame counter
BSS_PHOTO_SUMMARY = 0x0000000A03547DC0          # Nikon Photo AF summary (+0x20 pos, +0x31 focus_st, +0x35 op, +0xF5 hold)
BSS_PHOTO_PDAF_PKT = 0x0000000A037668FC         # Winning Photo AF channel packet (+0x04 selected_channel)
BSS_PHOTO_SERVO = 0x0000000A037DBC08            # Photo AF-C servo output (+0x03 db, +0x04 dec, +0x0C target, +0x2C pred_lock)
BSS_PHOTO_SOLVER_CTX = 0x0000000A037DBA50       # Solver workspace (+0x30 -> P30, +0x58 -> U+0x1900)
BSS_PHOTO_DRIVE_CMD = 0x0000000A037D2040        # Issued motor command (+0x00 opcode)
BSS_DRIVE_RING_SLOT = 0x0000000A03755D74        # u16 4-slot motor command ring index (0..3)
BSS_ENG2_LENS_POS = 0x0000000A038FFED8          # i32 cached lens encoder fallback #1
BSS_ENG1_LENS_POS = 0x0000000A037D1F20          # i32 solver cached lens encoder in 1-step units (H0; verified @ 0x40DEE2D8..0x40DEE2FC & Z8 04.26 captures)

# Upstream 29x17 spatial selection & dual-candidate globals (verified @ 0x40DFF928 & 0x40E105F0):
BSS_GRID_BOX_CELL = 0x0000000A037D9440          # u16[+0]=box_col (0..28), u16[+2]=box_row (0..16), 0x7FFF invalid
BSS_GRID_WIN_CELL = 0x0000000A037D9454          # u16[+0]=win_col (0..28), u16[+2]=win_row (0..16), 0x7FFF invalid
BSS_SPATIAL_BRANCH = 0x0000000A037D9458         # u8 spatial selection branch (0=primary, 1..6=neighbor/latch, 0xFF=none)
BSS_BIRD_NEIGHBOR_LATCH = 0x0000000A037D9638    # u8 Birds (sd==5) Eye/Head 3-col neighbor latch active (0/1)
BSS_CAND_PATH = 0x0000000A037DBC00              # u8 candidate path (1..3=Cand A, 4=Cand B fallback)
BSS_POST_FILTER_MODE = 0x0000000A037DBEC4       # u8 post-temporal filter branch (0..10 in 0x40E11A50)
BSS_CAND_B_PKT = 0x0000000A038FBE60             # Candidate B spatial struct (+0x04 i32 raw defocus, 0x7FFFFFFF invalid)

SHADOW_S2_MAX_NEAR_STEPS = 80                   # Hold 1st isolated static near-step in (0, 80] steps; pass >80 or far-ward immediately

E7AT_MAGIC = 0x4537
E7AT_VER_CAPTURE = 0x04
E7AT_VER_FALLBACK = 0x84


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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

    # ---- Stack & lossless context helpers ----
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

    def movk_w(self, rd: int, imm16: int, hw: int = 1):
        self.emit(0x72800000 | (self._uimm(hw, 1) << 21) | (self._uimm(imm16, 16) << 5) | rd, 'movk', f'w{rd}, ')

    def movn_w(self, rd: int, not_imm16: int):
        self.emit(0x12800000 | (self._uimm(not_imm16, 16) << 5) | rd, 'mov', f'w{rd}, ')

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

    def add_wi(self, rd: int, rn: int, imm12: int):
        self.emit(0x11000000 | (self._uimm(imm12, 12) << 10) | (rn << 5) | rd, 'add', f'w{rd}, w{rn}')

    def add_xi(self, rd: int, rn: int, imm12: int):
        self.emit(0x91000000 | (self._uimm(imm12, 12) << 10) | (rn << 5) | rd, 'add', f'x{rd}, x{rn}')

    def sub_xi(self, rd: int, rn: int, imm12: int):
        self.emit(0xD1000000 | (self._uimm(imm12, 12) << 10) | (rn << 5) | rd, 'sub', f'x{rd}, x{rn}')

    def add_x(self, rd: int, rn: int, rm: int):
        self.emit(0x8B000000 | (rm << 16) | (rn << 5) | rd, 'add', f'x{rd}, x{rn}, x{rm}')

    def add_w(self, rd: int, rn: int, rm: int):
        self.emit(0x0B000000 | (rm << 16) | (rn << 5) | rd, 'add', f'w{rd}, w{rn}, w{rm}')

    def sub_w(self, rd: int, rn: int, rm: int):
        self.emit(0x4B000000 | (rm << 16) | (rn << 5) | rd, 'sub', f'w{rd}, w{rn}, w{rm}')

    def sdiv_w(self, rd: int, rn: int, rm: int):
        self.emit(0x1AC00C00 | (rm << 16) | (rn << 5) | rd, 'sdiv', f'w{rd}, w{rn}, w{rm}')

    def cmp_wi(self, rn: int, imm12: int):
        self.emit(0x7100001F | (self._uimm(imm12, 12) << 10) | (rn << 5), 'cmp', f'w{rn}, ')

    def cmp_w(self, rn: int, rm: int):
        self.emit(0x6B00001F | (rm << 16) | (rn << 5), 'cmp', f'w{rn}, w{rm}')

    def cmp_x(self, rn: int, rm: int):
        self.emit(0xEB00001F | (rm << 16) | (rn << 5), 'cmp', f'x{rn}, x{rm}')

    def csel_x_eq(self, rd: int, rn: int, rm: int):
        self.emit(0x9A800000 | (rm << 16) | (0 << 12) | (rn << 5) | rd, 'csel', f'x{rd}, x{rn}, x{rm}, eq')

    def csel_w(self, rd: int, rn: int, rm: int, cond: str):
        cond_map = {'eq': 0, 'ne': 1, 'hs': 2, 'lo': 3, 'hi': 8, 'ls': 9, 'ge': 10, 'lt': 11, 'gt': 12, 'le': 13}
        code = cond_map[cond]
        self.emit(0x1A800000 | (rm << 16) | (code << 12) | (rn << 5) | rd, 'csel', f'w{rd}, ')

    def umaddl(self, rd: int, rn: int, rm: int, ra: int):
        self.emit(0x9BA00000 | (rm << 16) | (ra << 10) | (rn << 5) | rd, 'umaddl', f'x{rd}, w{rn}, w{rm}, x{ra}')

    def and_w_imm1(self, rd: int, rn: int):
        self.emit(0x12000000 | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, #1')

    def and_w_imm3(self, rd: int, rn: int):
        self.emit(0x12000400 | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, #3')

    def and_w_imm7(self, rd: int, rn: int):
        self.emit(0x12000800 | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, ')

    def and_w_imm_f(self, rd: int, rn: int):
        self.emit(0x12000C00 | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, #0xf')

    def and_w_imm7f(self, rd: int, rn: int):
        self.emit(0x12001800 | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, #0x7f')

    def and_w_imm_ffff(self, rd: int, rn: int):
        self.emit(0x12003C00 | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, #0xffff')

    def eor_w_imm1(self, rd: int, rn: int):
        self.emit(0x52000000 | (rn << 5) | rd, 'eor', f'w{rd}, w{rn}, #1')

    def lsr_wi(self, rd: int, rn: int, shift: int):
        self.emit(0x53007C00 | (self._uimm(shift, 5) << 16) | (rn << 5) | rd, 'lsr', f'w{rd}, w{rn}, #{shift}')

    def asr_wi(self, rd: int, rn: int, shift: int):
        self.emit(0x13007C00 | (self._uimm(shift, 5) << 16) | (rn << 5) | rd, 'asr', f'w{rd}, w{rn}, #')

    def lsl_wi(self, rd: int, rn: int, shift: int):
        if not (1 <= shift <= 31):
            raise ValueError(f'Invalid lsl shift: {shift}')
        immr = (32 - shift) & 31
        imms = 31 - shift
        self.emit(0x53000000 | (immr << 16) | (imms << 10) | (rn << 5) | rd, 'lsl', f'w{rd}, w{rn}, #{shift}')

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
        cond_map = {
            'eq': 0, 'ne': 1, 'hs': 2, 'lo': 3, 'hi': 8, 'ls': 9,
            'ge': 10, 'lt': 11, 'gt': 12, 'le': 13,
        }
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


def build_telemetry_v4_cave(md) -> tuple:
    """Assemble E7AT v4 cycle-coherent tap hooks, Shadow-S2 evaluator, snapshotter, and 3 shutter hooks."""
    asm = CheckedAsm(CAVE_VA)

    # =========================================================================
    # TAP 1: 0x40E14D2C (BL tap1_temporal_exit)
    # Displaced: tst w21, #0xff (MUST execute AFTER restore_context so NZCV
    # feeds 0x40E14D30: b.eq #0x40e14d68 identically to stock!)
    # Live regs (callee-saved or saved in context):
    #   x9  = U (i32[x9, #8] = T_raw)
    #   x24 = U + 0x1920 (u8[x24] = jump_bypass)
    #   w21 = win_cap, w11 = avg_cnt, x27 = state_idx (0 or 1)
    # =========================================================================
    asm.label('tap1_temporal_exit')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V4)

    asm.and_w_imm7f(12, 21)                 # w12 = win_cap & 0x7F (0..64)
    asm.strb(12, 10, V4_OFF_STG_WIN_CAP)
    asm.and_w_imm7f(12, 11)                 # w12 = avg_cnt & 0x7F (0..64)
    asm.strb(12, 10, V4_OFF_STG_AVG_CNT)
    asm.and_w_imm1(12, 27)                  # w12 = state_idx & 1
    asm.strb(12, 10, V4_OFF_STG_STATE_IDX)

    asm.cbz_x(9, 'tap1_no_u')
    asm.ldr_w(12, 9, 8)                     # i32[U + 0x08] = T_raw (or 0x7FFFFFFF invalid)
    asm.b('tap1_store_traw')
    asm.label('tap1_no_u')
    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.label('tap1_store_traw')
    asm.str_w(12, 10, V4_OFF_STG_T_RAW)

    asm.mov_w_zero(12)
    asm.cbz_x(24, 'tap1_store_jb')
    asm.ldrb(12, 24, 0)                     # u8[U + 0x1920] = ring early-break flag
    asm.and_w_imm1(12, 12)
    asm.label('tap1_store_jb')
    asm.strb(12, 10, V4_OFF_STG_JUMP_BYPASS)
    asm.mov_w(12, 1)
    asm.strb(12, 10, V4_OFF_STG_TAP1_VALID)
    asm.emit_restore_context()
    asm.emit(TAP1_ORIG, 'tst', 'w21, #0xff')
    asm.ret()

    # =========================================================================
    # TAP 2: 0x40E0E804 (BL tap2_deadband_q)
    # Displaced: str w8, [sp, #0x20]
    # CRITICAL: Execute str w8, [sp, #0x20] BEFORE sub sp, #0x70 so caller's sp
    # offset is exact, and preserve NZCV from 0x40E0E800 (cmp w8, #0) across
    # save/restore so 0x40E0E808 (cneg w8, w8, mi) sees exact stock flags!
    # =========================================================================
    asm.label('tap2_deadband_q')
    asm.emit(TAP2_ORIG, 'str', 'w8, [sp, #0x20]')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V4)
    asm.str_w(8, 10, V4_OFF_STG_Q_SCALED)
    asm.mov_w(11, 1)
    asm.strb(11, 10, V4_OFF_STG_Q_VALID)
    asm.emit_restore_context()
    asm.ret()

    # =========================================================================
    # TAP 3: 0x40E104E0 (BL tap3_solver_commit)
    # Displaced: str w9, [x20, #0x10]  (x20 == 0xA037DBC08)
    # Commits coherent AF-C solver transaction & updates isolated Shadow-S2.
    # =========================================================================
    asm.label('tap3_solver_commit')
    asm.emit(TAP3_ORIG, 'str', 'w9, [x20, #0x10]')
    asm.emit_save_context()
    asm.cbz_x(20, 'tap3_done')

    asm.mov_x64(8, BSS_E7AT_V4)             # x8 = BSS_E7AT_V4

    # 1. Increment solver_seq (u16, wrapping 0xFFFF -> 1 so 0 means strictly pre-commit)
    #    and toggle independent ping-pong slot 0 <-> 1
    asm.ldrh(9, 8, V4_OFF_SOLVER_SEQ)
    asm.add_wi(9, 9, 1)
    asm.and_w_imm_ffff(9, 9)
    asm.cbnz_w(9, 'tap3_seq_nonzero')
    asm.mov_w(9, 1)
    asm.label('tap3_seq_nonzero')
    asm.strh(9, 8, V4_OFF_SOLVER_SEQ)

    asm.ldrb(10, 8, V4_OFF_COMMITTED_SLOT)
    asm.eor_w_imm1(10, 10)
    asm.and_w_imm1(10, 10)                  # w10 = next ping-pong slot (0 or 1)
    asm.lsl_wi(11, 10, 6)                   # w11 = slot * 0x40
    asm.add_xi(12, 8, V4_SLOT0_OFF)
    asm.add_x(12, 12, 11)                   # x12 = slot_ptr (0xA04B88040 or 0xA04B88080)
    asm.strh(9, 12, SLOT_SOLVER_SEQ)

    # 2. Read H0 = i32[0xA037D1F20] directly (1-step units; 0x40DEE2F8 multiplies by 10 on return and 0x40DB3F90 divides by 10)
    asm.mov_x64(13, BSS_ENG1_LENS_POS)
    asm.ldr_w(13, 13, 0)                    # w13 = H0 (1-step solver units, same scale as hw_lens_enc & T_raw/T_avg)
    asm.str_w(13, 12, SLOT_H0)

    # 3. Read P30+2 (f_q8_gate) and [U+0x1944] (t_avg_temporal) via 0xA037DBA50
    asm.mov_x64(14, BSS_PHOTO_SOLVER_CTX)
    asm.mov_w_zero(15)
    asm.ldr_x(16, 14, 0x30)                 # x16 = P30
    asm.cbz_x(16, 'tap3_store_fq8')
    asm.ldrh(15, 16, 2)                     # u16[P30 + 2] = f_q8_gate
    asm.label('tap3_store_fq8')
    asm.strh(15, 12, SLOT_F_Q8_GATE)

    asm.mov_w(15, 0xFFFF)
    asm.movk_w(15, 0x7FFF, 1)               # default 0x7FFFFFFF sentinel if U+0x1900 ptr is null
    asm.ldr_x(16, 14, 0x58)                 # x16 = U + 0x1900
    asm.cbz_x(16, 'tap3_store_tavg')
    asm.ldr_w(15, 16, 0x44)                 # i32[U + 0x1944] = t_avg_temporal (or 0x7FFFFFFF)
    asm.label('tap3_store_tavg')
    asm.str_w(15, 12, SLOT_T_AVG)

    # 4. Consume Tap 1 staged T_raw / win_cap / avg_cnt / early_break / state_idx
    #    (prevents cross-cycle tearing if Tap 1 did not fire on this solver tick!)
    asm.ldrb(16, 8, V4_OFF_STG_TAP1_VALID)
    asm.cbz_w(16, 'tap3_no_tap1')
    asm.mov_w_zero(16)
    asm.strb(16, 8, V4_OFF_STG_TAP1_VALID)
    asm.ldr_w(15, 8, V4_OFF_STG_T_RAW)
    asm.str_w(15, 12, SLOT_T_RAW)
    asm.ldrb(15, 8, V4_OFF_STG_WIN_CAP)
    asm.ldrb(16, 8, V4_OFF_STG_JUMP_BYPASS)
    asm.bfi_w(15, 16, 7, 1)                 # bit 7 = ring_early_break, bits 0..6 = win_cap
    asm.strb(15, 12, SLOT_WIN_CAP_BYTE)
    asm.ldrb(15, 8, V4_OFF_STG_AVG_CNT)
    asm.strb(15, 12, SLOT_AVG_CNT_BYTE)
    asm.ldrb(15, 8, V4_OFF_STG_STATE_IDX)
    asm.strb(15, 12, SLOT_STATE_IDX_TMP)
    asm.b('tap3_after_tap1')

    asm.label('tap3_no_tap1')
    asm.mov_w(15, 0xFFFF)
    asm.movk_w(15, 0x7FFF, 1)               # 0x7FFFFFFF invalid sentinel when Tap 1 skipped
    asm.str_w(15, 12, SLOT_T_RAW)
    asm.mov_w_zero(15)
    asm.strb(15, 12, SLOT_WIN_CAP_BYTE)
    asm.strb(15, 12, SLOT_AVG_CNT_BYTE)
    asm.strb(15, 12, SLOT_STATE_IDX_TMP)
    asm.label('tap3_after_tap1')

    # 5. Consume Tap 2 staged q_scaled (0 if Tap 2 did not fire this solver tick)
    asm.mov_w_zero(15)
    asm.ldrb(16, 8, V4_OFF_STG_Q_VALID)
    asm.cbz_w(16, 'tap3_store_q')
    asm.ldr_w(15, 8, V4_OFF_STG_Q_SCALED)
    asm.mov_w_zero(16)
    asm.strb(16, 8, V4_OFF_STG_Q_VALID)
    asm.label('tap3_store_q')
    asm.str_w(15, 12, SLOT_Q_SCALED)

    # 6. Read solver output db_sub, drv_dec, and drive_target_pos from x20 (0xA037DBC08)
    asm.ldrb(14, 20, 3)
    asm.and_w_imm_f(14, 14)                 # w14 = db_sub (0..15)
    asm.strb(14, 12, SLOT_DB_SUB)

    asm.ldrb(15, 20, 4)
    asm.and_w_imm7(15, 15)                  # w15 = drv_dec (0..7)
    asm.strb(15, 12, SLOT_DRV_DEC)

    asm.ldr_w(16, 20, 0x0C)                 # w16 = solver_target_pos
    asm.str_w(16, 12, SLOT_DRV_TARGET)

    # 7. Read-Only Shadow Rule S2 ("Asymmetric Static Near-Step 1-Cycle Confirmation"):
    #    w13 = H0, w14 = db_sub, w15 = drv_dec, w16 = solver_target_pos
    #    Determine effective target w17 = H0 when hold/stop, else w16:
    asm.mov_wr(17, 13)                      # default T_eff = H0
    asm.cmp_wi(15, 7)                       # drv_dec == 7 -> hold
    asm.b_cond('eq', 's2_not_static_near')
    asm.cbz_w(14, 's2_not_static_near')     # db_sub == 0 -> hold
    asm.cmp_wi(14, 7)                       # db_sub == 7 -> stop/idle
    asm.b_cond('eq', 's2_not_static_near')
    asm.cmp_wi(14, 15)                      # db_sub == 15 -> bypass
    asm.b_cond('eq', 's2_not_static_near')
    asm.mov_w(0, 0xFFFF)
    asm.movk_w(0, 0x7FFF, 1)                # guard 0x7FFFFFFF invalid target sentinel
    asm.cmp_w(16, 0)
    asm.b_cond('eq', 's2_not_static_near')
    asm.mov_wr(17, 16)                      # active drive: T_eff = solver_target_pos

    # Check if (db_sub == 1) AND (0 < T_eff - H0 <= 80):
    asm.cmp_wi(14, 1)
    asm.b_cond('ne', 's2_not_static_near')
    asm.sub_w(0, 17, 13)                    # w0 = delta = T_eff - H0 (signed)
    asm.cmp_wi(0, 0)
    asm.b_cond('le', 's2_not_static_near')  # delta <= 0 (far-ward return -> 100% immediate pass!)
    asm.cmp_wi(0, SHADOW_S2_MAX_NEAR_STEPS)
    asm.b_cond('gt', 's2_not_static_near')  # delta > 80 (large rack-focus -> immediate pass!)

    # Static near-ward jump in (0, 80]: check s2_prev_near
    asm.ldrb(1, 8, V4_OFF_S2_PREV_NEAR)
    asm.cbnz_w(1, 's2_second_near_pass')

    # 1st isolated static near-ward jump -> HOLD at H0 in shadow state!
    asm.mov_w(1, 1)
    asm.strb(1, 8, V4_OFF_S2_PREV_NEAR)
    asm.ldrb(1, 8, V4_OFF_SHADOW_HOLD_CNT)
    asm.add_wi(1, 1, 1)
    asm.strb(1, 8, V4_OFF_SHADOW_HOLD_CNT)
    asm.mov_w_zero(0)                       # shadow_delta = 0 (T_shadow = H0)
    asm.mov_w(1, 1)                         # s2_held_bit = 1
    asm.b('s2_pack_result')

    asm.label('s2_second_near_pass')
    # 2nd+ consecutive near-ward tick -> approaching subject, release T_eff!
    asm.mov_w_zero(1)                       # s2_held_bit = 0 (keep s2_prev_near = 1)
    asm.b('s2_clamp_delta')

    asm.label('s2_not_static_near')
    # Preserve s2_prev_near ONLY on intermediate non-PDAF servo sub-ticks
    # (db_sub == 0 and SLOT_T_AVG == 0x7FFFFFFF and SLOT_T_RAW == 0x7FFFFFFF);
    # clear s2_prev_near on real in-deadband PDAF frames, far-ward moves, or db_sub == 7 stop.
    asm.cbnz_w(14, 's2_clear_prev_near')
    asm.mov_w(0, 0xFFFF)
    asm.movk_w(0, 0x7FFF, 1)
    asm.ldr_w(1, 12, SLOT_T_AVG)
    asm.cmp_w(1, 0)
    asm.b_cond('ne', 's2_clear_prev_near')
    asm.ldr_w(1, 12, SLOT_T_RAW)
    asm.cmp_w(1, 0)
    asm.b_cond('eq', 's2_keep_prev_near')

    asm.label('s2_clear_prev_near')
    asm.mov_w_zero(1)
    asm.strb(1, 8, V4_OFF_S2_PREV_NEAR)

    asm.label('s2_keep_prev_near')
    asm.mov_w_zero(1)                       # s2_held_bit = 0
    asm.sub_w(0, 17, 13)                    # w0 = T_eff - H0

    asm.label('s2_clamp_delta')
    # Clamp signed w0 to i16 [-32768, 32767]
    asm.mov_w(14, 0x7FFF)
    asm.cmp_w(0, 14)
    asm.csel_w(0, 14, 0, 'gt')
    asm.movn_w(14, 0x7FFF)                  # w14 = -32768
    asm.cmp_w(0, 14)
    asm.csel_w(0, 14, 0, 'lt')

    asm.label('s2_pack_result')
    asm.strh(0, 12, SLOT_SHADOW_DELTA)      # i16 shadow_delta_i16
    asm.ldrb(15, 12, SLOT_AVG_CNT_BYTE)     # consumed avg_cnt (0 if Tap 1 did not run)
    asm.bfi_w(15, 1, 7, 1)                  # bit 7 = s2_held_bit, bits 0..6 = avg_cnt
    asm.strb(15, 12, SLOT_AVG_CNT_BYTE)

    # 8. Pack upstream 29x17 spatial grid coordinates & selection/candidate flags
    #    grid_box_flags (u16): box_col[4:0] | box_row[9:5] | spatial_sel[12:10] | cand_path[15:13]
    asm.mov_x64(14, BSS_GRID_BOX_CELL)
    asm.ldrh(15, 14, 0)                     # box_col (0..28, else 31)
    asm.mov_w(16, 31)
    asm.cmp_wi(15, 28)
    asm.csel_w(15, 15, 16, 'ls')
    asm.ldrh(17, 14, 2)                     # box_row (0..16, else 31)
    asm.cmp_wi(17, 16)
    asm.csel_w(17, 17, 16, 'ls')
    asm.bfi_w(15, 17, 5, 5)

    asm.mov_x64(14, BSS_SPATIAL_BRANCH)
    asm.ldrb(17, 14, 0)                     # spatial_sel_branch (0..6, else 7)
    asm.mov_w(16, 7)
    asm.cmp_wi(17, 6)
    asm.csel_w(17, 17, 16, 'ls')
    asm.bfi_w(15, 17, 10, 3)

    asm.mov_x64(14, BSS_CAND_PATH)
    asm.ldrb(17, 14, 0)                     # cand_path (0..4)
    asm.bfi_w(15, 17, 13, 3)
    asm.strh(15, 12, SLOT_GRID_BOX)

    #    grid_win_flags (u16): win_col[4:0] | win_row[9:5] | post_mode[13:10] | bird_latch[14] | state_idx[15]
    asm.mov_x64(14, BSS_GRID_WIN_CELL)
    asm.ldrh(15, 14, 0)                     # win_col (0..28, else 31)
    asm.mov_w(16, 31)
    asm.cmp_wi(15, 28)
    asm.csel_w(15, 15, 16, 'ls')
    asm.ldrh(17, 14, 2)                     # win_row (0..16, else 31)
    asm.cmp_wi(17, 16)
    asm.csel_w(17, 17, 16, 'ls')
    asm.bfi_w(15, 17, 5, 5)

    asm.mov_x64(14, BSS_POST_FILTER_MODE)
    asm.ldrb(17, 14, 0)                     # post_mode (0..10)
    asm.bfi_w(15, 17, 10, 4)

    asm.mov_x64(14, BSS_BIRD_NEIGHBOR_LATCH)
    asm.ldrb(17, 14, 0)                     # bird_latch_bit (0/1)
    asm.bfi_w(15, 17, 14, 1)

    asm.ldrb(17, 12, SLOT_STATE_IDX_TMP)
    asm.bfi_w(15, 17, 15, 1)
    asm.strh(15, 12, SLOT_GRID_WIN)

    # 9. Candidate B raw spatial q_scaled >> 12 (i32[0xA038FBE60 + 4] >> 12 clamped [-128..126], 0x7F if 0x7FFFFFFF)
    asm.mov_x64(14, BSS_CAND_B_PKT)
    asm.ldr_w(15, 14, 4)
    asm.mov_w(16, 0xFFFF)
    asm.movk_w(16, 0x7FFF, 1)               # w16 = 0x7FFFFFFF
    asm.mov_w(17, 0x7F)                     # 127 = invalid sentinel
    asm.cmp_w(15, 16)
    asm.b_cond('eq', 'tap3_store_candb')
    asm.asr_wi(17, 15, 12)
    asm.mov_w(16, 126)
    asm.cmp_w(17, 16)
    asm.csel_w(17, 16, 17, 'gt')
    asm.movn_w(16, 0x7F)                    # w16 = -128
    asm.cmp_w(17, 16)
    asm.csel_w(17, 16, 17, 'lt')
    asm.label('tap3_store_candb')
    asm.strb(17, 12, SLOT_CAND_B_Q_DIV4096)

    # 10. Publish committed ping-pong slot index (w10) and mark has_committed = 1
    asm.strb(10, 8, V4_OFF_COMMITTED_SLOT)
    asm.mov_w(14, 1)
    asm.strb(14, 8, V4_OFF_HAS_COMMITTED)

    asm.label('tap3_done')
    asm.emit_restore_context()
    asm.ret()

    # =========================================================================
    # TAP 4a: 0x40DEDFC0 (BL tap4a_dedup_hit)
    # Displaced: mov w0, #1 (reached ONLY when w21 bit 0 == 1 dedup suppression!)
    # =========================================================================
    asm.label('tap4a_dedup_hit')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V4)
    asm.ldrb(11, 10, V4_OFF_DEDUP_CNT)
    asm.add_wi(11, 11, 1)
    asm.strb(11, 10, V4_OFF_DEDUP_CNT)
    asm.mov_w(11, 1)
    asm.strb(11, 10, V4_OFF_DEDUP_LAST)
    asm.emit_restore_context()
    asm.emit(TAP4A_ORIG, 'mov', 'w0, #1')
    asm.ret()

    # =========================================================================
    # TAP 4b: 0x40DEDFD8 (BL tap4b_dedup_pass)
    # Displaced: ldr w8, [x19] (reached ONLY when w21 bit 0 == 0 normal dispatch!)
    # =========================================================================
    asm.label('tap4b_dedup_pass')
    asm.emit(TAP4B_ORIG, 'ldr', 'w8, [x19]')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V4)
    asm.mov_w_zero(11)
    asm.strb(11, 10, V4_OFF_DEDUP_LAST)
    asm.emit_restore_context()
    asm.ret()

    # =========================================================================
    # Subroutine: e7at_snapshot(x8 = dst_48b_ptr, w9 = version_byte 0x04/0x84)
    # Packs 48-byte E7AT v4 payload (<HBB2H6ihHbB2H6B).
    # =========================================================================
    asm.label('e7at_snapshot')
    asm.sub_sp(0x10)
    asm.str_x_sp(30, 0)
    asm.mov_xr(16, 8)                       # x16 = dst_48b_ptr
    asm.mov_wr(17, 9)                       # w17 = version_byte (0x04 or 0x84)

    # ---- Part 1: Guarded 1000 Hz Live Hardware Lens Focus Encoder Read ----
    asm.mov_w_zero(14)                      # w14 = hw_lens_enc
    asm.mov_w_zero(15)                      # w15 = lens_pkt_seq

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
    asm.str_w(14, 16, 0x08)                 # +0x08: hw_lens_enc (i32)
    asm.strb(15, 16, 0x2F)                  # +0x2F: lens_pkt_seq (u8)

    # ---- Part 2: Header, Ring Slots, Hardware Mount & Photo AF Seq ----
    asm.mov_w(15, E7AT_MAGIC)
    asm.strh(15, 16, 0x00)                  # +0x00: magic = 0x4537 (u16)
    asm.strb(17, 16, 0x02)                  # +0x02: version = 0x04 / 0x84 (u8)

    asm.mov_x64(10, BSS_PHOTO_RING_SLOT)
    asm.ldrh(10, 10, 0)
    asm.and_w_imm7(14, 10)
    asm.mov_x64(10, BSS_DRIVE_RING_SLOT)
    asm.ldrh(11, 10, 0)
    asm.bfi_w(14, 11, 3, 2)
    asm.mov_x64(10, LENS_GUARD_MOUNT_STATE)
    asm.ldr_w(11, 10, 0x20)
    asm.bfi_w(14, 11, 5, 3)
    asm.strb(14, 16, 0x03)                  # +0x03: slot_mount (u8)

    asm.mov_x64(10, BSS_PHOTO_AF_SEQ)
    asm.ldrh(14, 10, 0)
    asm.strh(14, 16, 0x04)                  # +0x04: photo_af_seq (u16)

    # ---- Part 3: Copy Coherent Committed Solver Transaction from BSS_E7AT_V4 ----
    asm.mov_x64(8, BSS_E7AT_V4)
    asm.ldrb(9, 8, V4_OFF_DEDUP_CNT)
    asm.and_w_imm_f(9, 9)                   # low nibble: dedup_cnt & 0xF
    asm.ldrb(10, 8, V4_OFF_SHADOW_HOLD_CNT)
    asm.bfi_w(9, 10, 4, 4)                  # high nibble: shadow_hold_cnt & 0xF
    asm.strb(9, 16, 0x25)                   # +0x25: dedup_shadow_cnt (u8)

    asm.ldrb(9, 8, V4_OFF_HAS_COMMITTED)
    asm.cbz_w(9, 'snap_no_solver_yet')

    asm.ldrb(9, 8, V4_OFF_COMMITTED_SLOT)
    asm.and_w_imm1(9, 9)
    asm.lsl_wi(9, 9, 6)                     # slot * 0x40
    asm.add_xi(10, 8, V4_SLOT0_OFF)
    asm.add_x(10, 10, 9)                    # x10 = committed slot base

    asm.ldrh(11, 10, SLOT_SOLVER_SEQ)
    asm.strh(11, 16, 0x06)                  # +0x06: solver_seq (u16)
    asm.ldr_w(11, 10, SLOT_H0)
    asm.str_w(11, 16, 0x0C)                 # +0x0C: h0_at_solver (i32)
    asm.ldr_w(11, 10, SLOT_T_RAW)
    asm.str_w(11, 16, 0x10)                 # +0x10: t_raw_spatial (i32)
    asm.ldr_w(11, 10, SLOT_T_AVG)
    asm.str_w(11, 16, 0x14)                 # +0x14: t_avg_temporal (i32)
    asm.ldr_w(11, 10, SLOT_DRV_TARGET)
    asm.str_w(11, 16, 0x18)                 # +0x18: drive_target_pos (i32)
    asm.ldr_w(11, 10, SLOT_Q_SCALED)
    asm.str_w(11, 16, 0x1C)                 # +0x1C: q_scaled (i32)
    asm.ldrh(11, 10, SLOT_SHADOW_DELTA)
    asm.strh(11, 16, 0x20)                  # +0x20: shadow_delta_i16 (i16)
    asm.ldrh(11, 10, SLOT_F_Q8_GATE)
    asm.strh(11, 16, 0x22)                  # +0x22: f_q8_gate (u16)
    asm.ldrb(11, 10, SLOT_CAND_B_Q_DIV4096)
    asm.strb(11, 16, 0x24)                  # +0x24: cand_b_q_div4096 (i8)
    asm.ldrh(11, 10, SLOT_GRID_BOX)
    asm.strh(11, 16, 0x26)                  # +0x26: grid_box_flags (u16)
    asm.ldrh(11, 10, SLOT_GRID_WIN)
    asm.strh(11, 16, 0x28)                  # +0x28: grid_win_flags (u16)
    asm.ldrb(11, 10, SLOT_WIN_CAP_BYTE)
    asm.strb(11, 16, 0x2A)                  # +0x2A: win_cap_byte (u8)
    asm.ldrb(11, 10, SLOT_AVG_CNT_BYTE)
    asm.strb(11, 16, 0x2B)                  # +0x2B: avg_cnt_byte (u8)

    asm.ldrb(14, 10, SLOT_DB_SUB)
    asm.and_w_imm_f(14, 14)
    asm.ldrb(15, 10, SLOT_DRV_DEC)
    asm.bfi_w(14, 15, 4, 3)
    asm.b('snap_finish_live_bytes')

    asm.label('snap_no_solver_yet')
    # Clean boot-zero / MF / AF-S defaults before first AF-C solver tick
    asm.mov_w_zero(11)
    asm.strh(11, 16, 0x06)                  # solver_seq = 0
    asm.str_w(11, 16, 0x10)                 # t_raw_spatial = 0
    asm.str_w(11, 16, 0x14)                 # t_avg_temporal = 0
    asm.str_w(11, 16, 0x1C)                 # q_scaled = 0
    asm.strh(11, 16, 0x20)                  # shadow_delta_i16 = 0
    asm.strh(11, 16, 0x22)                  # f_q8_gate = 0
    asm.strb(11, 16, 0x2A)                  # win_cap_byte = 0
    asm.strb(11, 16, 0x2B)                  # avg_cnt_byte = 0

    asm.mov_x64(12, BSS_ENG1_LENS_POS)
    asm.ldr_w(12, 12, 0)
    asm.str_w(12, 16, 0x0C)                 # h0_at_solver fallback (1-step units)

    asm.mov_x64(12, BSS_PHOTO_SERVO)
    asm.ldr_w(13, 12, 0x0C)
    asm.str_w(13, 16, 0x18)                 # drive_target_pos fallback

    asm.mov_w(13, 0x7F)
    asm.strb(13, 16, 0x24)                  # cand_b_def_step = 127 (invalid)
    asm.mov_w(13, 0x1FFF)                   # box_col=31, box_row=31, sel=7, path=0
    asm.strh(13, 16, 0x26)
    asm.mov_w(13, 0x03FF)                   # win_col=31, win_row=31, post=0, latch=0
    asm.strh(13, 16, 0x28)

    asm.ldrb(14, 12, 0x03)
    asm.and_w_imm_f(14, 14)
    asm.ldrb(15, 12, 0x04)
    asm.bfi_w(14, 15, 4, 3)

    asm.label('snap_finish_live_bytes')
    asm.mov_x64(12, BSS_PHOTO_SERVO)
    asm.ldrb(15, 12, 0x2C)                  # pred_lock_bit
    asm.bfi_w(14, 15, 7, 1)
    asm.strb(14, 16, 0x2D)                  # +0x2D: servo_deadband_flags (u8)

    asm.mov_x64(12, BSS_PHOTO_PDAF_PKT)
    asm.ldrb(14, 12, 0x04)
    asm.strb(14, 16, 0x2C)                  # +0x2C: selected_channel (u8)

    asm.mov_x64(11, BSS_PHOTO_SUMMARY)
    asm.mov_x64(13, BSS_PHOTO_DRIVE_CMD)
    asm.ldrb(14, 13, 0x00)                  # drive_opcode
    asm.cbnz_w(14, 'snap_have_op')
    asm.ldrb(14, 11, 0x35)                  # summary fallback opcode
    asm.label('snap_have_op')
    asm.and_w_imm_f(14, 14)                 # bits 0..3: drive_opcode (0..10)

    asm.ldrb(15, 11, 0x31)                  # focus_st (0..3)
    asm.bfi_w(14, 15, 4, 2)                 # bits 4..5: af_focus_status
    asm.ldrb(15, 11, 0xF5)                  # lock_hold_bit
    asm.bfi_w(14, 15, 6, 1)                 # bit 6: lock_hold_bit
    asm.ldrb(15, 8, V4_OFF_DEDUP_LAST)      # dedup_hit_last
    asm.bfi_w(14, 15, 7, 1)                 # bit 7: dedup_hit_last
    asm.strb(14, 16, 0x2E)                  # +0x2E: op_focus_dedup_flags (u8)

    asm.ldr_x_sp(30, 0)
    asm.add_sp(0x10)
    asm.ret()

    # =========================================================================
    # Shutter Hook A: 0x40ECB2A0 (BL hook_ecb2a0)
    # =========================================================================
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

    # =========================================================================
    # Shutter Hook B: 0x40F2EA84 (B hook_f2ea84)
    # =========================================================================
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

    # =========================================================================
    # Shutter Hook C: 0x406ED45C (BL hook_6ed45c)
    # =========================================================================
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


def build_model_specs(bird_profile: str):
    bird_opt = (
        'optimized_models/ipu/PCNNP744_V3.BIN'
        if bird_profile == 'v3'
        else 'optimized_models/ipu/PCNNP744_V2.BIN'
    )
    return [
        ('e7_weights/ipu/pcnnp_700_people.bin', 'optimized_models/ipu/PCNNP700.BIN', 0x1ED0000, 'z8m1'),
        ('e7_weights/ipu/pcnnp_740_animal.bin', 'optimized_models/ipu/PCNNP740.BIN', 0x2090000, 'z8m1'),
        ('e7_weights/ipu/pcnnp_744_bird.bin', bird_opt, 0x21B0000, 'z8m1'),
        ('e7_weights/ipu/pcnnp_750_vehicle.bin', 'optimized_models/ipu/PCNNP750.BIN', 0x2330000, 'z8m1'),
        ('e7_weights/ipu/pcnnp_754_airplane.bin', 'optimized_models/ipu/PCNNP754.BIN', 0x2450000, 'z8m1'),
        ('e7_weights/neupro_s/qdata_animal.bin', 'optimized_models/neupro_s/QDATA_ANI.BIN', 0x1CAF7E0, 'raw'),
        ('e7_weights/neupro_s/qdata_vehicle.bin', 'optimized_models/neupro_s/QDATA_VEH.BIN', 0x1BB0E30, 'raw'),
    ]


def load_manifest_index(models_dir: Path, require):
    manifest_path = models_dir / 'MANIFEST.json'
    require(manifest_path.is_file(), f'Missing MANIFEST.json in {models_dir}')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    index = {}
    for section in ('e7_stock_weights', 'optimized_models'):
        for entry in manifest.get(section, []):
            index[entry['path']] = entry
    return index


def read_verified_model_file(models_dir: Path, rel_path: str, manifest_index: dict, require) -> bytes:
    require(rel_path in manifest_index, f'Model path not listed in MANIFEST.json: {rel_path}')
    meta = manifest_index[rel_path]
    file_path = models_dir / Path(rel_path)
    require(file_path.is_file(), f'Missing model file: {file_path}')
    data = file_path.read_bytes()
    require(len(data) == meta['bytes'], f'{rel_path}: byte length {len(data)} != manifest {meta["bytes"]}')
    digest = sha256_hex(data)
    require(digest == meta['sha256'], f'{rel_path}: sha256 {digest} != manifest {meta["sha256"]}')
    return data


def apply_e7_models(img, eg: bytes, models_dir: Path, bird_profile: str, require, sha):
    manifest_index = load_manifest_index(models_dir, require)
    model_specs = build_model_specs(bird_profile)
    model_records = []
    model_windows = []

    for stock_rel, opt_rel, expected_off, kind in model_specs:
        stock_bytes = read_verified_model_file(models_dir, stock_rel, manifest_index, require)
        opt_bytes = read_verified_model_file(models_dir, opt_rel, manifest_index, require)

        off = eg.find(stock_bytes)
        require(off == expected_off, f'{stock_rel}: found at {off:#x}, expected {expected_off:#x}')
        require(eg.find(stock_bytes, off + 1) == -1, f'{stock_rel}: multiple matches found in EG')

        opt_name = Path(opt_rel).name
        if kind == 'z8m1':
            require(len(opt_bytes) > 64 and opt_bytes[:4] == b'Z8M1', f'{opt_name}: invalid Z8M1 header')
            ver, _, _, payload_len, crc_hdr, _, dst = struct.unpack_from('<7I', opt_bytes, 4)
            require(ver == 1, f'{opt_name}: unsupported Z8M1 version {ver}')
            payload = opt_bytes[64:]
            require(payload_len == len(payload), f'{opt_name}: payload length mismatch')
            actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
            require(actual_crc == crc_hdr, f'{opt_name}: payload CRC32 mismatch')
            require(stock_bytes[:4] == b'PCNN', f'{stock_rel}: invalid PCNN magic')
            stock_hdr_len = struct.unpack_from('<I', stock_bytes, 0x18)[0]
            stock_wt_len = struct.unpack_from('<I', stock_bytes, 0x20)[0]
            require(dst == stock_hdr_len and payload_len == stock_wt_len, f'{opt_name}: PCNN layout mismatch')
            require(stock_bytes[dst:dst + 58] == payload[:58], f'{opt_name}: PCNN descriptor mismatch')
            require(all(b == 0 for b in stock_bytes[dst + payload_len:]), f'{opt_name}: non-zero trailing stock bytes')
            edit_off = off + dst
            expected_old = stock_bytes[dst:dst + payload_len]
            write_bytes = payload
        elif kind == 'raw':
            require(len(opt_bytes) == len(stock_bytes), f'{opt_name}: length mismatch')
            require(opt_bytes[:64] == stock_bytes[:64], f'{opt_name}: header mismatch')
            edit_off = off
            expected_old = stock_bytes
            write_bytes = opt_bytes
        else:
            raise ValueError(f'Unknown model kind: {kind}')

        img.put(edit_off, write_bytes, f'e7-model: {opt_name}', expect=expected_old)
        model_windows.append((edit_off, edit_off + len(write_bytes), write_bytes, opt_name))
        model_records.append(dict(
            name=opt_name,
            kind=kind,
            edit_eg_offset=hex(edit_off),
            edit_va=hex(EG_BASE_VA + edit_off),
            edit_bytes=len(write_bytes),
            before_sha256=sha(expected_old),
            after_sha256=sha(write_bytes),
        ))

    return model_records, model_windows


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


def verify_bss_window_unreferenced(eg: bytes, require):
    """Verify boot .bss segment covers BSS_E7AT_V4 and stock EG has zero references to [0xA04B80000..0xA04B89000)."""
    seg_off = 0x401680E0 - EG_BASE_VA
    bss_phys_off, bss_sz, bss_va = struct.unpack_from('<QQQ', eg, seg_off)
    attr_insn = struct.unpack_from('<I', eg, 0x4016136C - EG_BASE_VA)[0]
    require(
        bss_phys_off == 0x2FB000 and bss_va == 0xA02AFB000 and bss_sz == 0x0208E000 and attr_insn == 0x321E07E3,
        'Unexpected stock .bss segment descriptor @ 0x401680E0',
    )
    require(bss_va <= BSS_E7AT_V4 and BSS_E7AT_V4 + 0x1000 <= bss_va + bss_sz,
            'BSS_E7AT_V4 outside boot-zeroed .bss range')
    for off in range(0, len(eg) - 8, 4):
        q = struct.unpack_from('<Q', eg, off)[0]
        require(not (0xA04B80000 <= q < 0xA04B89000),
                f'Unexpected 64-bit literal reference {q:#x} in reserved BSS top window at eg+{off:#x}')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--firmware', type=Path, default=WORKSPACE / 'Z_8_0311.bin',
                    help='Official Nikon Z8 C 3.11 firmware .bin')
    ap.add_argument('--models', type=Path, default=WORKSPACE / 'expeed7-models-main',
                    help='Path to expeed7-models repository (used in models-only and full modes)')
    ap.add_argument('--toolkit', type=Path, default=WORKSPACE / 'NikonFirmwarePatch-v0.5.1',
                    help='Path to extracted NikonFirmwarePatch v0.5.1 toolkit')
    ap.add_argument('--mode', choices=('stock', 'models-only', 'full'), default='stock',
                    help='stock (pure C3.11 + E7AT v4), models-only (+7 models), or full (+NFP v0.5.1 + 7 models)')
    ap.add_argument('--bird', choices=('v3', 'v2'), default='v3',
                    help='Bird 744 model profile for models-only / full modes (default: v3)')
    ap.add_argument('--version', default='04.28', help='Output version NN.NN (default: 04.28)')
    ap.add_argument('--tag', default='t5', help='Internal revision suffix: lowercase letter + digit (default: t5)')
    ap.add_argument('--output', type=Path, required=True, help='New output directory (must not exist)')
    args = ap.parse_args()

    firmware_path = args.firmware.resolve()
    models_dir = args.models.resolve()
    toolkit_dir = args.toolkit.resolve()
    output_dir = args.output.resolve()

    if not toolkit_dir.is_dir():
        raise ValueError(f'Toolkit directory not found: {toolkit_dir}')

    sys.path.insert(0, str(toolkit_dir))
    os.chdir(toolkit_dir)

    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from z8prores.package import Package, PACKAGE_BYTES, require, require_official_input, sha
    from z8prores.patcher import public_words
    from z8prores.menu import Image
    import features as nfp_features
    import verify as nfp_verify

    require(re.fullmatch(r'[0-9]{2}\.[0-9]{2}', args.version), 'Version must match NN.NN')
    require(re.fullmatch(r'[a-z][0-9]', args.tag), 'Tag must be one lowercase letter plus one digit')
    require(not output_dir.exists(), f'Output directory already exists: {output_dir}')
    require(firmware_path.is_file(), f'Firmware file not found: {firmware_path}')
    require(firmware_path.stat().st_size == PACKAGE_BYTES,
            f'Unsupported firmware size: {firmware_path.stat().st_size} != {PACKAGE_BYTES}')

    raw = firmware_path.read_bytes()
    require_official_input(raw)
    package = Package(raw)
    eg = package.eg
    require(len(eg) == EG_BYTES, f'Unexpected EG length: {len(eg)}')
    input_identity = eg[0x14EAA90:0x14EAA98].decode('ascii')

    # Precheck code cave zeros, isolated .bss descriptor, and 0x4117A320 DMA reader signature.
    require(all(b == 0 for b in eg[CAVE_EG_OFF:CAVE_EG_OFF + CAVE_CAP_BYTES]),
            f'Target code cave 0x{CAVE_VA:08X}..0x{LOADER_CEIL_VA:08X} is not all-zero in stock EG')
    verify_bss_window_unreferenced(eg, require)

    helper_off = FW_GET_LENS_DMA_PKT_VA - EG_BASE_VA
    require(eg[helper_off:helper_off + 8] == bytes.fromhex('fe0f1ff8088b8bd2'),
            'Unexpected bytes at 0x4117A320 lens DMA ring helper')

    # Assemble & Capstone-verify E7AT v4 code cave and all 8 hook branches (5 taps + 3 shutter hooks).
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    cave_bytes, labels, cave_listing = build_telemetry_v4_cave(md)
    require(len(cave_bytes) <= CAVE_CAP_BYTES,
            f'Telemetry v4 code cave overflow: {len(cave_bytes)} > {CAVE_CAP_BYTES}')

    hook_specs = [
        ('Tap1_TemporalExit', TAP1_VA, TAP1_OFF, TAP1_ORIG, True, 'tap1_temporal_exit'),
        ('Tap2_DeadbandQ', TAP2_VA, TAP2_OFF, TAP2_ORIG, True, 'tap2_deadband_q'),
        ('Tap3_SolverCommit', TAP3_VA, TAP3_OFF, TAP3_ORIG, True, 'tap3_solver_commit'),
        ('Tap4a_DedupHit', TAP4A_VA, TAP4A_OFF, TAP4A_ORIG, True, 'tap4a_dedup_hit'),
        ('Tap4b_DedupPass', TAP4B_VA, TAP4B_OFF, TAP4B_ORIG, True, 'tap4b_dedup_pass'),
        ('SiteA_CapInfoSnap', SITE_A_VA, SITE_A_OFF, SITE_A_ORIG, True, 'hook_ecb2a0'),
        ('SiteB_AFMetaSnap', SITE_B_VA, SITE_B_OFF, SITE_B_ORIG, False, 'hook_f2ea84'),
        ('SiteC_AFInfo2Build', SITE_C_VA, SITE_C_OFF, SITE_C_ORIG, True, 'hook_6ed45c'),
    ]

    loader_words = struct.pack(
        '<II',
        0xD2800008 | ((LOADER_CEIL_VA & 0xFFFF) << 5),
        0xF2A00008 | ((LOADER_CEIL_VA >> 16) << 5),
    )

    hook_patches = []
    hook_audit_lines = ['=== Hook Call Sites & Boot Text Loader (E7AT v4 Read-Only + Shadow-S2) ===']
    for name, site_va, site_off, orig_word, is_bl, target_lbl in hook_specs:
        target_va = labels[target_lbl]
        patch_bytes = encode_branch(site_va, target_va, link=is_bl)
        exp_mnem = 'bl' if is_bl else 'b'
        orig_bytes = struct.pack('<I', orig_word)
        require(eg[site_off:site_off + 4] == orig_bytes,
                f'{name}: unexpected stock instruction at {site_va:#x}')
        orig_ins = list(md.disasm(orig_bytes, site_va))[0]
        new_ins = list(md.disasm(patch_bytes, site_va))[0]
        require(new_ins.mnemonic == exp_mnem and hex(target_va) in new_ins.op_str,
                f'{name}: branch target verification failed ({new_ins.mnemonic} {new_ins.op_str})')
        hook_patches.append((name, site_va, site_off, orig_bytes, patch_bytes, target_va))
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

    # Compose base image according to mode.
    selected_nfp_features = list(nfp_features.FEATURES) if args.mode == 'full' else []
    if args.mode == 'full':
        img, _, _ = nfp_features.compose(eg, selected_nfp_features, 'clang', 'prebuilt', check_recipe=True)
    else:
        img = Image(eg)

    if args.mode in ('models-only', 'full'):
        model_records, model_windows = apply_e7_models(img, eg, models_dir, args.bird, require, sha)
    else:
        model_records, model_windows = [], []

    # Apply E7AT v4 code cave, 8 hook branches, and .text boot copy ceiling.
    img.put(CAVE_EG_OFF, cave_bytes, 'af-telemetry: E7AT v4 code cave', expect_zero=True)
    for name, site_va, site_off, orig_bytes, patch_bytes, _ in hook_patches:
        img.put(site_off, patch_bytes, f'af-telemetry-v4: {name} (0x{site_va:08X})', expect=orig_bytes)

    if args.mode == 'full':
        matched_loader = [e for e in img.edits if e['offset'] == LOADER_SITE_OFF and e['end'] == LOADER_SITE_OFF + 8]
        require(len(matched_loader) == 1, 'Expected single NFP loader edit at 0x1024D8C in full mode')
        img.new[LOADER_SITE_OFF:LOADER_SITE_OFF + 8] = loader_words
        matched_loader[0]['new'] = loader_words
        matched_loader[0]['purpose'] = f'shared text copy boundary (+af-telemetry-v4 0x{LOADER_CEIL_VA:08X})'
    else:
        img.put(LOADER_SITE_OFF, loader_words, f'af-telemetry-v4: text copy ceiling 0x{LOADER_CEIL_VA:08X}',
                expect=STOCK_LOADER_BYTES)

    # Apply public version, runtime/trailer identity, and EG CRC16.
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
    for name, _, site_off, _, patch_bytes, _ in hook_patches:
        require(decoded_eg[site_off:site_off + 4] == patch_bytes, f'{name} readback mismatch')
    require(decoded_eg[LOADER_SITE_OFF:LOADER_SITE_OFF + 8] == loader_words, 'Loader readback mismatch')
    for lo, hi, expected_bytes, opt_name in model_windows:
        require(decoded_eg[lo:hi] == expected_bytes, f'Model readback mismatch: {opt_name}')

    telemetry_spans = [
        (CAVE_EG_OFF, CAVE_EG_OFF + len(cave_bytes)),
        (LOADER_SITE_OFF, LOADER_SITE_OFF + 8),
    ] + [(site_off, site_off + 4) for _, _, site_off, _, _, _ in hook_patches]
    model_spans = [(lo, hi) for lo, hi, _, _ in model_windows]
    identity_spans = [
        (0xEB29FC, 0xEB2A08),
        (0x14EAA90, 0x14EAA98),
        (len(eg) - 11, len(eg) - 3),
        (len(eg) - 2, len(eg)),
    ]

    nfp_baseline_verify = None
    if args.mode in ('stock', 'models-only'):
        allowed_spans = telemetry_spans + model_spans + identity_spans
        verify_exact_diff_spans(eg, decoded_eg, allowed_spans, f'{args.mode} vs stock EG', require)
    else:
        nfp_eg, _ = nfp_features.build(eg, args.version, args.tag, selected_nfp_features, 'clang', 'prebuilt')
        nfp_packet, _ = package.replace_eg(nfp_eg, module_name)
        nfp_baseline_verify = nfp_verify.verify_pair(
            raw, nfp_packet, selected_nfp_features,
            expected_version=args.version, expected_tag=args.tag,
        )
        require(nfp_baseline_verify.get('status') == 'PASS', 'Baseline NFP verify_pair did not PASS')
        allowed_spans = telemetry_spans + model_spans + [(len(eg) - 2, len(eg))]
        verify_exact_diff_spans(nfp_eg, decoded_eg, allowed_spans, 'full vs NFP-only EG', require)

    out_name = 'Z_8_' + args.version.replace('.', '') + '.bin'
    out_sha = sha(packet)
    audit_text = '\n'.join(hook_audit_lines) + '\n\n=== Code Cave Disassembly (Capstone Round-Trip Verified) ===' + cave_listing + '\n'

    report = dict(
        status='BUILT_AND_LOCALLY_VERIFIED',
        patch='E7AT_v4_AF_Telemetry_CycleCoherent_ShadowS2_ReadOnly',
        schema_version=4,
        mode=args.mode,
        bird_profile=(args.bird if args.mode != 'stock' else 'stock'),
        nfp_features=selected_nfp_features,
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
            struct_format='<HBB2H6ihHbB2H6B',
            afinfo2_window='AFInfo2[12..59] (0x0C..0x3B)',
            capture_record_window='capture_record + 0x1A34..0x1A63',
            isolated_bss_va=hex(BSS_E7AT_V4),
            isolated_bss_bytes=256,
            shadow_rule_s2=f'Read-only hold 1st static (db==1) near-step in (0, {SHADOW_S2_MAX_NEAR_STEPS}] steps; 0% motor mutation',
            cave_va=hex(CAVE_VA),
            cave_eg_offset=hex(CAVE_EG_OFF),
            cave_bytes=len(cave_bytes),
            cave_instructions=len(cave_bytes) // 4,
            loader_ceiling_va=hex(LOADER_CEIL_VA),
            labels={k: hex(v) for k, v in labels.items()},
            hooks={
                name: dict(va=hex(site_va), eg_offset=hex(site_off), target=hex(target_va))
                for name, site_va, site_off, _, _, target_va in hook_patches
            },
        ),
        models=model_records,
        nfp_baseline_verification=nfp_baseline_verify,
        self_checks=dict(
            capstone_roundtrip_disasm_verified=True,
            cave_zero_precheck_verified=True,
            isolated_bss_zero_xref_verified=True,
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
        mode=args.mode,
        output=str(out_bin),
        output_bytes=len(packet),
        sha256=out_sha,
        output_identity=report['output_identity'],
        cave_bytes=len(cave_bytes),
        models_replaced=len(model_records),
        self_checks=report['self_checks'],
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, ImportError, KeyError) as exc:
        raise SystemExit('ERROR: ' + str(exc))
