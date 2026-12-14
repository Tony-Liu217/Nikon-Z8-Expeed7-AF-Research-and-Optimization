#!/usr/bin/env python3
"""Build Nikon Z8 C 3.11 firmware with zero-risk read-only cycle-coherent AF telemetry,
unpooled 29x17 Grid A per-cell spatial probes, and isolated-memory Shadow-S1 evaluator (E7AT v5).

Injects a strictly read-only 48-byte cycle-coherent snapshot of EXPEED 7 Photo AF-C:
  - Live 1000 Hz lens encoder H, solver reference H0, and full 3-stage stock pipeline
    deltas (T_raw - H0, T_avg - H0, T_drv - H0) + deadband q_scaled/16;
  - Unpooled 29x17 Grid A ([0xA037D9650 + 0xE8/+0xF0]) single-cell step targets & 2-bit
    hardware reliability tiers (0..3) at 4 key spatial cells:
      * C_eye   : true geometric center of live IPU Eye (#1/#2 @ +0x60/+0x74) or Head (+0x24)
                  sub-box using exact firmware strip geometry (including [[+0x88]+0x64]*0x60 shift),
      * C_win   : Nikon's actual MIN-selected winning cell (0xA037D9440),
      * C_above : (c_eye, r_eye - 1) upper brow/crown cell,
      * C_below : (c_eye, r_eye + 1) lower fore-chest cell;
  - Hardware diagnostic flags verifying Track 1 mechanisms in-camera:
      * eye_lt_0xc0       : 1 when +0x8C==0, [[+0x88]+0x140] not in {0,3}, and IPU Eye (#1/#2)
                            height < 0xC0 (192 internal coord units), matching stock 0x40E094E4..FC,
      * eye_strip_overlap : 1 when active sub-box overlaps r_eye's 0x60 active PDAF strip
                            (1/3 vertical duty cycle vs 2/3 inter-strip gap),
      * dilate_gate_active: 1 when +0x8C==0 and [[+0x88]+0x140] in {1,2} (w4=1 +-1 row dilation),
      * pre_smooth_mode   : u8[0xA0382E828] (0..5 Grid B median kernel selector);
  - Read-only counterfactual spatial target T_shadow_s1 (using unpooled C_eye when Birds
    mode + tight Eye/Head sub-box + high-confidence status<=1, else stock T_raw with 3-bit reason).

Safety invariants:
  1. 100% Zero AF Control Mutation: Modifies ZERO Nikon AF thresholds, spatial cells,
     temporal rings, deadbands, gains, motor commands, or NZCV flags. Calls only Nikon's
     verified pure read-only polynomial helper 0x40DB76B0 writing to cave stack [sp+0x80].
  2. Isolated Boot-Zeroed BSS Only: Runtime tap hooks write exclusively to the verified
     zero-xref top-of-.bss window [0xA04B88000..0xA04B881FF] (mapped RW attr=0xC and
     zero-filled at boot via segment descriptor @ 0x401680E0..0x401680F8).
  3. Ping-Pong Coherent Transaction: Tap 3 (@ 0x40E104E0) commits each AF-C solver cycle
     atomically into a 2-slot buffer so shutter snapshots never tear fields across ticks.

Does not modify any existing NikonFirmwarePatch, e7af, E7AT v3, or E7AT v4 builder files.
"""
from __future__ import annotations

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

# Isolated RW boot-zeroed .bss window for E7AT v5 [0xA04B88000..0xA04B881FF] (512 B):
BSS_E7AT_V5 = 0x0000000A04B88000

# Staging & control header [0x00..0x7F]:
V5_OFF_SOLVER_SEQ = 0x00        # u16: +1 per Tap 3 solver commit (wraps 0xFFFF -> 1)
V5_OFF_COMMITTED_SLOT = 0x02    # u8 : 0 or 1 ping-pong index
V5_OFF_HAS_COMMITTED = 0x03     # u8 : 1 once >=1 solver commit occurred
V5_OFF_DEDUP_CNT = 0x04         # u8 : wrapping count of 0x40DEDFC0 dedup hits
V5_OFF_DEDUP_LAST = 0x05        # u8 : 1 if last 0x40DEDC00 call hit dedup, else 0
V5_OFF_STG_TAP0_VALID = 0x06    # u8 : 1 when Tap 0 staged Grid A probes this cycle
V5_OFF_STG_TAP1_VALID = 0x07    # u8 : 1 when Tap 1 ran this cycle
V5_OFF_STG_Q_VALID = 0x08       # u8 : 1 when Tap 2 ran this cycle
V5_OFF_STG_WIN_CAP = 0x09       # u8 : w21 & 0x7F captured at Tap 1
V5_OFF_STG_JUMP_BYPASS = 0x0A   # u8 : u8[U+0x1920] & 1 captured at Tap 1
V5_OFF_STG_STATE_IDX = 0x0B     # u8 : x27 & 1 captured at Tap 1
V5_OFF_STG_T_RAW = 0x0C         # i32: [U+0x08] captured at Tap 1
V5_OFF_STG_Q_SCALED = 0x10      # i32: signed q*1000 captured at Tap 2

# Tap 0 transient conversion context & staged cell outputs [0x18..0x7F]:
V5_OFF_TMP_HCAP = 0x18          # i32: H_cap = i32[pkt + 0x0C]
V5_OFF_TMP_LEAD_Q8 = 0x1C       # i32: optical focus-shift / velocity Q8 steps
V5_OFF_TMP_CH_BIAS_FB = 0x20    # i32: fallback ch_best_focus w25 = i32[pkt + 0x08] (0 if 0x7FFFFFFF)
V5_OFF_TMP_LENS_DESC = 0x28     # u64: lens optical polynomial descriptor ptr (x21)
V5_OFF_TMP_GRIDA_DEF = 0x30     # u64: unpooled Grid A i32[493] ptr ([0xA037D9650+0xE8])
V5_OFF_TMP_GRIDA_ST = 0x38      # u64: unpooled Grid A u16[493] ptr ([0xA037D9650+0xF0])

V5_OFF_STG_T_CELL_EYE = 0x40    # i32: 1-step target from unpooled Grid A @ C_eye
V5_OFF_STG_T_CELL_WIN = 0x44    # i32: 1-step target from unpooled Grid A @ C_win (D9440)
V5_OFF_STG_T_CELL_ABOVE = 0x48  # i32: 1-step target from unpooled Grid A @ (c_eye, r_eye-1)
V5_OFF_STG_T_CELL_BELOW = 0x4C  # i32: 1-step target from unpooled Grid A @ (c_eye, r_eye+1)
V5_OFF_STG_T_SHADOW_S1 = 0x50   # i32: 1-step Shadow-S1 spatial target
V5_OFF_STG_CONF_GATE = 0x54     # u16: packed 4-cell status + strip_ov + lt_0xc0 + src + s1_reason + dilate
V5_OFF_STG_EYE_COL = 0x56       # u8 : geometric eye_col (0..28, 31 invalid)
V5_OFF_STG_EYE_ROW = 0x57       # u8 : geometric eye_row (0..16, 31 invalid)
V5_OFF_STG_PRE_MODE = 0x58      # u8 : u8[0xA0382E828] & 7 (Grid B pre-smooth mode 0..5)
V5_OFF_STG_T0_TRAW = 0x5C       # i32: [U+0x08] staged by Tap 0 (used in open-loop MF when Tap 1 skipped)
V5_OFF_TMP_GRIDA_CH = 0x60      # u64: [0xA037D9650+0xF8] u16[493] Grid A Bank-0 channel index (0x40E09DB0)
V5_OFF_TMP_EYE_COL_A = 0x68     # u8 : fine Grid A c_A_eye (0..28, 31 invalid)
V5_OFF_TMP_IS_FINE2X = 0x69     # u8 : 1 when col_pitch != col_w & offset_1160 <= 14 (0x40E06C2C / 0x40E09D64)
V5_OFF_TMP_OFF1160 = 0x6A       # u16: u16[x_opt - 0x28] horizontal Grid B offset of 2x fine Grid A window
V5_OFF_TMP_P90 = 0x78           # u64: [0xA037D9650+0x90] (+0x00 bank-0 ch_tbl, stride 0x3BC)

# Atomic Ping-Pong Committed Slots [0x80..0xFF] (2 slots x 0x40 bytes):
V5_SLOT0_OFF = 0x80
V5_SLOT_STRIDE = 0x40
SLOT_SOLVER_SEQ = 0x00          # u16
SLOT_F_Q8_DIV16 = 0x02          # u8  (clamp(u16[P30+2] >> 4, 0..255))
SLOT_F_LT_2D4 = 0x03            # u8  (1 if 0 < u16[P30+2] < 0x2D4 else 0)
SLOT_H0 = 0x04                  # i32
SLOT_D_TRAW = 0x08              # i16 (0x7FFF invalid)
SLOT_D_TAVG = 0x0A              # i16 (0x7FFF invalid)
SLOT_D_TDRV = 0x0C              # i16 (0x7FFF invalid)
SLOT_Q_DIV16 = 0x0E             # i16
SLOT_D_CELL_EYE = 0x10          # i16 (0x7FFF invalid)
SLOT_D_CELL_WIN = 0x12          # i16 (0x7FFF invalid)
SLOT_D_CELL_ABOVE = 0x14        # i16 (0x7FFF invalid)
SLOT_D_CELL_BELOW = 0x16        # i16 (0x7FFF invalid)
SLOT_SHADOW_S1_DELTA = 0x18     # i16 (0x7FFF invalid)
SLOT_CONF_GATE = 0x1A           # u16
SLOT_GRID_EYE_INFO = 0x1C       # u16 (eye_col[4:0]|eye_row[9:5]|pre_mode[12:10]|f_lt_2d4[13]|dedup_m4[15:14])
SLOT_GRID_WIN_ACT = 0x1E        # u16 (win_col[4:0]|win_row[9:5]|sp_sel[12:10]|cand_path[15:13])
SLOT_GRID_SEED_FLG = 0x20       # u16 (seed_col[4:0]|seed_row[9:5]|post_mode[13:10]|bird_latch[14]|state_idx[15])
SLOT_WIN_CAP_BYTE = 0x22        # u8  (win_cap[6:0] | jump_bypass[7])
SLOT_DB_SUB = 0x23              # u8
SLOT_DRV_DEC = 0x24             # u8
SLOT_STATE_IDX_TMP = 0x25       # u8

# Six read-only AF solver / spatial / dedup tap hook sites in Z8 C 3.11 MAIN
# (single-insn BL hooks with displaced-insn replay & full NZCV/register restore):
TAP0_VA = 0x40E15FBC                            # Candidate A spatial conversion exit in 0x40E15E58
TAP0_OFF = TAP0_VA - EG_BASE_VA                 # mov w0, #1
TAP0_ORIG = 0x320003E0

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

# Three battle-tested shutter capture & AFInfo2 hook sites (identical to E7AT v3/v4):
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

# Pure read-only firmware helpers:
FW_GET_LENS_DMA_PKT_VA = 0x4117A320             # Returns latest 42-byte packet ptr in 1kHz lens DMA ring
FW_CONV_DEFOCUS_Q8_VA = 0x40DB76B0              # Pure read-only optical defocus -> Q8 steps (writes *x2 only)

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
BSS_ENG1_LENS_POS = 0x0000000A037D1F20          # i32 solver cached lens encoder in 1-step units (H0)

# Verified Track 1 upstream 29x17 spatial globals:
BSS_SPATIAL_CTX = 0x0000000A037D9650            # Spatial workspace (+0x40..4F geom, +0x88 opt, +0xA0 IPU, +0xE8/+0xF0 Grid A)
BSS_PRE_SMOOTH_MODE = 0x0000000A0382E828        # u8 Grid B pre-pooling median kernel mode (0..5)
BSS_U_CAND_A_BASE = 0x0000000A037DBF50          # Candidate A temporal ring base U (state_idx == 0)
BSS_GRID_ACTUAL_WIN = 0x0000000A037D9440        # u16[+0]=win_col, u16[+2]=win_row (actual winning cell!)
BSS_GRID_AREA_SEED = 0x0000000A037D9454         # u16[+0]=seed_col, u16[+2]=seed_row (area seed / fallback scan cell)
BSS_SPATIAL_BRANCH = 0x0000000A037D9458         # u8 spatial selection branch (0..6, 0xFF none)
BSS_BIRD_NEIGHBOR_LATCH = 0x0000000A037D9638    # u8 Birds (sd==5) 3-col horizontal latch active (0/1)
BSS_CAND_PATH = 0x0000000A037DBC00              # u8 candidate path (1..3=Cand A, 4=Cand B fallback)
BSS_POST_FILTER_MODE = 0x0000000A037DBEC4       # u8 post-temporal filter branch (0..10)
BSS_CAND_B_PKT = 0x0000000A038FBE60             # Candidate B fallback 0x54B spatial packet (excluded from Tap 0)

SHADOW_S1_MAX_HEAD_W = 0x160                    # 352 internal coord units: tight head box cap when no eye

E7AT_MAGIC = 0x4537
E7AT_VER_CAPTURE = 0x05
E7AT_VER_FALLBACK = 0x85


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

    def ldr_w_sp(self, rt: int, off: int = 0):
        if off % 4 != 0:
            raise ValueError(f'ldr_w_sp offset {off} not multiple of 4')
        self.emit(0xB9400000 | (self._uimm(off // 4, 12) << 10) | (31 << 5) | rt, 'ldr', f'w{rt}, [sp')

    def str_w_sp(self, rt: int, off: int = 0):
        if off % 4 != 0:
            raise ValueError(f'str_w_sp offset {off} not multiple of 4')
        self.emit(0xB9000000 | (self._uimm(off // 4, 12) << 10) | (31 << 5) | rt, 'str', f'w{rt}, [sp')

    def mrs_nzcv(self, rt: int):
        self.emit(0xD53B4200 | rt, 'mrs', 'nzcv')

    def msr_nzcv(self, rt: int):
        self.emit(0xD51B4200 | rt, 'msr', 'nzcv')

    def emit_save_context(self):
        """Allocate 144-byte (0x90, 16B-aligned) frame saving x0..x3, x8..x17, NZCV, x30 (+16B scratch @ +0x80)."""
        self.sub_sp(0x90)
        self.stp_sp(0, 1, 0x00)
        self.stp_sp(2, 3, 0x10)
        self.stp_sp(8, 9, 0x20)
        self.stp_sp(10, 11, 0x30)
        self.stp_sp(12, 13, 0x40)
        self.stp_sp(14, 15, 0x50)
        self.stp_sp(16, 17, 0x60)
        self.mrs_nzcv(16)
        self.stp_sp(16, 30, 0x70)

    def emit_restore_context(self):
        """Restore NZCV, x30, x0..x3, x8..x17 and release 144-byte frame."""
        self.ldp_sp(16, 30, 0x70)
        self.msr_nzcv(16)
        self.ldp_sp(16, 17, 0x60)
        self.ldp_sp(14, 15, 0x50)
        self.ldp_sp(12, 13, 0x40)
        self.ldp_sp(10, 11, 0x30)
        self.ldp_sp(8, 9, 0x20)
        self.ldp_sp(2, 3, 0x10)
        self.ldp_sp(0, 1, 0x00)
        self.add_sp(0x90)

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

    def sub_wi(self, rd: int, rn: int, imm12: int):
        self.emit(0x51000000 | (self._uimm(imm12, 12) << 10) | (rn << 5) | rd, 'sub', f'w{rd}, w{rn}')

    def add_xi(self, rd: int, rn: int, imm12: int):
        self.emit(0x91000000 | (self._uimm(imm12, 12) << 10) | (rn << 5) | rd, 'add', f'x{rd}, x{rn}')

    def add_xi_sp(self, rd: int, imm12: int):
        self.emit(0x91000000 | (self._uimm(imm12, 12) << 10) | (31 << 5) | rd, 'add', f'x{rd}, sp')

    def sub_xi(self, rd: int, rn: int, imm12: int):
        self.emit(0xD1000000 | (self._uimm(imm12, 12) << 10) | (rn << 5) | rd, 'sub', f'x{rd}, x{rn}')

    def add_x(self, rd: int, rn: int, rm: int):
        self.emit(0x8B000000 | (rm << 16) | (rn << 5) | rd, 'add', f'x{rd}, x{rn}, x{rm}')

    def add_w(self, rd: int, rn: int, rm: int):
        self.emit(0x0B000000 | (rm << 16) | (rn << 5) | rd, 'add', f'w{rd}, w{rn}, w{rm}')

    def sub_w(self, rd: int, rn: int, rm: int):
        self.emit(0x4B000000 | (rm << 16) | (rn << 5) | rd, 'sub', f'w{rd}, w{rn}, w{rm}')

    def mul_w(self, rd: int, rn: int, rm: int):
        self.emit(0x1B007C00 | (rm << 16) | (rn << 5) | rd, 'mul', f'w{rd}, w{rn}, w{rm}')

    def sdiv_w(self, rd: int, rn: int, rm: int):
        self.emit(0x1AC00C00 | (rm << 16) | (rn << 5) | rd, 'sdiv', f'w{rd}, w{rn}, w{rm}')

    def smull(self, rd: int, rn: int, rm: int):
        self.emit(0x9B207C00 | (rm << 16) | (rn << 5) | rd, 'smull', f'x{rd}, w{rn}, w{rm}')

    def umaddl(self, rd: int, rn: int, rm: int, ra: int):
        self.emit(0x9BA00000 | (rm << 16) | (ra << 10) | (rn << 5) | rd, 'umaddl', f'x{rd}, w{rn}, w{rm}, x{ra}')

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

    def cset_w(self, rd: int, cond: str):
        inv_map = {'eq': 1, 'ne': 0, 'hs': 3, 'lo': 2, 'hi': 9, 'ls': 8, 'ge': 11, 'lt': 10, 'gt': 13, 'le': 12}
        code = inv_map[cond]
        self.emit(0x1A9F07E0 | (code << 12) | rd, 'cset', f'w{rd}, {cond}')

    def and_w_imm1(self, rd: int, rn: int):
        self.emit(0x12000000 | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, #1')

    def and_w(self, rd: int, rn: int, rm: int):
        self.emit(0x0A000000 | (rm << 16) | (rn << 5) | rd, 'and', f'w{rd}, w{rn}, w{rm}')

    def dmb_ish(self):
        self.emit(0xD5033BBF, 'dmb', 'ish')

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
        self.emit(0x53007C00 | (self._uimm(shift, 5) << 16) | (rn << 5) | rd, 'lsr', f'w{rd}, w{rn}, #')

    def lsr_xi(self, rd: int, rn: int, shift: int):
        self.emit(0xD340FC00 | (self._uimm(shift, 6) << 16) | (rn << 5) | rd, 'lsr', f'x{rd}, x{rn}, #')

    def asr_wi(self, rd: int, rn: int, shift: int):
        self.emit(0x13007C00 | (self._uimm(shift, 5) << 16) | (rn << 5) | rd, 'asr', f'w{rd}, w{rn}, #')

    def asr_xi(self, rd: int, rn: int, shift: int):
        self.emit(0x9340FC00 | (self._uimm(shift, 6) << 16) | (rn << 5) | rd, 'asr', f'x{rd}, x{rn}, #')

    def lsl_wi(self, rd: int, rn: int, shift: int):
        if not (1 <= shift <= 31):
            raise ValueError(f'Invalid lsl shift: {shift}')
        immr = (32 - shift) & 31
        imms = 31 - shift
        self.emit(0x53000000 | (immr << 16) | (imms << 10) | (rn << 5) | rd, 'lsl', f'w{rd}, w{rn}, #')

    def bfi_w(self, rd: int, rn: int, lsb: int, width: int):
        if not (0 <= lsb <= 31 and 1 <= width <= 32 - lsb):
            raise ValueError(f'Invalid bfi lsb={lsb}, width={width}')
        immr = (32 - lsb) & 31
        imms = width - 1
        mnem = 'bfxil' if lsb == 0 else 'bfi'
        self.emit(0x33000000 | (immr << 16) | (imms << 10) | (rn << 5) | rd, mnem, f'w{rd}, w{rn}, ')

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

    def ldrsh_w(self, rt: int, rn: int, off: int = 0):
        if off % 2 != 0:
            raise ValueError(f'ldrsh_w offset {off:#x} not 2-byte aligned')
        self.emit(0x79C00000 | (self._uimm(off // 2, 12) << 10) | (rn << 5) | rt, 'ldrsh', f'w{rt}, [x{rn}')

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

    def str_x(self, rt: int, rn: int, off: int = 0):
        if off % 8 != 0:
            raise ValueError(f'str_x offset {off:#x} not 8-byte aligned')
        self.emit(0xF9000000 | (self._uimm(off // 8, 12) << 10) | (rn << 5) | rt, 'str', f'x{rt}, [x{rn}')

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


def build_telemetry_v5_cave(md) -> tuple:
    """Assemble E7AT v5 read-only Grid A probes, Shadow-S1 evaluator, Tap 0..4, snapshotter, and shutter hooks."""
    asm = CheckedAsm(CAVE_VA)

    # =========================================================================
    # Helper 1: eval_grid_a_cell(w0 = col, w1 = row)
    #   Reads unpooled Grid A ([0xA037D9650 + 0xE8/+0xF0]) via staged pointers in
    #   BSS_E7AT_V5, and converts valid raw_defocus (!= 0x7FFFFFFF and status <= 2)
    #   to 1-step target position using Nikon's pure read-only 0x40DB76B0.
    #   Returns:
    #     w0 = 1-step target position (or 0x7FFFFFFF if OOB / invalid / status==3)
    #     w1 = 2-bit status tier (0..3; 3 when OOB or null pointer)
    #   Clobbers only x0..x2, x8..x13 (preserves x3, x14..x17, x19..x29!).
    # =========================================================================
    asm.label('eval_grid_a_cell')
    asm.sub_sp(0x20)
    asm.str_x_sp(30, 0x00)

    asm.cmp_wi(0, 28)
    asm.b_cond('hi', 'egac_oob')
    asm.cmp_wi(1, 16)
    asm.b_cond('hi', 'egac_oob')

    asm.mov_x64(13, BSS_E7AT_V5)
    asm.ldr_x(8, 13, V5_OFF_TMP_GRIDA_DEF)
    asm.cbz_x(8, 'egac_oob')
    asm.ldr_x(9, 13, V5_OFF_TMP_GRIDA_ST)
    asm.cbz_x(9, 'egac_oob')

    # idx = row * 29 + col
    asm.mov_w(10, 29)
    asm.mul_w(10, 1, 10)
    asm.add_w(10, 10, 0)                    # w10 = idx (0..492)

    # st = min(u16[grid_a_st + idx * 2], 3)
    asm.lsl_wi(11, 10, 1)
    asm.add_x(9, 9, 11)
    asm.ldrh(11, 9, 0)
    asm.mov_w(12, 3)
    asm.cmp_wi(11, 3)
    asm.csel_w(11, 11, 12, 'ls')            # w11 = status (0..3)

    # raw = i32[grid_a_def + idx * 4]
    asm.lsl_wi(12, 10, 2)
    asm.add_x(8, 8, 12)
    asm.ldr_w(9, 8, 0)                      # w9 = raw_defocus

    asm.cmp_wi(11, 3)
    asm.b_cond('eq', 'egac_inv_keep_st')
    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)               # w12 = 0x7FFFFFFF
    asm.cmp_w(9, 12)
    asm.b_cond('eq', 'egac_inv_keep_st')

    asm.ldr_x(0, 13, V5_OFF_TMP_LENS_DESC)
    asm.cbz_x(0, 'egac_inv_keep_st')

    # Save status w11 across bl 0x40DB76B0 (which clobbers x0..x2, x8..x12)
    asm.str_w_sp(11, 0x0C)
    asm.mov_w_zero(8)
    asm.str_w_sp(8, 0x10)                   # zero-init out_q8 = 0 before call

    # Exact per-cell channel calibration matching 0x40E1ED20 -> 0x40E09DB0 -> 0x40E04840 -> 0x40E15F64:
    #   GridA[idx_A] = hw_defocus + ch_best_focus(ch_idx_A) + [x_opt+0x70], where ch_idx_A = u16[[+0xF8]+idx_A*2] (Bank 0)
    #   0x40E15F64 input to /1000 = GridA[idx_A] - ch_best_focus(ch_idx_A)
    asm.ldr_w(8, 13, V5_OFF_TMP_CH_BIAS_FB) # default fallback w25 = i32[pkt + 0x08]
    asm.ldr_x(1, 13, V5_OFF_TMP_P90)
    asm.cbz_x(1, 'egac_have_bias')
    asm.ldr_x(1, 1, 0x00)                   # Bank 0 channel table ([p90 + 0x00], 0x40E04840)
    asm.cbz_x(1, 'egac_have_bias')
    asm.ldr_x(2, 13, V5_OFF_TMP_GRIDA_CH)   # Unpooled Grid A ch_idx u16[493] ([+0xF8], 0x40E09DB0)
    asm.cbz_x(2, 'egac_have_bias')
    asm.mov_w(12, 493)                      # Bank 0 physical capacity = 493 (0x40E1EC7C)
    asm.ldrh(11, 1, 0)                      # w11 = live active channel count u16[ch_tbl + 0x00]
    asm.cmp_w(11, 12)
    asm.csel_w(12, 11, 12, 'lo')            # w12 = min(u16[ch_tbl + 0x00], 493)
    asm.lsl_wi(11, 10, 1)
    asm.add_x(2, 2, 11)
    asm.ldrh(11, 2, 0)                      # w11 = ch_idx_A (0xFFFF invalid)
    asm.cmp_w(11, 12)
    asm.b_cond('hs', 'egac_have_bias')      # ch_idx_A >= min(live_cnt, 493) -> safe fallback to w25
    asm.mov_w(12, 0x3BC)
    asm.umaddl(1, 11, 12, 1)
    asm.ldr_w(8, 1, 0x50)                   # i32[ch_tbl + ch_idx_A*0x3BC + 4 + 0x4C] = ch_best_focus!

    asm.label('egac_have_bias')
    asm.sub_w(8, 9, 8)                      # w8 = raw_defocus - ch_best_focus
    asm.mov_w(10, 0x4DD3)
    asm.movk_w(10, 0x1062, 1)               # 0x10624DD3
    asm.smull(8, 8, 10)
    asm.lsr_xi(9, 8, 63)
    asm.asr_xi(8, 8, 38)
    asm.add_w(1, 8, 9)                      # w1 = d_ku
    asm.add_xi_sp(2, 0x10)                  # x2 = &out_q8 on cave stack
    asm.bl(FW_CONV_DEFOCUS_Q8_VA)           # pure read-only helper -> writes i32[sp+0x10]

    asm.mov_x64(13, BSS_E7AT_V5)
    asm.ldr_w_sp(8, 0x10)                   # w8 = steps_q8
    asm.ldr_w(9, 13, V5_OFF_TMP_LEAD_Q8)
    asm.add_w(8, 8, 9)                      # w8 = steps_q8 + lead_q8
    asm.add_wi(10, 8, 0xFF)
    asm.cmp_wi(8, 0)
    asm.csel_w(8, 10, 8, 'lt')
    asm.asr_wi(8, 8, 8)                     # trunc_zero((steps_q8 + lead_q8) / 256)
    asm.ldr_w(9, 13, V5_OFF_TMP_HCAP)
    asm.sub_w(0, 9, 8)                      # w0 = T_cell = H_cap - steps
    asm.ldr_w_sp(1, 0x0C)                   # w1 = preserved 2-bit status
    asm.b('egac_ret')

    asm.label('egac_oob')
    asm.mov_w(11, 3)
    asm.label('egac_inv_keep_st')
    asm.mov_w(0, 0xFFFF)
    asm.movk_w(0, 0x7FFF, 1)               # w0 = 0x7FFFFFFF
    asm.mov_wr(1, 11)

    asm.label('egac_ret')
    asm.ldr_x_sp(30, 0x00)
    asm.add_sp(0x20)
    asm.ret()

    # =========================================================================
    # Helper 2: clamp_delta_i16(w0 = target_i32, w1 = h0_i32) -> w0 = i16 delta
    #   Returns 0x7FFF if target_i32 == 0x7FFFFFFF, else clamps (target - h0)
    #   to [-32768, 32766] so 0x7FFF is strictly reserved as invalid sentinel.
    #   Clobbers only w0, w2, w3.
    # =========================================================================
    asm.label('clamp_delta_i16')
    asm.mov_w(2, 0xFFFF)
    asm.movk_w(2, 0x7FFF, 1)                # 0x7FFFFFFF
    asm.cmp_w(0, 2)
    asm.b_cond('ne', 'cd16_valid')
    asm.mov_w(0, 0x7FFF)
    asm.ret()
    asm.label('cd16_valid')
    asm.sub_w(0, 0, 1)
    asm.mov_w(3, 0x7FFE)                    # +32766 max valid positive delta
    asm.cmp_w(0, 3)
    asm.csel_w(0, 3, 0, 'gt')
    asm.movn_w(3, 0x7FFF)                   # -32768 min valid negative delta
    asm.cmp_w(0, 3)
    asm.csel_w(0, 3, 0, 'lt')
    asm.ret()

    # =========================================================================
    # TAP 0: 0x40E15FBC (BL tap0_spatial_cells)
    # Displaced: mov w0, #1 (at epilogue of 0x40E15E58 right after stp w8,w8,[x10,#4])
    # Live callee-saved regs in 0x40E15E58 (NEVER modified):
    #   x19 = spatial pkt (+0x0C = H_cap)
    #   x21 = lens_desc ptr for 0x40DB76B0
    #   x24 = 0xA037DF350 (+0x10 -> p10 with +0x70 zero_bias; +0x50 -> U)
    #   [caller_sp + 0x0C] == [sp + 0x9C] after emit_save_context() = lead_q8
    # =========================================================================
    asm.label('tap0_spatial_cells')
    asm.emit_save_context()

    asm.cbz_x(24, 'tap0_done')
    asm.cbz_x(19, 'tap0_done')
    asm.ldr_x(8, 24, 0x50)                  # x8 = U
    asm.mov_x64(9, BSS_U_CAND_A_BASE)
    asm.cmp_x(8, 9)                         # Only stage on state_idx == 0 (U == 0xA037DBF50)
    asm.b_cond('ne', 'tap0_done')
    asm.mov_x64(9, BSS_CAND_B_PKT)
    asm.cmp_x(19, 9)                        # Exclude Candidate B fallback (0x40E112F4 -> 0xA038FBE60)!
    asm.b_cond('eq', 'tap0_done')

    asm.mov_x64(14, BSS_E7AT_V5)            # x14 = BSS_E7AT_V5 (preserved across eval_grid_a_cell!)
    asm.mov_x64(15, BSS_SPATIAL_CTX)        # x15 = 0xA037D9650 (preserved across eval_grid_a_cell!)

    # Stage H_cap, lead_q8, fallback ch_bias w25 = i32[x19+0x08], lens_desc, and Grid A/B pointers
    asm.ldr_w(9, 19, 0x0C)
    asm.str_w(9, 14, V5_OFF_TMP_HCAP)
    asm.ldr_w_sp(9, 0x9C)                   # [caller_sp + 0x0C] = lead_q8
    asm.str_w(9, 14, V5_OFF_TMP_LEAD_Q8)

    asm.ldr_w(9, 19, 0x08)                  # w25 = winning ch_best_focus (or 0x7FFFFFFF when invalid)
    asm.mov_w(10, 0xFFFF)
    asm.movk_w(10, 0x7FFF, 1)
    asm.cmp_w(9, 10)
    asm.csel_w(9, 31, 9, 'eq')              # 0 if 0x7FFFFFFF else w25
    asm.str_w(9, 14, V5_OFF_TMP_CH_BIAS_FB)
    asm.str_x(21, 14, V5_OFF_TMP_LENS_DESC)

    asm.ldr_x(9, 15, 0x90)
    asm.str_x(9, 14, V5_OFF_TMP_P90)
    asm.ldr_x(9, 15, 0xE8)                  # unpooled Grid A i32[493]
    asm.str_x(9, 14, V5_OFF_TMP_GRIDA_DEF)
    asm.ldr_x(9, 15, 0xF0)                  # unpooled Grid A u16[493]
    asm.str_x(9, 14, V5_OFF_TMP_GRIDA_ST)
    asm.ldr_x(9, 15, 0xF8)                  # unpooled Grid A ch_idx u16[493] (0x40E09DB0)
    asm.str_x(9, 14, V5_OFF_TMP_GRIDA_CH)
    asm.mov_w_zero(9)
    asm.strb(9, 14, V5_OFF_TMP_IS_FINE2X)
    asm.strh(9, 14, V5_OFF_TMP_OFF1160)

    # Stage pre_smooth_mode = u8[0xA0382E828] & 7
    asm.mov_x64(9, BSS_PRE_SMOOTH_MODE)
    asm.ldrb(9, 9, 0)
    asm.and_w_imm7(9, 9)
    asm.strb(9, 14, V5_OFF_STG_PRE_MODE)

    # Read x_opt = [0xA037D9650 + 0x88] -> row_shift_64, dilate_140, subject_detect (+0x148), & offset_1160 (-0x28)
    # Keep packed bit accumulator in w16 (preserved across eval_grid_a_cell!):
    #   w16 will collect: bit8=strip_ov, bit9=eye_lt_0xc0, bits[11:10]=subbox_src, bit15=dilate_gate
    asm.mov_w_zero(16)
    asm.mov_w_zero(17)                      # w17 = subject_detect (5 == Birds)
    asm.mov_w_zero(3)                       # w3  = selected box width w_box (preserved across eval_grid_a_cell!)
    asm.mov_w_zero(11)                      # w11 = row_shift_64
    asm.mov_w_zero(12)                      # w12 = dilate_in_1_2 (0/1)

    asm.ldr_x(10, 15, 0x88)
    asm.cbz_x(10, 'tap0_after_opt')
    asm.ldr_w(8, 15, 0x40)                  # col_pitch
    asm.cmp_wi(8, 0)
    asm.b_cond('le', 'tap0_no_fine2x')
    asm.ldr_w(9, 15, 0x44)                  # col_w
    asm.cmp_w(8, 9)
    asm.b_cond('eq', 'tap0_no_fine2x')      # col_pitch == col_w -> 1:1 mode (0x40E06C2C / 0x40E05AB4)
    asm.sub_xi(8, 10, 0x28)                 # x_opt - 0x28 == [x1+0x10] + 0x1160 (0x40E03BB8 & 0x40E09D64)
    asm.ldrh(8, 8, 0)
    asm.cmp_wi(8, 14)
    asm.b_cond('hi', 'tap0_no_fine2x')
    asm.strh(8, 14, V5_OFF_TMP_OFF1160)
    asm.mov_w(8, 1)
    asm.strb(8, 14, V5_OFF_TMP_IS_FINE2X)
    asm.label('tap0_no_fine2x')
    asm.ldr_w(17, 10, 0x148)                # u32[[0xA037D9650+0x88]+0x148] = subject_detect (verified @ 0x40E060AC!)
    asm.ldr_w(11, 10, 0x64)                 # row_shift_64
    asm.ldr_w(9, 10, 0x140)                 # dilate / eye-height gate mode
    asm.sub_wi(8, 9, 1)
    asm.cmp_wi(8, 2)
    asm.cset_w(12, 'lo')                    # w12 bit0 = 1 iff [[+0x88]+0x140] in {1, 2}
    asm.cbz_w(9, 'tap0_after_opt')
    asm.cmp_wi(9, 3)
    asm.b_cond('eq', 'tap0_after_opt')
    asm.mov_w(8, 1)
    asm.bfi_w(12, 8, 1, 1)                  # w12 bit1 = 1 iff [[+0x88]+0x140] not in {0, 3}
    asm.label('tap0_after_opt')

    # Default eye_col = 31, eye_col_A = 31, eye_row = 31
    asm.mov_w(9, 31)
    asm.strb(9, 14, V5_OFF_STG_EYE_COL)
    asm.strb(9, 14, V5_OFF_TMP_EYE_COL_A)
    asm.strb(9, 14, V5_OFF_STG_EYE_ROW)

    # Guard col_pitch > 0 before inspecting IPU sub-boxes so ipu_subbox_src implies valid geometry
    asm.ldr_w(8, 15, 0x40)                  # w8 = col_pitch
    asm.cmp_wi(8, 0)
    asm.b_cond('le', 'tap0_eval_cells')

    # Inspect live IPU subject-box descriptor x10 = [0xA037D9650 + 0xA0]
    # Note: both u8[x_ipu+0x08]==0 (fresh detection -> 0x40E09874 -> 0x40E09218) and !=0 are active!
    asm.ldr_x(10, 15, 0xA0)
    asm.cbz_x(10, 'tap0_eval_cells')

    # Match stock 0x40E09270: u16[x_ipu + 0x8C] != 0 selects Whole (+0x88, w4=0) directly!
    asm.ldrh(9, 10, 0x8C)
    asm.cbnz_w(9, 'tap0_try_whole')
    asm.bfi_w(16, 12, 15, 1)                # bit 15 = dilate_gate_active (+0x8C==0 && [+0x140] in {1,2})

    # Priority when +0x8C == 0 matching 0x40E0947C..0x40E09870 IPU hierarchy:
    #   1) Eye #1 (x_ipu + 0x60) if eye_idx == 1 and w>0, h>0 -> src=1, check stock #0xC0 gate
    #   2) Eye #2 (x_ipu + 0x74) if eye_idx == 2 and w>0, h>0 -> src=1, check stock #0xC0 gate
    #   3) Head   (x_ipu + 0x24) if w>0, h>0                  -> src=2
    #   4) Body   (x_ipu + 0x38) if w>0, h>0                  -> src=3
    asm.ldr_w(9, 10, 0x14)                  # eye_idx
    asm.cmp_wi(9, 1)
    asm.b_cond('ne', 'tap0_try_eye2')
    asm.ldrsh_w(3, 10, 0x64)                # w_eye1
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_try_head')
    asm.ldrsh_w(13, 10, 0x66)               # h_eye1
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_try_head')
    asm.add_xi(10, 10, 0x60)
    asm.mov_w(9, 1)                         # src = 1 (EYE)
    asm.cmp_wi(13, 0xC0)
    asm.cset_w(8, 'lt')
    asm.lsr_wi(2, 12, 1)
    asm.and_w(8, 8, 2)                      # +0x8C==0 && [+0x140] not in {0,3} && h_eye < 0xC0
    asm.bfi_w(16, 8, 9, 1)                  # bit 9 = eye_lt_0xc0
    asm.b('tap0_have_box')

    asm.label('tap0_try_eye2')
    asm.cmp_wi(9, 2)
    asm.b_cond('ne', 'tap0_try_head')
    asm.ldrsh_w(3, 10, 0x78)                # w_eye2
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_try_head')
    asm.ldrsh_w(13, 10, 0x7A)               # h_eye2
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_try_head')
    asm.add_xi(10, 10, 0x74)
    asm.mov_w(9, 1)                         # src = 1 (EYE)
    asm.cmp_wi(13, 0xC0)
    asm.cset_w(8, 'lt')
    asm.lsr_wi(2, 12, 1)
    asm.and_w(8, 8, 2)                      # +0x8C==0 && [+0x140] not in {0,3} && h_eye < 0xC0
    asm.bfi_w(16, 8, 9, 1)                  # bit 9 = eye_lt_0xc0
    asm.b('tap0_have_box')

    asm.label('tap0_try_head')
    asm.ldrsh_w(3, 10, 0x28)                # w_head
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_try_body')
    asm.ldrsh_w(13, 10, 0x2A)               # h_head
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_try_body')
    asm.add_xi(10, 10, 0x24)
    asm.mov_w(9, 2)                         # src = 2 (HEAD)
    asm.b('tap0_have_box')

    asm.label('tap0_try_whole')
    asm.ldrsh_w(3, 10, 0x8C)                # w_whole
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_eval_cells')
    asm.ldrsh_w(13, 10, 0x8E)               # h_whole
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_eval_cells')
    asm.add_xi(10, 10, 0x88)
    asm.mov_w(9, 3)                         # src = 3 (WHOLE/BODY)
    asm.b('tap0_have_box')

    asm.label('tap0_try_body')
    asm.ldrsh_w(3, 10, 0x3C)                # w_body
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_eval_cells')
    asm.ldrsh_w(13, 10, 0x3E)               # h_body
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_eval_cells')
    asm.add_xi(10, 10, 0x38)
    asm.mov_w(9, 3)                         # src = 3 (WHOLE/BODY)

    asm.label('tap0_have_box')
    asm.bfi_w(16, 9, 10, 2)                 # bits [11:10] = ipu_subbox_src (1..3)
    asm.ldrsh_w(0, 10, 0x00)                # w0 = cx (signed i16, matching 0x40E05AB8 / 0x40E0A33C)
    asm.ldrsh_w(1, 10, 0x02)                # w1 = cy (signed i16, matching 0x40E05E70 / 0x40E0A350)
    # w3 = w_box, w13 = h_box, w11 = row_shift_64

    # Map cx -> c_A_eye (0..28) in Grid A coordinates (col_pitch > 0 already verified above):
    #   dx = cx - x0 - (col_w >> 1) + (col_pitch >> 1); c_A_eye = clamp(dx / col_pitch, 0, 28)
    asm.ldr_w(8, 15, 0x40)                  # w8 = col_pitch > 0
    asm.ldr_w(9, 15, 0x44)                  # w9 = col_w
    asm.ldr_w(10, 15, 0x48)                 # w10 = x0
    asm.sub_w(0, 0, 10)
    asm.asr_wi(9, 9, 1)
    asm.sub_w(0, 0, 9)
    asm.asr_wi(9, 8, 1)
    asm.add_w(0, 0, 9)                      # w0 = dx
    asm.cmp_wi(0, 0)
    asm.b_cond('gt', 'tap0_col_pos')
    asm.mov_w_zero(0)
    asm.b('tap0_col_clamped')
    asm.label('tap0_col_pos')
    asm.sdiv_w(0, 0, 8)
    asm.mov_w(9, 28)
    asm.cmp_wi(0, 28)
    asm.csel_w(0, 0, 9, 'le')
    asm.label('tap0_col_clamped')
    asm.strb(0, 14, V5_OFF_TMP_EYE_COL_A)   # fine Grid A column for eval_grid_a_cell!
    asm.ldrb(8, 14, V5_OFF_TMP_IS_FINE2X)
    asm.cbz_w(8, 'tap0_store_eye_col_b')
    asm.ldrh(9, 14, V5_OFF_TMP_OFF1160)
    asm.lsr_wi(0, 0, 1)
    asm.add_w(0, 0, 9)                      # c_B_eye = (c_A_eye >> 1) + offset_1160 (0x40E09D74..80)
    asm.mov_w(9, 28)
    asm.cmp_wi(0, 28)
    asm.csel_w(0, 0, 9, 'le')
    asm.label('tap0_store_eye_col_b')
    asm.strb(0, 14, V5_OFF_STG_EYE_COL)

    # Map cy -> r_eye (0..16) with exact firmware row shift (0x40E0A3D0..0x40E0A3D8):
    #   w11 = row_shift_64 -> w9 = (w11 * 3) << 21; y0_eff = y0 + (w9 >>s 16)
    asm.ldr_w(10, 15, 0x4C)                 # w10 = y0
    asm.lsl_wi(9, 11, 1)
    asm.add_w(9, 9, 11)                     # w9 = row_shift_64 * 3
    asm.lsl_wi(9, 9, 21)
    asm.asr_wi(9, 9, 16)
    asm.add_w(10, 10, 9)                    # w10 = y0_eff

    # Nearest strip center (strip = [y0_eff + r*0x120, +0x60), center = +0x30):
    #   dy = cy - y0_eff + 0x60; r_eye = clamp(dy / 0x120, 0, 16)
    asm.sub_w(8, 1, 10)
    asm.add_wi(8, 8, 0x60)
    asm.cmp_wi(8, 0)
    asm.b_cond('gt', 'tap0_row_pos')
    asm.mov_w_zero(2)                       # w2 = r_eye = 0
    asm.b('tap0_row_clamped')
    asm.label('tap0_row_pos')
    asm.mov_w(9, 0x120)
    asm.sdiv_w(2, 8, 9)
    asm.mov_w(9, 16)
    asm.cmp_wi(2, 16)
    asm.csel_w(2, 2, 9, 'le')
    asm.label('tap0_row_clamped')
    asm.strb(2, 14, V5_OFF_STG_EYE_ROW)

    # Compute 1/3 active-strip overlap bit:
    #   strip: [ys0, ys1) = [y0_eff + r_eye*0x120, ys0 + 0x60)
    #   box  : [yb0, yb1) = [cy - (h_box >> 1), yb0 + h_box)
    asm.mov_w(9, 0x120)
    asm.mul_w(8, 2, 9)
    asm.add_w(8, 10, 8)                     # w8 = ys0
    asm.add_wi(9, 8, 0x60)                  # w9 = ys1
    asm.asr_wi(12, 13, 1)
    asm.sub_w(10, 1, 12)                    # w10 = yb0
    asm.add_w(11, 10, 13)                   # w11 = yb1
    asm.cmp_w(10, 8)
    asm.csel_w(8, 10, 8, 'gt')              # w8 = max(yb0, ys0)
    asm.cmp_w(11, 9)
    asm.csel_w(9, 11, 9, 'lt')              # w9 = min(yb1, ys1)
    asm.cmp_w(8, 9)
    asm.cset_w(8, 'lt')
    asm.bfi_w(16, 8, 8, 1)                  # bit 8 = eye_strip_overlap

    # ---- Evaluate 4 Unpooled Grid A Cells (C_win, C_eye/probe, C_above, C_below) ----
    asm.label('tap0_eval_cells')
    asm.mov_x64(8, BSS_GRID_ACTUAL_WIN)
    asm.ldrh(0, 8, 0)                       # win_col_B (Full-Frame Grid B col 0..28 or 0x7FFF)
    asm.ldrh(1, 8, 2)                       # win_row (0..16 or 0x7FFF; 1:1 with Grid A)
    asm.ldrb(8, 14, V5_OFF_TMP_IS_FINE2X)
    asm.cbz_w(8, 'tap0_eval_win_ready')
    asm.cmp_wi(0, 28)
    asm.b_cond('hi', 'tap0_win_oob_fine')
    asm.cmp_wi(1, 16)
    asm.b_cond('hi', 'tap0_win_oob_fine')
    asm.ldrh(9, 14, V5_OFF_TMP_OFF1160)
    asm.cmp_w(0, 9)
    asm.b_cond('lo', 'tap0_win_oob_fine')
    asm.sub_w(0, 0, 9)
    asm.lsl_wi(0, 0, 1)                     # c0 = (win_col_B - offset_1160) << 1
    asm.cmp_wi(0, 28)
    asm.b_cond('hi', 'tap0_win_oob_fine')
    asm.b_cond('eq', 'tap0_eval_win_ready')
    # Recover exact odd/even Grid A winning column via stock winning raw_defocus i32[0xA037D9650 + 0x58] (0x40E09C54)
    asm.ldr_x(8, 14, V5_OFF_TMP_GRIDA_DEF)
    asm.cbz_x(8, 'tap0_eval_win_ready')
    asm.mov_w(9, 29)
    asm.mul_w(9, 1, 9)
    asm.add_w(9, 9, 0)
    asm.add_wi(9, 9, 1)                     # idx_odd = win_row * 29 + (c0 + 1)
    asm.lsl_wi(9, 9, 2)
    asm.add_x(8, 8, 9)
    asm.ldr_w(8, 8, 0)
    asm.ldr_w(9, 15, 0x58)
    asm.cmp_w(8, 9)
    asm.b_cond('ne', 'tap0_eval_win_ready')
    asm.add_wi(0, 0, 1)
    asm.b('tap0_eval_win_ready')
    asm.label('tap0_win_oob_fine')
    asm.mov_w(0, 31)
    asm.label('tap0_eval_win_ready')
    asm.str_w_sp(0, 0x88)
    asm.str_w_sp(1, 0x8C)
    asm.bl('eval_grid_a_cell')
    asm.str_w(0, 14, V5_OFF_STG_T_CELL_WIN)
    asm.bfi_w(16, 1, 2, 2)                  # bits [3:2] = st_win

    # Choose probe anchor (c_p_A, r_p): geometric (c_A_eye, eye_row) if valid, else (c_A_win, win_row)
    asm.ldrb(0, 14, V5_OFF_TMP_EYE_COL_A)
    asm.ldrb(1, 14, V5_OFF_STG_EYE_ROW)
    asm.cmp_wi(0, 28)
    asm.b_cond('hi', 'tap0_probe_use_win')
    asm.cmp_wi(1, 16)
    asm.b_cond('ls', 'tap0_have_probe_xy')
    asm.label('tap0_probe_use_win')
    asm.ldr_w_sp(0, 0x88)
    asm.ldr_w_sp(1, 0x8C)

    asm.label('tap0_have_probe_xy')
    # Save (c_p, r_p) onto cave scratch [sp+0x80, sp+0x84] across eval_grid_a_cell calls
    asm.str_w_sp(0, 0x80)
    asm.str_w_sp(1, 0x84)

    # 1) Center C_eye / C_probe
    asm.bl('eval_grid_a_cell')
    asm.str_w(0, 14, V5_OFF_STG_T_CELL_EYE)
    asm.bfi_w(16, 1, 0, 2)                  # bits [1:0] = st_eye

    # 2) Upper cell C_above = (c_p, r_p - 1)
    asm.ldr_w_sp(0, 0x80)
    asm.ldr_w_sp(1, 0x84)
    asm.sub_wi(1, 1, 1)
    asm.bl('eval_grid_a_cell')
    asm.str_w(0, 14, V5_OFF_STG_T_CELL_ABOVE)
    asm.bfi_w(16, 1, 4, 2)                  # bits [5:4] = st_above

    # 3) Lower cell C_below = (c_p, r_p + 1)
    asm.ldr_w_sp(0, 0x80)
    asm.ldr_w_sp(1, 0x84)
    asm.add_wi(1, 1, 1)
    asm.bl('eval_grid_a_cell')
    asm.str_w(0, 14, V5_OFF_STG_T_CELL_BELOW)
    asm.bfi_w(16, 1, 6, 2)                  # bits [7:6] = st_below

    # ---- Compute Read-Only Shadow-S1 Spatial Target & 3-bit Reason ----
    # Default fallback target = stock T_raw = i32[U + 0x08] (also staged to V5_OFF_STG_T0_TRAW for open-loop MF)
    asm.ldr_x(8, 24, 0x50)                  # U
    asm.ldr_w(9, 8, 0x08)                   # w9 = stock T_raw
    asm.str_w(9, 14, V5_OFF_STG_T0_TRAW)

    # Check Gate 1: subject_detect == 5 (Birds)
    asm.cmp_wi(17, 5)
    asm.b_cond('eq', 's1_chk_ipu')
    asm.mov_w(10, 1)                        # 1 = BYP_NOT_BIRDS
    asm.b('s1_store')

    asm.label('s1_chk_ipu')
    # Extract ipu_subbox_src = (w16 >> 10) & 3
    asm.lsr_wi(11, 16, 10)
    asm.and_w_imm3(11, 11)
    asm.cbnz_w(11, 's1_chk_box_kind')
    asm.mov_w(10, 2)                        # 2 = BYP_NO_IPU_BOX
    asm.b('s1_store')

    asm.label('s1_chk_box_kind')
    # Allow src == 1 (EYE) always, or src == 2 (HEAD) when w_box (w3) <= SHADOW_S1_MAX_HEAD_W (0x160)
    asm.cmp_wi(11, 1)
    asm.b_cond('eq', 's1_chk_snr')
    asm.cmp_wi(11, 2)
    asm.b_cond('ne', 's1_byp_large')
    asm.cmp_wi(3, SHADOW_S1_MAX_HEAD_W)
    asm.b_cond('le', 's1_chk_snr')

    asm.label('s1_byp_large')
    asm.mov_w(10, 3)                        # 3 = BYP_LARGE_BODY_BOX
    asm.b('s1_store')

    asm.label('s1_chk_snr')
    asm.ldr_w(12, 14, V5_OFF_STG_T_CELL_EYE)
    asm.mov_w(13, 0xFFFF)
    asm.movk_w(13, 0x7FFF, 1)
    asm.and_w_imm3(11, 16)                  # st_eye = w16 & 3
    asm.cmp_w(12, 13)
    asm.b_cond('eq', 's1_fb_invalid')
    asm.cmp_wi(11, 1)
    asm.b_cond('ls', 's1_activate')
    asm.cmp_wi(11, 2)
    asm.b_cond('ne', 's1_fb_invalid')
    asm.mov_w(10, 4)                        # 4 = FALLBACK_EYE_MED_SNR (st == 2)
    asm.b('s1_store')

    asm.label('s1_fb_invalid')
    asm.mov_w(10, 5)                        # 5 = FALLBACK_EYE_INVALID (st == 3 or 0x7FFFFFFF)
    asm.b('s1_store')

    asm.label('s1_activate')
    asm.mov_w_zero(10)                      # 0 = S1_ACTIVE_EYE_CELL
    asm.mov_wr(9, 12)                       # T_shadow_s1 = T_cell_eye!

    asm.label('s1_store')
    asm.bfi_w(16, 10, 12, 3)                # bits [14:12] = s1_reason
    asm.str_w(9, 14, V5_OFF_STG_T_SHADOW_S1)
    asm.strh(16, 14, V5_OFF_STG_CONF_GATE)
    asm.mov_w(8, 1)
    asm.strb(8, 14, V5_OFF_STG_TAP0_VALID)

    asm.label('tap0_done')
    asm.emit_restore_context()
    asm.emit(TAP0_ORIG, 'mov', 'w0, #1')
    asm.ret()

    # =========================================================================
    # TAP 1: 0x40E14D2C (BL tap1_temporal_exit)
    # Displaced: tst w21, #0xff (executed AFTER restore_context to preserve NZCV!)
    # =========================================================================
    asm.label('tap1_temporal_exit')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V5)

    asm.and_w_imm7f(12, 21)
    asm.strb(12, 10, V5_OFF_STG_WIN_CAP)
    asm.and_w_imm1(12, 27)
    asm.strb(12, 10, V5_OFF_STG_STATE_IDX)

    asm.cbz_x(9, 'tap1_no_u')
    asm.ldr_w(12, 9, 8)                     # i32[U + 0x08] = T_raw
    asm.b('tap1_store_traw')
    asm.label('tap1_no_u')
    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.label('tap1_store_traw')
    asm.str_w(12, 10, V5_OFF_STG_T_RAW)

    asm.mov_w_zero(12)
    asm.cbz_x(24, 'tap1_store_jb')
    asm.ldrb(12, 24, 0)
    asm.and_w_imm1(12, 12)
    asm.label('tap1_store_jb')
    asm.strb(12, 10, V5_OFF_STG_JUMP_BYPASS)
    asm.mov_w(12, 1)
    asm.strb(12, 10, V5_OFF_STG_TAP1_VALID)
    asm.emit_restore_context()
    asm.emit(TAP1_ORIG, 'tst', 'w21, #0xff')
    asm.ret()

    # =========================================================================
    # TAP 2: 0x40E0E804 (BL tap2_deadband_q)
    # Displaced: str w8, [sp, #0x20] (executed BEFORE sub sp, #0x90!)
    # =========================================================================
    asm.label('tap2_deadband_q')
    asm.emit(TAP2_ORIG, 'str', 'w8, [sp, #0x20]')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V5)
    asm.str_w(8, 10, V5_OFF_STG_Q_SCALED)
    asm.mov_w(11, 1)
    asm.strb(11, 10, V5_OFF_STG_Q_VALID)
    asm.emit_restore_context()
    asm.ret()

    # =========================================================================
    # TAP 3: 0x40E104E0 (BL tap3_solver_commit)
    # Displaced: str w9, [x20, #0x10] (x20 == 0xA037DBC08)
    # Commits coherent ping-pong slot in BSS_E7AT_V5.
    # =========================================================================
    asm.label('tap3_solver_commit')
    asm.emit(TAP3_ORIG, 'str', 'w9, [x20, #0x10]')
    asm.emit_save_context()
    asm.cbz_x(20, 'tap3_done')

    asm.mov_x64(8, BSS_E7AT_V5)             # x8 = BSS_E7AT_V5

    # 1. Increment solver_seq (wrapping 0xFFFF -> 1) and toggle ping-pong slot 0 <-> 1
    asm.ldrh(9, 8, V5_OFF_SOLVER_SEQ)
    asm.add_wi(9, 9, 1)
    asm.and_w_imm_ffff(9, 9)
    asm.cbnz_w(9, 'tap3_seq_nonzero')
    asm.mov_w(9, 1)
    asm.label('tap3_seq_nonzero')
    asm.strh(9, 8, V5_OFF_SOLVER_SEQ)

    asm.ldrb(10, 8, V5_OFF_COMMITTED_SLOT)
    asm.eor_w_imm1(10, 10)
    asm.and_w_imm1(10, 10)                  # w10 = next slot (0 or 1)
    asm.lsl_wi(11, 10, 6)                   # slot * 0x40
    asm.add_xi(12, 8, V5_SLOT0_OFF)
    asm.add_x(12, 12, 11)                   # x12 = slot_ptr
    asm.strh(9, 12, SLOT_SOLVER_SEQ)

    # 2. Read H0 = i32[0xA037D1F20] (preserved in w13)
    asm.mov_x64(13, BSS_ENG1_LENS_POS)
    asm.ldr_w(13, 13, 0)
    asm.str_w(13, 12, SLOT_H0)

    # 3. Read u16[P30 + 2] (f_q8_gate) and [U + 0x1944] (T_avg)
    asm.mov_x64(14, BSS_PHOTO_SOLVER_CTX)
    asm.mov_w_zero(15)
    asm.mov_w_zero(17)
    asm.ldr_x(16, 14, 0x30)                 # P30
    asm.cbz_x(16, 'tap3_store_fq8')
    asm.ldrh(15, 16, 2)                     # u16[P30 + 2]
    asm.cbz_w(15, 'tap3_store_fq8')
    asm.cmp_wi(15, 0x2D4)
    asm.cset_w(17, 'lo')                    # 1 iff 0 < f_q8 < 0x2D4 (< f/2.83)
    asm.lsr_wi(15, 15, 4)                   # f_q8 >> 4
    asm.mov_w(16, 255)
    asm.cmp_wi(15, 255)
    asm.csel_w(15, 15, 16, 'ls')
    asm.label('tap3_store_fq8')
    asm.strb(15, 12, SLOT_F_Q8_DIV16)
    asm.strb(17, 12, SLOT_F_LT_2D4)

    asm.mov_w(0, 0xFFFF)
    asm.movk_w(0, 0x7FFF, 1)
    asm.ldr_x(16, 14, 0x58)                 # U + 0x1900
    asm.cbz_x(16, 'tap3_conv_tavg')
    asm.ldr_w(0, 16, 0x44)                  # i32[U + 0x1944] = T_avg
    asm.label('tap3_conv_tavg')
    asm.mov_wr(1, 13)
    asm.bl('clamp_delta_i16')
    asm.strh(0, 12, SLOT_D_TAVG)

    # 4. Consume Tap 1 staged T_raw / win_cap / jump_bypass / state_idx
    asm.ldrb(16, 8, V5_OFF_STG_TAP1_VALID)
    asm.cbz_w(16, 'tap3_no_tap1')
    asm.mov_w_zero(16)
    asm.strb(16, 8, V5_OFF_STG_TAP1_VALID)
    asm.ldr_w(17, 8, V5_OFF_STG_T_RAW)      # keep raw T_raw in w17 for Tap 0 fallback if needed
    asm.mov_wr(0, 17)
    asm.mov_wr(1, 13)
    asm.bl('clamp_delta_i16')
    asm.strh(0, 12, SLOT_D_TRAW)

    asm.ldrb(15, 8, V5_OFF_STG_WIN_CAP)
    asm.ldrb(16, 8, V5_OFF_STG_JUMP_BYPASS)
    asm.bfi_w(15, 16, 7, 1)
    asm.strb(15, 12, SLOT_WIN_CAP_BYTE)
    asm.ldrb(15, 8, V5_OFF_STG_STATE_IDX)
    asm.strb(15, 12, SLOT_STATE_IDX_TMP)
    asm.b('tap3_after_tap1')

    asm.label('tap3_no_tap1')
    asm.mov_w_zero(15)
    asm.strb(15, 12, SLOT_WIN_CAP_BYTE)
    asm.strb(15, 12, SLOT_STATE_IDX_TMP)
    # In open-loop MF / AF-S, 0x40E15E58 (Tap 0) runs without 0x40E121A8 (Tap 1): recover T_raw from Tap 0!
    asm.ldrb(16, 8, V5_OFF_STG_TAP0_VALID)
    asm.cbz_w(16, 'tap3_no_tap1_or_0')
    asm.ldr_w(17, 8, V5_OFF_STG_T0_TRAW)
    asm.mov_wr(0, 17)
    asm.mov_wr(1, 13)
    asm.bl('clamp_delta_i16')
    asm.strh(0, 12, SLOT_D_TRAW)
    asm.b('tap3_after_tap1')

    asm.label('tap3_no_tap1_or_0')
    asm.mov_w(17, 0xFFFF)
    asm.movk_w(17, 0x7FFF, 1)               # w17 = 0x7FFFFFFF
    asm.mov_w(15, 0x7FFF)
    asm.strh(15, 12, SLOT_D_TRAW)
    asm.label('tap3_after_tap1')

    # 5. Consume Tap 2 staged q_scaled -> q_div16_i16
    asm.mov_w_zero(0)
    asm.ldrb(16, 8, V5_OFF_STG_Q_VALID)
    asm.cbz_w(16, 'tap3_store_q')
    asm.ldr_w(15, 8, V5_OFF_STG_Q_SCALED)
    asm.mov_w_zero(16)
    asm.strb(16, 8, V5_OFF_STG_Q_VALID)
    asm.asr_wi(0, 15, 4)                    # q_scaled >> 4
    asm.mov_w(16, 0x7FFE)
    asm.cmp_w(0, 16)
    asm.csel_w(0, 16, 0, 'gt')
    asm.movn_w(16, 0x7FFF)
    asm.cmp_w(0, 16)
    asm.csel_w(0, 16, 0, 'lt')
    asm.label('tap3_store_q')
    asm.strh(0, 12, SLOT_Q_DIV16)

    # 6. Read solver output db_sub, drv_dec, and drive_target_pos from x20 (0xA037DBC08)
    asm.ldrb(14, 20, 3)
    asm.and_w_imm_f(14, 14)
    asm.strb(14, 12, SLOT_DB_SUB)

    asm.ldrb(15, 20, 4)
    asm.and_w_imm7(15, 15)
    asm.strb(15, 12, SLOT_DRV_DEC)

    asm.ldr_w(0, 20, 0x0C)                  # solver_target_pos
    asm.mov_wr(1, 13)
    asm.bl('clamp_delta_i16')
    asm.strh(0, 12, SLOT_D_TDRV)

    # 7. Consume Tap 0 staged 4-cell unpooled Grid A probes & Shadow-S1
    asm.ldrb(16, 8, V5_OFF_STG_TAP0_VALID)
    asm.cbz_w(16, 'tap3_no_tap0')
    asm.mov_w_zero(16)
    asm.strb(16, 8, V5_OFF_STG_TAP0_VALID)

    for src_off, dst_off in (
        (V5_OFF_STG_T_CELL_EYE, SLOT_D_CELL_EYE),
        (V5_OFF_STG_T_CELL_WIN, SLOT_D_CELL_WIN),
        (V5_OFF_STG_T_CELL_ABOVE, SLOT_D_CELL_ABOVE),
        (V5_OFF_STG_T_CELL_BELOW, SLOT_D_CELL_BELOW),
        (V5_OFF_STG_T_SHADOW_S1, SLOT_SHADOW_S1_DELTA),
    ):
        asm.ldr_w(0, 8, src_off)
        asm.mov_wr(1, 13)
        asm.bl('clamp_delta_i16')
        asm.strh(0, 12, dst_off)

    asm.ldrh(15, 8, V5_OFF_STG_CONF_GATE)
    asm.strh(15, 12, SLOT_CONF_GATE)

    asm.ldrb(15, 8, V5_OFF_STG_EYE_COL)
    asm.and_w_imm7f(15, 15)
    asm.ldrb(16, 8, V5_OFF_STG_EYE_ROW)
    asm.bfi_w(15, 16, 5, 5)
    asm.ldrb(16, 8, V5_OFF_STG_PRE_MODE)
    asm.bfi_w(15, 16, 10, 3)
    asm.b('tap3_finish_eye_info')

    asm.label('tap3_no_tap0')
    asm.mov_w(15, 0x7FFF)
    asm.strh(15, 12, SLOT_D_CELL_EYE)
    asm.strh(15, 12, SLOT_D_CELL_WIN)
    asm.strh(15, 12, SLOT_D_CELL_ABOVE)
    asm.strh(15, 12, SLOT_D_CELL_BELOW)
    # Shadow-S1 falls back to Tap 1 T_raw (w17) if valid, else 0x7FFF, with s1_reason=6 (BYP_NO_TAP0)
    asm.mov_wr(0, 17)
    asm.mov_wr(1, 13)
    asm.bl('clamp_delta_i16')
    asm.strh(0, 12, SLOT_SHADOW_S1_DELTA)
    asm.mov_w(15, (6 << 12) | 0x00FF)       # all 4 cells st=3 (0xFF), s1_reason=6
    asm.strh(15, 12, SLOT_CONF_GATE)

    asm.mov_x64(16, BSS_PRE_SMOOTH_MODE)
    asm.ldrb(16, 16, 0)
    asm.mov_w(15, 0x03FF)                   # eye_col=31, eye_row=31
    asm.bfi_w(15, 16, 10, 3)

    asm.label('tap3_finish_eye_info')
    asm.ldrb(16, 12, SLOT_F_LT_2D4)
    asm.bfi_w(15, 16, 13, 1)
    asm.ldrb(16, 8, V5_OFF_DEDUP_CNT)
    asm.bfi_w(15, 16, 14, 2)
    asm.strh(15, 12, SLOT_GRID_EYE_INFO)

    # 8. Pack actual winning cell (0xA037D9440) & area seed cell (0xA037D9454)
    asm.mov_x64(14, BSS_GRID_ACTUAL_WIN)
    asm.ldrh(15, 14, 0)
    asm.mov_w(16, 31)
    asm.cmp_wi(15, 28)
    asm.csel_w(15, 15, 16, 'ls')
    asm.ldrh(17, 14, 2)
    asm.cmp_wi(17, 16)
    asm.csel_w(17, 17, 16, 'ls')
    asm.bfi_w(15, 17, 5, 5)

    asm.mov_x64(14, BSS_SPATIAL_BRANCH)
    asm.ldrb(17, 14, 0)
    asm.mov_w(16, 7)
    asm.cmp_wi(17, 6)
    asm.csel_w(17, 17, 16, 'ls')
    asm.bfi_w(15, 17, 10, 3)

    asm.mov_x64(14, BSS_CAND_PATH)
    asm.ldrb(17, 14, 0)
    asm.bfi_w(15, 17, 13, 3)
    asm.strh(15, 12, SLOT_GRID_WIN_ACT)

    asm.mov_x64(14, BSS_GRID_AREA_SEED)
    asm.ldrh(15, 14, 0)
    asm.mov_w(16, 31)
    asm.cmp_wi(15, 28)
    asm.csel_w(15, 15, 16, 'ls')
    asm.ldrh(17, 14, 2)
    asm.cmp_wi(17, 16)
    asm.csel_w(17, 17, 16, 'ls')
    asm.bfi_w(15, 17, 5, 5)

    asm.mov_x64(14, BSS_POST_FILTER_MODE)
    asm.ldrb(17, 14, 0)
    asm.bfi_w(15, 17, 10, 4)

    asm.mov_x64(14, BSS_BIRD_NEIGHBOR_LATCH)
    asm.ldrb(17, 14, 0)
    asm.bfi_w(15, 17, 14, 1)

    asm.ldrb(17, 12, SLOT_STATE_IDX_TMP)
    asm.bfi_w(15, 17, 15, 1)
    asm.strh(15, 12, SLOT_GRID_SEED_FLG)

    # 9. Publish committed ping-pong slot index (w10) and mark has_committed = 1 with SMP barriers
    asm.dmb_ish()
    asm.strb(10, 8, V5_OFF_COMMITTED_SLOT)
    asm.dmb_ish()
    asm.mov_w(14, 1)
    asm.strb(14, 8, V5_OFF_HAS_COMMITTED)

    asm.label('tap3_done')
    asm.emit_restore_context()
    asm.ret()

    # =========================================================================
    # TAP 4a: 0x40DEDFC0 (BL tap4a_dedup_hit)
    # =========================================================================
    asm.label('tap4a_dedup_hit')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V5)
    asm.ldrb(11, 10, V5_OFF_DEDUP_CNT)
    asm.add_wi(11, 11, 1)
    asm.strb(11, 10, V5_OFF_DEDUP_CNT)
    asm.mov_w(11, 1)
    asm.strb(11, 10, V5_OFF_DEDUP_LAST)
    asm.emit_restore_context()
    asm.emit(TAP4A_ORIG, 'mov', 'w0, #1')
    asm.ret()

    # =========================================================================
    # TAP 4b: 0x40DEDFD8 (BL tap4b_dedup_pass)
    # =========================================================================
    asm.label('tap4b_dedup_pass')
    asm.emit(TAP4B_ORIG, 'ldr', 'w8, [x19]')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V5)
    asm.mov_w_zero(11)
    asm.strb(11, 10, V5_OFF_DEDUP_LAST)
    asm.emit_restore_context()
    asm.ret()

    # =========================================================================
    # Subroutine: e7at_snapshot(x8 = dst_48b_ptr, w9 = version_byte 0x05/0x85)
    # Packs 48-byte E7AT v5 payload (<HBB2H2i9h4H6B).
    # =========================================================================
    asm.label('e7at_snapshot')
    asm.sub_sp(0x10)
    asm.str_x_sp(30, 0)
    asm.mov_xr(16, 8)                       # x16 = dst_48b_ptr
    asm.mov_wr(17, 9)                       # w17 = version_byte (0x05 or 0x85)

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
    asm.str_w(14, 16, 0x08)                 # +0x08: hw_lens_enc (i32)
    asm.strb(15, 16, 0x2F)                  # +0x2F: lens_pkt_seq (u8)

    # ---- Part 2: Header, Ring Slots, Mount & Photo AF Seq ----
    asm.mov_w(15, E7AT_MAGIC)
    asm.strh(15, 16, 0x00)                  # +0x00: magic = 0x4537 (u16)
    asm.strb(17, 16, 0x02)                  # +0x02: version = 0x05 / 0x85 (u8)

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

    # ---- Part 3: Copy Coherent Committed Solver Transaction from BSS_E7AT_V5 ----
    asm.mov_x64(8, BSS_E7AT_V5)
    asm.ldrb(9, 8, V5_OFF_HAS_COMMITTED)
    asm.cbz_w(9, 'snap_no_solver_yet')
    asm.dmb_ish()

    asm.ldrb(9, 8, V5_OFF_COMMITTED_SLOT)
    asm.dmb_ish()
    asm.and_w_imm1(9, 9)
    asm.lsl_wi(9, 9, 6)
    asm.add_xi(10, 8, V5_SLOT0_OFF)
    asm.add_x(10, 10, 9)                    # x10 = committed slot base

    asm.ldrh(11, 10, SLOT_SOLVER_SEQ)
    asm.strh(11, 16, 0x06)                  # +0x06: solver_seq (u16)
    asm.ldr_w(11, 10, SLOT_H0)
    asm.str_w(11, 16, 0x0C)                 # +0x0C: h0_at_solver (i32)

    for slot_off, pkt_off in (
        (SLOT_D_TRAW, 0x10),
        (SLOT_D_TAVG, 0x12),
        (SLOT_D_TDRV, 0x14),
        (SLOT_Q_DIV16, 0x16),
        (SLOT_D_CELL_EYE, 0x18),
        (SLOT_D_CELL_WIN, 0x1A),
        (SLOT_D_CELL_ABOVE, 0x1C),
        (SLOT_D_CELL_BELOW, 0x1E),
        (SLOT_SHADOW_S1_DELTA, 0x20),
        (SLOT_CONF_GATE, 0x22),
        (SLOT_GRID_WIN_ACT, 0x26),
        (SLOT_GRID_SEED_FLG, 0x28),
    ):
        asm.ldrh(11, 10, slot_off)
        asm.strh(11, 16, pkt_off)

    # Overlay live V5_OFF_DEDUP_CNT[1:0] into bits [15:14] of SLOT_GRID_EYE_INFO (matching live V5_OFF_DEDUP_LAST)
    asm.ldrh(11, 10, SLOT_GRID_EYE_INFO)
    asm.ldrb(12, 8, V5_OFF_DEDUP_CNT)
    asm.bfi_w(11, 12, 14, 2)
    asm.strh(11, 16, 0x24)

    asm.ldrb(11, 10, SLOT_WIN_CAP_BYTE)
    asm.strb(11, 16, 0x2A)                  # +0x2A: win_cap_byte (u8)
    asm.ldrb(11, 10, SLOT_F_Q8_DIV16)
    asm.strb(11, 16, 0x2B)                  # +0x2B: f_q8_div16 (u8)

    asm.ldrb(14, 10, SLOT_DB_SUB)
    asm.and_w_imm_f(14, 14)
    asm.ldrb(15, 10, SLOT_DRV_DEC)
    asm.bfi_w(14, 15, 4, 3)
    asm.b('snap_finish_live_bytes')

    asm.label('snap_no_solver_yet')
    # Clean boot-zero / MF / AF-S defaults before first AF-C solver tick
    asm.mov_w_zero(11)
    asm.strh(11, 16, 0x06)                  # solver_seq = 0
    asm.strh(11, 16, 0x16)                  # q_div16 = 0
    asm.strb(11, 16, 0x2A)                  # win_cap_byte = 0
    asm.strb(11, 16, 0x2B)                  # f_q8_div16 = 0

    asm.mov_x64(12, BSS_ENG1_LENS_POS)
    asm.ldr_w(12, 12, 0)
    asm.str_w(12, 16, 0x0C)                 # h0_at_solver fallback

    asm.mov_w(13, 0x7FFF)                   # 0x7FFF invalid sentinel for all 8 delta i16 slots
    for pkt_off in (0x10, 0x12, 0x14, 0x18, 0x1A, 0x1C, 0x1E, 0x20):
        asm.strh(13, 16, pkt_off)

    asm.mov_w(13, (6 << 12) | 0x00FF)       # st=3 for all 4 cells, s1_reason=6
    asm.strh(13, 16, 0x22)
    asm.mov_w(13, 0x03FF)                   # eye_col=31, eye_row=31
    asm.strh(13, 16, 0x24)
    asm.mov_w(13, 0x1FFF)                   # win_col=31, win_row=31, sel=7, path=0
    asm.strh(13, 16, 0x26)
    asm.mov_w(13, 0x03FF)                   # seed_col=31, seed_row=31
    asm.strh(13, 16, 0x28)

    asm.mov_x64(12, BSS_PHOTO_SERVO)
    asm.ldrb(14, 12, 0x03)
    asm.and_w_imm_f(14, 14)
    asm.ldrb(15, 12, 0x04)
    asm.bfi_w(14, 15, 4, 3)

    asm.label('snap_finish_live_bytes')
    asm.mov_x64(12, BSS_PHOTO_SERVO)
    asm.ldrb(15, 12, 0x2C)
    asm.bfi_w(14, 15, 7, 1)
    asm.strb(14, 16, 0x2D)                  # +0x2D: servo_deadband_flags (u8)

    asm.mov_x64(12, BSS_PHOTO_PDAF_PKT)
    asm.ldrb(14, 12, 0x04)
    asm.strb(14, 16, 0x2C)                  # +0x2C: selected_channel (u8)

    asm.mov_x64(11, BSS_PHOTO_SUMMARY)
    asm.mov_x64(13, BSS_PHOTO_DRIVE_CMD)
    asm.ldrb(14, 13, 0x00)
    asm.cbnz_w(14, 'snap_have_op')
    asm.ldrb(14, 11, 0x35)
    asm.label('snap_have_op')
    asm.and_w_imm_f(14, 14)

    asm.ldrb(15, 11, 0x31)
    asm.bfi_w(14, 15, 4, 2)
    asm.ldrb(15, 11, 0xF5)
    asm.bfi_w(14, 15, 6, 1)
    asm.ldrb(15, 8, V5_OFF_DEDUP_LAST)
    asm.bfi_w(14, 15, 7, 1)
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
    """Verify boot .bss segment covers BSS_E7AT_V5 and stock EG has zero references to [0xA04B80000..0xA04B89000)."""
    seg_off = 0x401680E0 - EG_BASE_VA
    bss_phys_off, bss_sz, bss_va = struct.unpack_from('<QQQ', eg, seg_off)
    attr_insn = struct.unpack_from('<I', eg, 0x4016136C - EG_BASE_VA)[0]
    require(
        bss_phys_off == 0x2FB000 and bss_va == 0xA02AFB000 and bss_sz == 0x0208E000 and attr_insn == 0x321E07E3,
        'Unexpected stock .bss segment descriptor @ 0x401680E0',
    )
    require(bss_va <= BSS_E7AT_V5 and BSS_E7AT_V5 + 0x1000 <= bss_va + bss_sz,
            'BSS_E7AT_V5 outside boot-zeroed .bss range')
    for off in range(0, len(eg) - 8, 4):
        q = struct.unpack_from('<Q', eg, off)[0]
        require(not (0xA04B80000 <= q < 0xA04B89000),
                f'Unexpected 64-bit literal reference {q:#x} in reserved BSS top window at eg+{off:#x}')


def find_incoming_branches(eg: bytes, target_va: int, radius: int = 0x100000) -> list:
    text_len = 0x1500000
    lo_off = max(0, (target_va - EG_BASE_VA) - radius)
    hi_off = min(text_len, (target_va - EG_BASE_VA) + radius)
    incoming = []
    for off in range(lo_off, hi_off, 4):
        w = struct.unpack_from('<I', eg, off)[0]
        pc = EG_BASE_VA + off
        tgt = None
        if (w & 0x7C000000) == 0x14000000:
            imm = w & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            tgt = pc + (imm << 2)
        elif (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:
            imm = (w >> 5) & 0x7FFFF
            if imm & 0x40000:
                imm -= 0x80000
            tgt = pc + (imm << 2)
        elif (w & 0x7E000000) == 0x36000000:
            imm = (w >> 5) & 0x3FFF
            if imm & 0x2000:
                imm -= 0x4000
            tgt = pc + (imm << 2)
        if tgt == target_va:
            incoming.append(pc)
    return incoming


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--firmware', type=Path, default=WORKSPACE / 'Z_8_0311.bin',
                    help='Official Nikon Z8 C 3.11 firmware .bin')
    ap.add_argument('--models', type=Path, default=WORKSPACE / 'expeed7-models-main',
                    help='Path to expeed7-models repository (used in models-only and full modes)')
    ap.add_argument('--toolkit', type=Path, default=WORKSPACE / 'NikonFirmwarePatch-v0.5.1',
                    help='Path to extracted NikonFirmwarePatch v0.5.1 toolkit')
    ap.add_argument('--mode', choices=('stock', 'models-only', 'full'), default='stock',
                    help='stock (pure C3.11 + E7AT v5), models-only (+7 models), or full (+NFP v0.5.1 + 7 models)')
    ap.add_argument('--bird', choices=('v3', 'v2'), default='v3',
                    help='Bird 744 model profile for models-only / full modes (default: v3)')
    ap.add_argument('--version', required=True, help='Output version NN.NN (e.g. 04.30)')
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

    require(all(b == 0 for b in eg[CAVE_EG_OFF:CAVE_EG_OFF + CAVE_CAP_BYTES]),
            f'Target code cave 0x{CAVE_VA:08X}..0x{LOADER_CEIL_VA:08X} is not all-zero in stock EG')
    verify_bss_window_unreferenced(eg, require)

    helper_off = FW_GET_LENS_DMA_PKT_VA - EG_BASE_VA
    require(eg[helper_off:helper_off + 8] == bytes.fromhex('fe0f1ff8088b8bd2'),
            'Unexpected bytes at 0x4117A320 lens DMA ring helper')
    conv_off = FW_CONV_DEFOCUS_Q8_VA - EG_BASE_VA
    require(eg[conv_off:conv_off + 8] == bytes.fromhex('f60f1df8f55301a9'),
            'Unexpected bytes at 0x40DB76B0 pure optical defocus->Q8 converter')

    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    cave_bytes, labels, cave_listing = build_telemetry_v5_cave(md)
    require(len(cave_bytes) <= CAVE_CAP_BYTES,
            f'Telemetry v5 code cave overflow: {len(cave_bytes)} > {CAVE_CAP_BYTES}')

    hook_specs = [
        ('Tap0_SpatialCells', TAP0_VA, TAP0_OFF, TAP0_ORIG, True, 'tap0_spatial_cells'),
        ('Tap1_TemporalExit', TAP1_VA, TAP1_OFF, TAP1_ORIG, True, 'tap1_temporal_exit'),
        ('Tap2_DeadbandQ', TAP2_VA, TAP2_OFF, TAP2_ORIG, True, 'tap2_deadband_q'),
        ('Tap3_SolverCommit', TAP3_VA, TAP3_OFF, TAP3_ORIG, True, 'tap3_solver_commit'),
        ('Tap4a_DedupHit', TAP4A_VA, TAP4A_OFF, TAP4A_ORIG, True, 'tap4a_dedup_hit'),
        ('Tap4b_DedupPass', TAP4B_VA, TAP4B_OFF, TAP4B_ORIG, True, 'tap4b_dedup_pass'),
        ('SiteA_CapInfoSnap', SITE_A_VA, SITE_A_OFF, SITE_A_ORIG, True, 'hook_ecb2a0'),
        ('SiteB_AFMetaSnap', SITE_B_VA, SITE_B_OFF, SITE_B_ORIG, False, 'hook_f2ea84'),
        ('SiteC_AFInfo2Build', SITE_C_VA, SITE_C_OFF, SITE_C_ORIG, True, 'hook_6ed45c'),
    ]

    hook_patches = []
    hook_audit_lines = ['=== Hook Call Sites & Boot Text Loader (E7AT v5 Read-Only Grid A + Shadow-S1) ===']
    for name, site_va, site_off, orig_word, is_bl, target_lbl in hook_specs:
        inc = find_incoming_branches(eg, site_va)
        if site_va == TAP0_VA:
            require(len(inc) == 0, f'{name} @ {site_va:#x} must have 0 incoming branches, got {[hex(x) for x in inc]}')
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
            f'{patch_bytes.hex()} ({new_ins.mnemonic} {new_ins.op_str}) [{len(inc)} incoming branches]'
        )

    loader_words = struct.pack(
        '<II',
        0xD2800008 | ((LOADER_CEIL_VA & 0xFFFF) << 5),
        0xF2A00008 | ((LOADER_CEIL_VA >> 16) << 5),
    )
    ldr_ins = list(md.disasm(loader_words, LOADER_SITE_VA))
    require(len(ldr_ins) == 2 and ldr_ins[0].mnemonic == 'mov' and ldr_ins[1].mnemonic == 'movk',
            'Loader boundary instruction disassembly check failed')
    hook_audit_lines.append(
        f'  {"BootTextCopyCeil":20s} @ 0x{LOADER_SITE_VA:08X} (eg+0x{LOADER_SITE_OFF:07X}): '
        f'{STOCK_LOADER_BYTES.hex()} (0x408BF8F0)  ==>  {loader_words.hex()} (0x{LOADER_CEIL_VA:08X})'
    )

    selected_nfp_features = list(nfp_features.FEATURES) if args.mode == 'full' else []
    if args.mode == 'full':
        img, _, _ = nfp_features.compose(eg, selected_nfp_features, 'clang', 'prebuilt', check_recipe=True)
    else:
        img = Image(eg)

    if args.mode in ('models-only', 'full'):
        model_records, model_windows = apply_e7_models(img, eg, models_dir, args.bird, require, sha)
    else:
        model_records, model_windows = [], []

    img.put(CAVE_EG_OFF, cave_bytes, 'af-telemetry-v5: E7AT v5 code cave', expect_zero=True)
    for name, site_va, site_off, orig_bytes, patch_bytes, _ in hook_patches:
        img.put(site_off, patch_bytes, f'af-telemetry-v5: {name} (0x{site_va:08X})', expect=orig_bytes)

    if args.mode == 'full':
        matched_loader = [e for e in img.edits if e['offset'] == LOADER_SITE_OFF and e['end'] == LOADER_SITE_OFF + 8]
        require(len(matched_loader) == 1, 'Expected single NFP loader edit at 0x1024D8C in full mode')
        img.new[LOADER_SITE_OFF:LOADER_SITE_OFF + 8] = loader_words
        matched_loader[0]['new'] = loader_words
        matched_loader[0]['purpose'] = f'shared text copy boundary (+af-telemetry-v5 0x{LOADER_CEIL_VA:08X})'
    else:
        img.put(LOADER_SITE_OFF, loader_words, f'af-telemetry-v5: text copy ceiling 0x{LOADER_CEIL_VA:08X}',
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
    require(len(packet) == PACKAGE_BYTES, 'Unexpected output firmware length')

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

    if args.mode in ('stock', 'models-only'):
        allowed_spans = telemetry_spans + model_spans + identity_spans
        verify_exact_diff_spans(eg, decoded_eg, allowed_spans, f'E7AT v5 {args.mode} vs stock EG', require)
    else:
        nfp_eg, _ = nfp_features.build(eg, args.version, args.tag, selected_nfp_features, 'clang', 'prebuilt')
        nfp_packet, _ = package.replace_eg(nfp_eg, module_name)
        nfp_baseline_verify = nfp_verify.verify_pair(
            raw, nfp_packet, selected_nfp_features,
            expected_version=args.version, expected_tag=args.tag,
        )
        require(nfp_baseline_verify.get('status') == 'PASS', 'Baseline NFP verify_pair did not PASS')
        allowed_spans = telemetry_spans + model_spans + [(len(eg) - 2, len(eg))]
        verify_exact_diff_spans(nfp_eg, decoded_eg, allowed_spans, 'E7AT v5 full vs NFP-only EG', require)

    output_dir.mkdir(parents=True)
    bin_name = 'Z_8_' + args.version.replace('.', '') + '.bin'
    bin_path = output_dir / bin_name
    bin_path.write_bytes(packet)

    disasm_report = '\n'.join(hook_audit_lines) + '\n\n=== E7AT v5 Code Cave Disassembly (0x40BC0000) ===\n' + cave_listing + '\n'
    (output_dir / 'telemetry_v5_disassembly_audit.txt').write_text(disasm_report, encoding='utf-8')

    summary = dict(
        status='BUILT_AND_LOCALLY_VERIFIED',
        patch='E7AT_v5_AF_Telemetry_UnpooledGridA_ShadowS1_ReadOnly',
        schema_version=5,
        tool='af_telemetry_v5_build (Read-Only Unpooled Grid A Probes + Shadow-S1)',
        mode=args.mode,
        bird_profile=(args.bird if args.mode != 'stock' else 'stock-3.11'),
        version=args.version,
        tag=args.tag,
        runtime_identity=f'{args.version}.{args.tag}',
        module_name=module_name,
        input_firmware=str(firmware_path),
        input_sha256=sha(raw),
        input_identity=input_identity,
        output_firmware=str(bin_path),
        output_bytes=len(packet),
        output_sha256=sha(packet),
        output_eg_sha256=sha(result_eg),
        outer_crc16_residue=0,
        eg_crc16_residue=0,
        zero_af_control_mutation=True,
        telemetry_cave=dict(
            va_start=hex(CAVE_VA),
            va_end=hex(CAVE_VA + len(cave_bytes)),
            bytes=len(cave_bytes),
            cap_bytes=CAVE_CAP_BYTES,
            loader_ceiling_va=hex(LOADER_CEIL_VA),
            isolated_bss_window=f'{BSS_E7AT_V5:#x}..{BSS_E7AT_V5 + 0x1FF:#x}',
            payload_format='E7AT v5 (48 bytes @ AFInfo2[12..59], magic=0x4537, ver=0x05/0x85, <HBB2H2i9h4H6B)',
            shadow_rule_s1=f'Read-only unpooled Grid A single-cell target @ C_eye when sd==Birds & (Eye sub-box or Head w<={SHADOW_S1_MAX_HEAD_W:#x}) & status<=1; 0% motor mutation',
            hooks=[
                dict(name=n, site_va=hex(sva), orig=ob.hex(), patched=pb.hex(), target_va=hex(tva))
                for n, sva, _, ob, pb, tva in hook_patches
            ],
        ),
        nfp_features=selected_nfp_features,
        e7_models_applied=model_records,
    )
    (output_dir / 'BUILD_MANIFEST.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')

    print(f'Built {bin_path}')
    print(f'  Mode        : {args.mode} (100% Read-Only Unpooled Grid A + Shadow-S1)')
    print(f'  Identity    : {args.version}.{args.tag}')
    print(f'  Cave usage  : {len(cave_bytes)} / {CAVE_CAP_BYTES} bytes @ 0x{CAVE_VA:08X}')
    print(f'  SHA-256     : {summary["output_sha256"]}')
    print('  CRC checks  : outer=0x0000, EG=0x0000, exact-span byte diff audit=PASS')


if __name__ == '__main__':
    main()
