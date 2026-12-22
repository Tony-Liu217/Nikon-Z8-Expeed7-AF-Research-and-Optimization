#!/usr/bin/env python3
"""Build Nikon Z8 C 3.11 firmware with 100% read-only cycle-coherent AF telemetry,
core-overlap Grid A (st <= 1) multi-cell d_cal scanner, Nikon 0x40E0B048-style
pair-consensus clustering, collapse-free exact midpoint, and 4-slot pure-spatial
zero-lag Shadow Tournament evaluator (E7AT v5.3, schema_version=8, payload ver=0x08/0x88).

Strictly 100% Read-Only Shadow Mode (--mode stock only, zero AF control mutation):
  Injects a 48-byte cycle-coherent snapshot of EXPEED 7 Photo AF-C into AFInfo2[12..59]
  (<HBB2H2i9h4H6B, zero overlap with AFInfo2[0..11] or AFInfo2[0x3E..0x4A]):
    - Live 1,000-slot DMA ring lens encoder H, solver reference H0, and full 3-stage stock pipeline
      deltas (T_raw - H0, T_avg - H0, T_drv - H0);
    - Unpooled 29x17 Grid A ([0xA037D9650 + 0xE8/+0xF0]) single-cell step targets & 2-bit
      hardware reliability tiers (0..3) at C_eye and C_win (stock 0xA037D9440);
    - Upgraded Tap 0 pure-spatial box scanner grounded in 0x40E0A2C0 / 0x40E0B048 / 0x40E0B280 RE:
        * Restores st <= 1 (st in {0, 1}) cell inclusion matching stock 0x40E0A8D4 / 0x40E0B0B0;
        * Applies core horizontal overlap filter ov_x >= min(col_w >> 2, w_box >> 2) to trim
          <25% edge-grazing 50%-overlapping 2x fine Grid A columns (fallback to ov_x > 0 if 0 cells);
        * Logs exact Nikon col_span_tier (<=2 / 3..4 MIN / 5 Pair-Clu / >=6 P33-Clu) and
          clu_rejected_near1 (1 iff Slot A rejected isolated 1-cell near spike d[0]);
        * Eliminates k == 2 integer-shift quantile collapse via 64-bit exact midpoint (d[a]+d[b])>>1;
    - 4 orthogonal pure-spatial zero-lag read-only Shadow Tournament slots:
        * Slot A (d_v53_nikon_clu)     : Nikon 0x40E0B048-style nearest >=2 pair-consensus cluster
                                         mean (tol = max(|d_i|>>2, 0x3200) if |d_i|>0x12C00 else 0x3200);
        * Slot B (d_v53_core_med)      : Collapse-free core-overlap exact median P50_exact (st <= 1);
        * Slot C (d_v53_bimodal_guard) : Bounded anti-twig & anti-background-leak consensus
                                         (P50_exact on spread<=48; pair-consensus + <=32-step
                                         mount-polarity-invariant farward bound on spread>48);
        * Slot D (d_v53_adaptive)      : Sub-box source + #0x23F width-gated master synthesis
                                         (EYE<=514 -> Slot C; HEAD<=575 -> P50 on sp1, Slot A rescue
                                         on 1-cell twig or P33 background leak >8 steps, else T_raw;
                                         WHOLE/TORSO or wide box -> clean T_raw bypass).
    - Diagnostic bit repack in +0x2B (v53_box_byte, zero size change):
        * bits [3:0] = min(k_valid_st01, 15)
        * bit  [4]   = is_fine2x
        * bits [6:5] = col_span_tier (0:<=2, 1:3..4 MIN, 2:5 Pair-Clu, 3:>=6 P33-Clu)
        * bit  [7]   = clu_rejected_near1 (1 iff Slot A rejected d[0] as isolated near spike)

Does not modify Z_8_0311.bin or any existing v3..v5.2 builder files.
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

sys.dont_write_bytecode = True

WORKSPACE = Path(__file__).resolve().parents[1]
EG_BASE_VA = 0x40160000
EG_START_IN_BODY = 581844
EG_BYTES = 81807711

# Code cave in unused zero gap of first .text segment [0x40200000..0x40C00000).
CAVE_VA = 0x40BC0000
CAVE_EG_OFF = CAVE_VA - EG_BASE_VA              # 0x0A60000
CAVE_CAP_BYTES = 0x2000                         # 8,192 B ceiling
LOADER_CEIL_VA = CAVE_VA + CAVE_CAP_BYTES       # 0x40BC2000
LOADER_SITE_VA = 0x41184D8C
LOADER_SITE_OFF = LOADER_SITE_VA - EG_BASE_VA   # 0x1024D8C
STOCK_LOADER_BYTES = bytes.fromhex('081e9fd26811a8f2')

# Isolated RW boot-zeroed .bss window for E7AT v5.3 [0xA04B88000..0xA04B883FF] (1024 B):
BSS_E7AT_V53 = 0x0000000A04B88000

# Staging & control header [0x00..0x7F] (all multi-byte fields naturally aligned):
V5_OFF_SOLVER_SEQ = 0x00        # u16: +1 per Tap 3 solver commit (wraps 0xFFFF -> 1)
V5_OFF_COMMITTED_SLOT = 0x02    # u8 : 0 or 1 ping-pong index
V5_OFF_HAS_COMMITTED = 0x03     # u8 : 1 once >=1 solver commit occurred
V5_OFF_DEDUP_CNT = 0x04         # u8 : wrapping count of 0x40DEDFC0 dedup hits
V5_OFF_DEDUP_LAST = 0x05        # u8 : 1 if last 0x40DEDC00 call hit dedup, else 0
V5_OFF_STG_TAP0_VALID = 0x06    # u8 : 1 when Tap 0 staged Grid A probes this cycle
V5_OFF_STG_TAP1_VALID = 0x07    # u8 : 1 when Tap 1 ran this cycle
V5_OFF_STG_Q_VALID = 0x08       # u8 : 1 when Tap 2 ran this cycle
V5_OFF_STG_WIN_CAP = 0x09       # u8 : w21 & 0x7F captured at Tap 1 (0..64)
V5_OFF_STG_JUMP_BYPASS = 0x0A   # u8 : u8[U+0x1920] & 1 captured at Tap 1
V5_OFF_STG_STATE_IDX = 0x0B     # u8 : x27 & 1 captured at Tap 1
V5_OFF_STG_T_RAW = 0x0C         # i32: [U+0x08] captured at Tap 1
V5_OFF_STG_Q_SCALED = 0x10      # i32: signed q*1000 captured at Tap 2
V53_OFF_STG_BOX_BYTE = 0x14     # u8 : k_valid[3:0] | is_fine2x[4] | col_span_tier[6:5] | clu_rej_near1[7]
V53_OFF_TMP_WIN_COL_A = 0x15    # u8 : fine Grid A c_A_win (0..28, 31 invalid)
V53_OFF_TMP_WIN_ROW = 0x16      # u8 : win_row (0..16, 31 invalid)
V53_OFF_TMP_BOX_SRC = 0x17      # u8 : 0=none, 1=EYE, 2=HEAD, 3=WHOLE/BODY

# Tap 0 transient conversion context & staged cell/tournament outputs [0x18..0x7F]:
V5_OFF_TMP_HCAP = 0x18          # i32: H_cap = i32[pkt + 0x0C]
V5_OFF_TMP_LEAD_Q8 = 0x1C       # i32: optical focus-shift / velocity Q8 steps
V5_OFF_TMP_CH_BIAS_FB = 0x20    # i32: fallback ch_best_focus w25 = i32[pkt + 0x08]
V53_OFF_TMP_Y0_EFF = 0x24       # i32: y0 + row_shift * 0x60
V5_OFF_TMP_LENS_DESC = 0x28     # u64: lens optical polynomial descriptor ptr (x21)
V5_OFF_TMP_GRIDA_DEF = 0x30     # u64: unpooled Grid A i32[493] ptr ([0xA037D9650+0xE8])
V5_OFF_TMP_GRIDA_ST = 0x38      # u64: unpooled Grid A u16[493] ptr ([0xA037D9650+0xF0])

V5_OFF_STG_T_CELL_EYE = 0x40    # i32: 1-step target from unpooled Grid A @ C_eye
V5_OFF_STG_T_CELL_WIN = 0x44    # i32: 1-step target from unpooled Grid A @ C_win
V53_OFF_STG_T_NIKON_CLU = 0x48  # i32: Slot A (Nikon 0x40E0B048-style pair-consensus cluster)
V53_OFF_STG_T_CORE_MED = 0x4C   # i32: Slot B (Collapse-free core-overlap exact median P50_exact)
V53_OFF_STG_T_BIMODAL = 0x50    # i32: Slot C (Bounded anti-twig & anti-background-leak consensus)
V5_OFF_STG_CONF_GATE = 0x54     # u16: st_eye[1:0]|st_win[3:2]|orient[5:4]|spread[7:6]|strip_ov[8]|lt_0xc0[9]|src[11:10]|rsn[14:12]|win_out[15]
V5_OFF_STG_EYE_COL = 0x56       # u8 : geometric Full-Frame Grid B eye_col (0..28, 31 invalid)
V5_OFF_STG_EYE_ROW = 0x57       # u8 : geometric eye_row (0..16, 31 invalid)
V5_OFF_STG_PRE_MODE = 0x58      # u8 : u8[0xA0382E828] & 7
V5_OFF_TMP_EYE_COL_A = 0x59     # u8 : fine Grid A c_A_eye (0..28, 31 invalid)
V5_OFF_TMP_IS_FINE2X = 0x5A     # u8 : 1 when col_pitch != col_w & offset_1160 <= 14
V53_OFF_TMP_COL_SPAN_T = 0x5B   # u8 : Nikon col_span_tier (0:<=2, 1:3..4, 2:5, 3:>=6)
V5_OFF_STG_T0_TRAW = 0x5C       # i32: [U+0x08] staged by Tap 0
V5_OFF_TMP_GRIDA_CH = 0x60      # u64: [0xA037D9650+0xF8] u16[493] Grid A Bank-0 channel index
V5_OFF_TMP_OFF1160 = 0x68       # u16: u16[x_opt - 0x28]
V53_OFF_TMP_BOX_CX = 0x6A       # i16: active sub-box cx
V53_OFF_STG_T_ADAPTIVE = 0x6C   # i32: Slot D (Sub-box source + #0x23F width-gated master synthesis)
V53_OFF_TMP_BOX_CY = 0x70       # i16: active sub-box cy
V53_OFF_TMP_BOX_W = 0x72        # i16: active sub-box width
V53_OFF_TMP_BOX_H = 0x74        # i16: active sub-box height
V5_OFF_TMP_P90 = 0x78           # u64: [0xA037D9650+0x90]

# Atomic Ping-Pong Committed Slots [0x80..0xFF] (2 slots x 0x40 bytes):
V5_SLOT0_OFF = 0x80
V5_SLOT_STRIDE = 0x40
SLOT_SOLVER_SEQ = 0x00          # u16
SLOT_V53_BOX_BYTE = 0x02        # u8
SLOT_F_LT_2D4 = 0x03            # u8
SLOT_H0 = 0x04                  # i32
SLOT_D_TRAW = 0x08              # i16
SLOT_D_TAVG = 0x0A              # i16
SLOT_D_TDRV = 0x0C              # i16
SLOT_D_CELL_EYE = 0x0E          # i16
SLOT_D_CELL_WIN = 0x10          # i16
SLOT_D_V53_CLU = 0x12           # i16 -> Slot A (+0x1A)
SLOT_D_V53_MED = 0x14           # i16 -> Slot B (+0x1C)
SLOT_D_V53_BIM = 0x16           # i16 -> Slot C (+0x1E)
SLOT_D_V53_ADAPT = 0x18         # i16 -> Slot D (+0x20)
SLOT_CONF_GATE = 0x1A           # u16
SLOT_GRID_EYE_INFO = 0x1C       # u16
SLOT_GRID_WIN_ACT = 0x1E        # u16
SLOT_GRID_SEED_FLG = 0x20       # u16
SLOT_WIN_CAP_BYTE = 0x22        # u8
SLOT_DB_SUB = 0x23              # u8
SLOT_DRV_DEC = 0x24             # u8
SLOT_STATE_IDX_TMP = 0x25       # u8

# Tap 0 transient box-scan & sorted d_cal scratch buffer [0x100..0x1AF] (176 B, well inside 1024 B):
V53_OFF_TMP_DCAL_BUF = 0x100    # i32[32] (0x100..0x17F): ascending sorted st<=1 d_cal values
V53_OFF_TMP_YB0 = 0x180         # i32: active box top
V53_OFF_TMP_YB1 = 0x184         # i32: active box bottom
V53_OFF_TMP_C0_ANY = 0x188      # u8 : first overlapping Grid A col (ov_x > 0, 31 none)
V53_OFF_TMP_C1_ANY = 0x189      # u8 : last overlapping Grid A col (ov_x > 0, 31 none)
V53_OFF_TMP_C0_CORE = 0x18A     # u8 : first core-overlapping Grid A col (ov_x >= min_ov, 31 none)
V53_OFF_TMP_C1_CORE = 0x18B     # u8 : last core-overlapping Grid A col (ov_x >= min_ov, 31 none)
V53_OFF_TMP_USE_C0 = 0x18C      # u8 : active scan start col passed to scan_box_band
V53_OFF_TMP_USE_C1 = 0x18D      # u8 : active scan end col passed to scan_box_band
V53_OFF_TMP_R0 = 0x18E          # u8 : first overlapping row
V53_OFF_TMP_R1 = 0x18F          # u8 : last overlapping row
V53_OFF_TMP_K_VALID = 0x190     # u8 : count of st<=1 cells collected in dcal_buf (0..32)
V53_OFF_TMP_SEEN_ST2 = 0x191    # u8 : 1 if any overlapping cell had st == 2 & finite defocus
V53_OFF_TMP_CLU_FOUND = 0x192   # u8 : 1 iff Slot A found >=2 agreeing pair cluster
V53_OFF_TMP_CLU_REJ1 = 0x193    # u8 : 1 iff Slot A cluster started at i >= 1 (rejected d[0])
V53_OFF_TMP_EYE_DCAL = 0x194    # i32: calibrated d_cal at C_eye (0x7FFFFFFF if invalid)
V53_OFF_TMP_EYE_ST = 0x198      # u8 : st at C_eye (0..3)
V53_OFF_TMP_NEG_POL = 0x199     # u8 : 1 iff T_near < T_far (inverted lens polarity)
V53_OFF_TMP_T_NEAR = 0x19C      # i32: T_near = conv(d[0])
V53_OFF_TMP_T_FAR = 0x1A0       # i32: T_far  = conv(d[k-1])
V53_OFF_TMP_D_MED = 0x1A4       # i32: collapse-free exact median d_cal

# Six read-only AF solver / spatial / dedup tap hook sites in Z8 C 3.11 MAIN (identical to v5.2):
TAP0_VA = 0x40E15FBC
TAP0_OFF = TAP0_VA - EG_BASE_VA
TAP0_ORIG = 0x320003E0

TAP1_VA = 0x40E14D2C
TAP1_OFF = TAP1_VA - EG_BASE_VA
TAP1_ORIG = 0x72001EBF

TAP2_VA = 0x40E0E804
TAP2_OFF = TAP2_VA - EG_BASE_VA
TAP2_ORIG = 0xB90023E8

TAP3_VA = 0x40E104E0
TAP3_OFF = TAP3_VA - EG_BASE_VA
TAP3_ORIG = 0xB9001289

TAP4A_VA = 0x40DEDFC0
TAP4A_OFF = TAP4A_VA - EG_BASE_VA
TAP4A_ORIG = 0x320003E0

TAP4B_VA = 0x40DEDFD8
TAP4B_OFF = TAP4B_VA - EG_BASE_VA
TAP4B_ORIG = 0xB9400268

# Three battle-tested shutter capture & AFInfo2 hook sites:
SITE_A_VA = 0x40ECB2A0
SITE_A_OFF = SITE_A_VA - EG_BASE_VA
SITE_A_ORIG = 0xB9006268

SITE_B_VA = 0x40F2EA84
SITE_B_OFF = SITE_B_VA - EG_BASE_VA
SITE_B_ORIG = 0xA9457BF3
SITE_B_RESUME_VA = 0x40F2EA88

SITE_C_VA = 0x406ED45C
SITE_C_OFF = SITE_C_VA - EG_BASE_VA
SITE_C_ORIG = 0x39012AA9

# Pure read-only firmware helpers:
FW_GET_LENS_DMA_PKT_VA = 0x4117A320
FW_CONV_DEFOCUS_Q8_VA = 0x40DB76B0

LENS_DMA_RING_BASE = 0x0000000A161E82C0
LENS_DMA_LAST_OFF = 0xA3E6
LENS_GUARD_ATTACHED = 0x0000000A045A58E0
LENS_GUARD_BUSY_FLAG = 0x0000000A045B6B20
LENS_GUARD_MOUNT_STATE = 0x0000000A045A5960
LENS_DMA_CH_IDX = 0x0000000A04975C58
LENS_DMA_DESC_TABLE = 0x0000000A028135F0

BSS_PHOTO_RING_SLOT = 0x0000000A0291FC28
BSS_PHOTO_AF_SEQ = 0x0000000A037513AC
BSS_PHOTO_SUMMARY = 0x0000000A03547DC0
BSS_PHOTO_PDAF_PKT = 0x0000000A037668FC
BSS_PHOTO_SERVO = 0x0000000A037DBC08
BSS_PHOTO_SOLVER_CTX = 0x0000000A037DBA50
BSS_PHOTO_DRIVE_CMD = 0x0000000A037D2040
BSS_DRIVE_RING_SLOT = 0x0000000A03755D74
BSS_ENG2_LENS_POS = 0x0000000A038FFED8
BSS_ENG1_LENS_POS = 0x0000000A037D1F20

BSS_SPATIAL_CTX = 0x0000000A037D9650
BSS_PRE_SMOOTH_MODE = 0x0000000A0382E828
BSS_U_CAND_A_BASE = 0x0000000A037DBF50
BSS_GRID_ACTUAL_WIN = 0x0000000A037D9440
BSS_GRID_AREA_SEED = 0x0000000A037D9454
BSS_SPATIAL_BRANCH = 0x0000000A037D9458
BSS_BIRD_NEIGHBOR_LATCH = 0x0000000A037D9638
BSS_CAND_PATH = 0x0000000A037DBC00
BSS_POST_FILTER_MODE = 0x0000000A037DBEC4
BSS_CAND_B_PKT = 0x0000000A038FBE60

# E7AT v5.3 thresholds (aligned to 0x40E0A2C0 / 0x40E0B048 RE + Phase-7 holdout):
SHADOW_V53_MAX_EYE_W = 0x202                    # 514 internal AF units for EYE_SUBBOX
SHADOW_V53_MAX_HEAD_W = 0x23F                   # 575 internal AF units (exact Nikon 0x40E0AA1C gate!)
SHADOW_V53_SPREAD_COHERENT_MAX = 16             # <=16 steps -> spread_tier = 1
SHADOW_V53_SPREAD_CONTOUR_MAX = 48              # 17..48 steps -> spread_tier = 2; >48 -> spread_tier = 3
SHADOW_V53_CLU_TOL_FLOOR = 0x3200               # 12,800 raw d_cal (exact Nikon 0x40E0B134 floor!)
SHADOW_V53_CLU_TOL_KNEE = 0x12C00               # 76,800 raw d_cal (exact Nikon 0x40E0B128 knee!)
SHADOW_V53_BIMODAL_FAR_BOUND = 32               # max farward pull on spread_tier == 3 (steps)
SHADOW_V53_HEAD_RESCUE_MARGIN = 8               # min nearward rescue margin on HEAD_SUBBOX (steps)
V53_DCAL_CAP = 32                               # max st<=1 cells collected & sorted in dcal_buf

E7AT_MAGIC = 0x4537
E7AT_VER_CAPTURE = 0x08
E7AT_VER_FALLBACK = 0x88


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

    def mov_x_zero(self, rd: int):
        self.emit(0xAA1F03E0 | rd, 'mov', f'x{rd}, xzr')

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

    def neg_w(self, rd: int, rm: int):
        # SUB Wd, WZR, Wm -> Capstone disassembles as 'neg wd, wm'
        self.emit(0x4B0003E0 | (rm << 16) | rd, 'neg', f'w{rd}, w{rm}')

    def mul_w(self, rd: int, rn: int, rm: int):
        self.emit(0x1B007C00 | (rm << 16) | (rn << 5) | rd, 'mul', f'w{rd}, w{rn}, w{rm}')

    def sdiv_w(self, rd: int, rn: int, rm: int):
        self.emit(0x1AC00C00 | (rm << 16) | (rn << 5) | rd, 'sdiv', f'w{rd}, w{rn}, w{rm}')

    def sdiv_x(self, rd: int, rn: int, rm: int):
        self.emit(0x9AC00C00 | (rm << 16) | (rn << 5) | rd, 'sdiv', f'x{rd}, x{rn}, x{rm}')

    def sxtw(self, rd: int, rn: int):
        self.emit(0x93407C00 | (rn << 5) | rd, 'sxtw', f'x{rd}, w{rn}')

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
        self.emit_rel(lambda pc: 0x14000000 | self._simm((self.target(target) - pc) >> 2, 26), 'b', '#')

    def bl(self, target):
        self.emit_rel(lambda pc: 0x94000000 | self._simm((self.target(target) - pc) >> 2, 26), 'bl', '#')

    def b_cond(self, cond: str, target):
        cond_map = {'eq': 0, 'ne': 1, 'hs': 2, 'lo': 3, 'hi': 8, 'ls': 9, 'ge': 10, 'lt': 11, 'gt': 12, 'le': 13}
        code = cond_map[cond]
        self.emit_rel(
            lambda pc: 0x54000000 | (self._simm((self.target(target) - pc) >> 2, 19) << 5) | code,
            f'b.{cond}', '#',
        )

    def cbz_x(self, rt: int, target):
        self.emit_rel(lambda pc: 0xB4000000 | (self._simm((self.target(target) - pc) >> 2, 19) << 5) | rt, 'cbz', f'x{rt}, #')

    def cbz_w(self, rt: int, target):
        self.emit_rel(lambda pc: 0x34000000 | (self._simm((self.target(target) - pc) >> 2, 19) << 5) | rt, 'cbz', f'w{rt}, #')

    def cbnz_w(self, rt: int, target):
        self.emit_rel(lambda pc: 0x35000000 | (self._simm((self.target(target) - pc) >> 2, 19) << 5) | rt, 'cbnz', f'w{rt}, #')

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
            raise ValueError(f'Capstone decoded {len(disassembled)} instructions, expected {len(resolved)}')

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


def build_telemetry_v53_cave(md) -> tuple:
    """Assemble E7AT v5.3 read-only Grid A (st<=1) core-overlap scanner, pair-consensus cluster,
    collapse-free midpoint, bimodal guard, 4-slot Shadow Tournament, Tap 0..4b, snapshotter, and shutter hooks."""
    asm = CheckedAsm(CAVE_VA)

    # =========================================================================
    # Helper 1a: read_grid_a_dcal(w0 = col, w1 = row) -> (w0 = d_cal, w1 = st)
    #   Pure leaf helper (ZERO stack, ZERO BL).
    #   Clobbers ONLY x0..x2, x8..x13 (preserves x3, x14..x30!).
    # =========================================================================
    # =========================================================================
    # Helper 1a: read_grid_a_dcal(w0 = col, w1 = row) -> (w0 = d_raw_cal, w1 = st)
    #   Returns unscaled calibrated defocus d_raw_cal = raw_defocus - ch_best_focus
    #   (pre-/1000 raw units matching Nikon 0x40E0B048 tol constants 0x3200 / 0x12C00;
    #   conv_dcal_to_target applies /1000 -> d_ku before BL 0x40DB76B0).
    #   Reads Bank-0 channel table via [p90 + 0x00] (matching 0x40E04840 for Grid A/B;
    #   assumes AF fine-tune offset x_opt+0x70 == 0).
    # =========================================================================
    asm.label('read_grid_a_dcal')
    asm.cmp_wi(0, 28)
    asm.b_cond('hi', 'rgad_oob')
    asm.cmp_wi(1, 16)
    asm.b_cond('hi', 'rgad_oob')

    asm.mov_x64(13, BSS_E7AT_V53)
    asm.ldr_x(8, 13, V5_OFF_TMP_GRIDA_DEF)
    asm.cbz_x(8, 'rgad_oob')
    asm.ldr_x(9, 13, V5_OFF_TMP_GRIDA_ST)
    asm.cbz_x(9, 'rgad_oob')

    asm.mov_w(10, 29)
    asm.mul_w(10, 1, 10)
    asm.add_w(10, 10, 0)                    # w10 = idx (0..492)

    asm.lsl_wi(11, 10, 1)
    asm.add_x(9, 9, 11)
    asm.ldrh(11, 9, 0)
    asm.mov_w(12, 3)
    asm.cmp_wi(11, 3)
    asm.csel_w(11, 11, 12, 'ls')            # w11 = status (0..3)

    asm.lsl_wi(12, 10, 2)
    asm.add_x(8, 8, 12)
    asm.ldr_w(9, 8, 0)                      # w9 = raw_defocus

    asm.cmp_wi(11, 3)
    asm.b_cond('eq', 'rgad_inv_keep_st')
    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)               # 0x7FFFFFFF
    asm.cmp_w(9, 12)
    asm.b_cond('eq', 'rgad_inv_keep_st')

    asm.ldr_w(8, 13, V5_OFF_TMP_CH_BIAS_FB)
    asm.ldr_x(1, 13, V5_OFF_TMP_P90)
    asm.cbz_x(1, 'rgad_have_bias')
    asm.ldr_x(1, 1, 0x00)
    asm.cbz_x(1, 'rgad_have_bias')
    asm.ldr_x(2, 13, V5_OFF_TMP_GRIDA_CH)
    asm.cbz_x(2, 'rgad_have_bias')
    asm.mov_w(12, 493)
    asm.ldrh(0, 1, 0)
    asm.cmp_w(0, 12)
    asm.csel_w(12, 0, 12, 'lo')
    asm.lsl_wi(0, 10, 1)
    asm.add_x(2, 2, 0)
    asm.ldrh(0, 2, 0)
    asm.cmp_w(0, 12)
    asm.b_cond('hs', 'rgad_have_bias')
    asm.mov_w(12, 0x3BC)
    asm.umaddl(1, 0, 12, 1)
    asm.ldr_w(8, 1, 0x50)                   # ch_best_focus

    asm.label('rgad_have_bias')
    asm.sub_w(0, 9, 8)                      # d_cal = raw - ch_best_focus
    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.sub_wi(8, 12, 1)
    asm.cmp_w(0, 12)
    asm.csel_w(0, 8, 0, 'eq')
    asm.mov_wr(1, 11)
    asm.ret()

    asm.label('rgad_oob')
    asm.mov_w(11, 3)
    asm.label('rgad_inv_keep_st')
    asm.mov_w(0, 0xFFFF)
    asm.movk_w(0, 0x7FFF, 1)
    asm.mov_wr(1, 11)
    asm.ret()

    # =========================================================================
    # Helper 1b: conv_dcal_to_target(w0 = d_raw_cal) -> w0 = T_cell (or 0x7FFFFFFF)
    #   Calls pure read-only 0x40DB76B0 writing to cave stack [sp + 0x10].
    #   100% AAPCS64-safe: preserves x3..x7, x14..x18, x30 across BL 0x40DB76B0!
    # =========================================================================
    asm.label('conv_dcal_to_target')
    asm.sub_sp(0x60)
    asm.str_x_sp(30, 0x00)
    asm.str_x_sp(3, 0x08)
    asm.str_x_sp(18, 0x18)
    asm.stp_sp(4, 5, 0x20)
    asm.stp_sp(6, 7, 0x30)
    asm.stp_sp(14, 15, 0x40)
    asm.stp_sp(16, 17, 0x50)

    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.cmp_w(0, 12)
    asm.b_cond('eq', 'cdtt_inv')

    asm.mov_x64(13, BSS_E7AT_V53)
    asm.ldr_x(1, 13, V5_OFF_TMP_LENS_DESC)
    asm.cbz_x(1, 'cdtt_inv')

    asm.mov_wr(8, 0)
    asm.mov_xr(0, 1)
    asm.mov_w_zero(9)
    asm.str_w_sp(9, 0x10)

    asm.mov_w(10, 0x4DD3)
    asm.movk_w(10, 0x1062, 1)               # 0x10624DD3 (/ 1000)
    asm.smull(8, 8, 10)
    asm.lsr_xi(9, 8, 63)
    asm.asr_xi(8, 8, 38)
    asm.add_w(1, 8, 9)                      # w1 = d_ku
    asm.add_xi_sp(2, 0x10)
    asm.bl(FW_CONV_DEFOCUS_Q8_VA)

    asm.mov_x64(13, BSS_E7AT_V53)
    asm.ldr_w_sp(8, 0x10)
    asm.ldr_w(9, 13, V5_OFF_TMP_LEAD_Q8)
    asm.add_w(8, 8, 9)
    asm.add_wi(10, 8, 0xFF)
    asm.cmp_wi(8, 0)
    asm.csel_w(8, 10, 8, 'lt')
    asm.asr_wi(8, 8, 8)
    asm.ldr_w(9, 13, V5_OFF_TMP_HCAP)
    asm.sub_w(0, 9, 8)                      # T_cell = H_cap - steps
    asm.b('cdtt_ret')

    asm.label('cdtt_inv')
    asm.mov_w(0, 0xFFFF)
    asm.movk_w(0, 0x7FFF, 1)

    asm.label('cdtt_ret')
    asm.ldp_sp(16, 17, 0x50)
    asm.ldp_sp(14, 15, 0x40)
    asm.ldp_sp(6, 7, 0x30)
    asm.ldp_sp(4, 5, 0x20)
    asm.ldr_x_sp(18, 0x18)
    asm.ldr_x_sp(3, 0x08)
    asm.ldr_x_sp(30, 0x00)
    asm.add_sp(0x60)
    asm.ret()

    # =========================================================================
    # Helper 1c: eval_grid_a_cell(w0 = col, w1 = row) -> (w0 = T_cell, w1 = st)
    #   Also stores raw d_cal in [sp+0x08] internally; returns w2 = d_cal!
    # =========================================================================
    asm.label('eval_grid_a_cell')
    asm.sub_sp(0x20)
    asm.str_x_sp(30, 0x00)
    asm.bl('read_grid_a_dcal')              # w0 = d_cal, w1 = st
    asm.str_w_sp(0, 0x08)                   # save d_cal
    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.cmp_w(0, 12)
    asm.b_cond('eq', 'egac_ret')
    asm.str_w_sp(1, 0x0C)
    asm.bl('conv_dcal_to_target')
    asm.ldr_w_sp(1, 0x0C)
    asm.label('egac_ret')
    asm.ldr_w_sp(2, 0x08)                   # w2 = d_cal
    asm.ldr_x_sp(30, 0x00)
    asm.add_sp(0x20)
    asm.ret()

    # =========================================================================
    # Helper 2: scan_box_band(w0 = top_pad, w1 = bot_pad)
    #   Scans rows r = 0..16 where [ys0 - top_pad, ys0 + bot_pad) overlaps [yb0, yb1),
    #   and cols c = USE_C0..USE_C1, calling read_grid_a_dcal(c, r).
    #   ACCEPTS st <= 1 (st in {0, 1}, matching Nikon 0x40E0A8D4 / 0x40E0B0B0!),
    #   inserting in ascending signed d_cal order into dcal_buf[0..k_valid-1] (cap 32).
    #   Records seen_st2 = 1 if st == 2.
    #   Requires x14 == BSS_E7AT_V53 on entry; preserves x3, x14..x29!
    # =========================================================================
    asm.label('scan_box_band')
    asm.sub_sp(0x30)
    asm.stp_sp(3, 15, 0x00)
    asm.stp_sp(16, 17, 0x10)
    asm.str_x_sp(30, 0x20)
    asm.str_w_sp(0, 0x28)                   # top_pad
    asm.str_w_sp(1, 0x2C)                   # bot_pad

    asm.mov_w(8, 31)
    asm.strb(8, 14, V53_OFF_TMP_R0)
    asm.strb(8, 14, V53_OFF_TMP_R1)

    asm.ldrb(3, 14, V53_OFF_TMP_USE_C1)     # w3 = end col (preserved across read_grid_a_dcal)
    asm.mov_w_zero(15)                      # w15 = r = 0..16
    asm.ldr_w(16, 14, V53_OFF_TMP_Y0_EFF)   # w16 = ys0

    asm.label('sbb_row_loop')
    asm.ldr_w_sp(8, 0x2C)                   # bot_pad
    asm.add_w(8, 16, 8)
    asm.ldr_w(9, 14, V53_OFF_TMP_YB0)
    asm.cmp_w(8, 9)
    asm.b_cond('le', 'sbb_row_next')

    asm.ldr_w_sp(8, 0x28)                   # top_pad
    asm.sub_w(8, 16, 8)
    asm.ldr_w(9, 14, V53_OFF_TMP_YB1)
    asm.cmp_w(8, 9)
    asm.b_cond('ge', 'sbb_done')

    asm.ldrb(8, 14, V53_OFF_TMP_R0)
    asm.cmp_wi(8, 31)
    asm.b_cond('ne', 'sbb_have_r0')
    asm.strb(15, 14, V53_OFF_TMP_R0)
    asm.label('sbb_have_r0')
    asm.strb(15, 14, V53_OFF_TMP_R1)

    asm.ldrb(17, 14, V53_OFF_TMP_USE_C0)    # w17 = c

    asm.label('sbb_col_loop')
    asm.cmp_w(17, 3)
    asm.b_cond('hi', 'sbb_row_next')

    asm.mov_wr(0, 17)
    asm.mov_wr(1, 15)
    asm.bl('read_grid_a_dcal')              # w0 = d_cal, w1 = st

    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.cmp_w(0, 12)
    asm.b_cond('eq', 'sbb_col_next')
    asm.cmp_wi(1, 3)
    asm.b_cond('eq', 'sbb_col_next')

    # Accept st <= 1 (matching Nikon 0x40E0A8D4 & 0x40E0B0B0!)
    asm.cmp_wi(1, 1)
    asm.b_cond('ls', 'sbb_cell_accept')
    # st == 2: record seen_st2 = 1, skip insertion
    asm.mov_w(8, 1)
    asm.strb(8, 14, V53_OFF_TMP_SEEN_ST2)
    asm.b('sbb_col_next')

    asm.label('sbb_cell_accept')
    asm.ldrb(8, 14, V53_OFF_TMP_K_VALID)
    asm.cmp_wi(8, V53_DCAL_CAP)
    asm.b_cond('hs', 'sbb_col_next')

    # Ascending signed insertion sort into BSS dcal_buf[0..k_valid]
    asm.add_xi(9, 14, V53_OFF_TMP_DCAL_BUF)
    asm.mov_wr(10, 8)                       # j = k_valid

    asm.label('sbb_ins_loop')
    asm.cbz_w(10, 'sbb_ins_store')
    asm.sub_wi(11, 10, 1)
    asm.lsl_wi(12, 11, 2)
    asm.add_x(12, 9, 12)
    asm.ldr_w(13, 12, 0)
    asm.cmp_w(13, 0)                        # signed compare dcal_buf[j-1] vs d_cal
    asm.b_cond('le', 'sbb_ins_store')
    asm.str_w(13, 12, 4)
    asm.mov_wr(10, 11)
    asm.b('sbb_ins_loop')

    asm.label('sbb_ins_store')
    asm.lsl_wi(12, 10, 2)
    asm.add_x(12, 9, 12)
    asm.str_w(0, 12, 0)
    asm.add_wi(8, 8, 1)
    asm.strb(8, 14, V53_OFF_TMP_K_VALID)

    asm.label('sbb_col_next')
    asm.add_wi(17, 17, 1)
    asm.b('sbb_col_loop')

    asm.label('sbb_row_next')
    asm.add_wi(15, 15, 1)
    asm.add_wi(16, 16, 0x120)
    asm.cmp_wi(15, 16)
    asm.b_cond('ls', 'sbb_row_loop')

    asm.label('sbb_done')
    asm.ldr_x_sp(30, 0x20)
    asm.ldp_sp(16, 17, 0x10)
    asm.ldp_sp(3, 15, 0x00)
    asm.add_sp(0x30)
    asm.ret()

    # =========================================================================
    # Helper 3: clamp_delta_i16(w0 = target_i32, w1 = h0_i32) -> w0 = i16 delta
    # =========================================================================
    asm.label('clamp_delta_i16')
    asm.mov_w(2, 0xFFFF)
    asm.movk_w(2, 0x7FFF, 1)
    asm.cmp_w(0, 2)
    asm.b_cond('ne', 'cd16_valid')
    asm.mov_w(0, 0x7FFF)
    asm.ret()
    asm.label('cd16_valid')
    asm.sub_w(0, 0, 1)
    asm.mov_w(3, 0x7FFE)
    asm.cmp_w(0, 3)
    asm.csel_w(0, 3, 0, 'gt')
    asm.movn_w(3, 0x7FFF)
    asm.cmp_w(0, 3)
    asm.csel_w(0, 3, 0, 'lt')
    asm.ret()

    # =========================================================================
    # Helper 4: nikon_pair_cluster(w0 = k_valid) -> (w0 = d_clu, w1 = clu_found, w2 = clu_rej1)
    #   Exact Nikon 0x40E0B048-style nearest >=2 pair-consensus cluster on sorted
    #   dcal_buf[0..k-1] in raw d_cal space (tol = (|v|>0x12C00) ? (|v|>>2) : 0x3200).
    #   Uses 64-bit signed accumulator + sdiv_x (zero overflow).
    #   Requires x14 == BSS_E7AT_V53 on entry; preserves x14..x29!
    # =========================================================================
    asm.label('nikon_pair_cluster')
    asm.sub_sp(0x20)
    asm.stp_sp(15, 16, 0x00)
    asm.str_x_sp(17, 0x10)

    asm.mov_wr(15, 0)                       # w15 = k (1..32)
    asm.cmp_wi(15, 2)
    asm.b_cond('lo', 'npc_not_found')

    asm.add_xi(16, 14, V53_OFF_TMP_DCAL_BUF)  # x16 = &dcal_buf[0]
    asm.mov_w_zero(3)                       # w3 = i = 0..k-1

    asm.label('npc_outer')
    asm.cmp_w(3, 15)
    asm.b_cond('hs', 'npc_not_found')

    asm.lsl_wi(8, 3, 2)
    asm.add_x(8, 16, 8)
    asm.ldr_w(9, 8, 0)                      # w9 = v_i

    # abs_vi = |v_i| -> w10
    asm.neg_w(10, 9)
    asm.cmp_wi(9, 0)
    asm.csel_w(10, 10, 9, 'lt')

    # tol = (abs_vi > 0x12C00) ? (abs_vi >> 2) : 0x3200 -> w11
    asm.mov_w(12, SHADOW_V53_CLU_TOL_KNEE & 0xFFFF)
    asm.movk_w(12, (SHADOW_V53_CLU_TOL_KNEE >> 16) & 0xFFFF, 1)
    asm.mov_w(13, SHADOW_V53_CLU_TOL_FLOOR)
    asm.asr_wi(11, 10, 2)
    asm.cmp_w(10, 12)
    asm.csel_w(11, 11, 13, 'gt')            # w11 = tol

    # Inner loop j = 0..k-1: accumulate sum64 (x17) & cnt (w12) for |d[j] - v_i| <= tol
    asm.mov_x_zero(17)                      # x17 = sum64
    asm.mov_w_zero(12)                      # w12 = cnt
    asm.mov_w_zero(2)                       # w2  = j

    asm.label('npc_inner')
    asm.cmp_w(2, 15)
    asm.b_cond('hs', 'npc_inner_done')
    asm.lsl_wi(8, 2, 2)
    asm.add_x(8, 16, 8)
    asm.ldr_w(10, 8, 0)                     # w10 = d[j]
    asm.sub_w(8, 10, 9)                     # d[j] - v_i
    asm.neg_w(13, 8)
    asm.cmp_wi(8, 0)
    asm.csel_w(8, 13, 8, 'lt')              # |d[j] - v_i|
    asm.cmp_w(8, 11)
    asm.b_cond('gt', 'npc_inner_next')
    asm.sxtw(10, 10)
    asm.add_x(17, 17, 10)                   # sum64 += sxtw(d[j])
    asm.add_wi(12, 12, 1)                   # cnt += 1
    asm.label('npc_inner_next')
    asm.add_wi(2, 2, 1)
    asm.b('npc_inner')

    asm.label('npc_inner_done')
    asm.cmp_wi(12, 2)
    asm.b_cond('hs', 'npc_found')
    asm.add_wi(3, 3, 1)
    asm.b('npc_outer')

    asm.label('npc_found')
    asm.sxtw(12, 12)
    asm.sdiv_x(0, 17, 12)                   # w0 = int32(sum64 / cnt)
    asm.mov_w(1, 1)                         # clu_found = 1
    asm.cmp_wi(3, 0)
    asm.cset_w(2, 'ne')                     # clu_rej1 = (i >= 1)
    asm.b('npc_ret')

    asm.label('npc_not_found')
    asm.mov_w(0, 0xFFFF)
    asm.movk_w(0, 0x7FFF, 1)                # 0x7FFFFFFF
    asm.mov_w_zero(1)
    asm.mov_w_zero(2)

    asm.label('npc_ret')
    asm.ldr_x_sp(17, 0x10)
    asm.ldp_sp(15, 16, 0x00)
    asm.add_sp(0x20)
    asm.ret()

    # =========================================================================
    # TAP 0: 0x40E15FBC (BL tap0_spatial_cells)
    # Displaced: mov w0, #1
    # =========================================================================
    asm.label('tap0_spatial_cells')
    asm.emit_save_context()

    asm.cbz_x(24, 'tap0_done')
    asm.cbz_x(19, 'tap0_done')
    asm.ldr_x(8, 24, 0x50)                  # U
    asm.mov_x64(9, BSS_U_CAND_A_BASE)
    asm.cmp_x(8, 9)
    asm.b_cond('ne', 'tap0_done')
    asm.mov_x64(9, BSS_CAND_B_PKT)
    asm.cmp_x(19, 9)
    asm.b_cond('eq', 'tap0_done')

    asm.mov_x64(14, BSS_E7AT_V53)
    asm.mov_x64(15, BSS_SPATIAL_CTX)

    asm.ldr_w(9, 19, 0x0C)
    asm.str_w(9, 14, V5_OFF_TMP_HCAP)
    asm.ldr_w_sp(9, 0x9C)                   # [caller_sp + 0x0C] = lead_q8
    asm.str_w(9, 14, V5_OFF_TMP_LEAD_Q8)

    asm.ldr_w(9, 19, 0x08)
    asm.mov_w(10, 0xFFFF)
    asm.movk_w(10, 0x7FFF, 1)
    asm.cmp_w(9, 10)
    asm.csel_w(9, 31, 9, 'eq')
    asm.str_w(9, 14, V5_OFF_TMP_CH_BIAS_FB)
    asm.str_x(21, 14, V5_OFF_TMP_LENS_DESC)

    asm.ldr_x(9, 15, 0x90)
    asm.str_x(9, 14, V5_OFF_TMP_P90)
    asm.ldr_x(9, 15, 0xE8)
    asm.str_x(9, 14, V5_OFF_TMP_GRIDA_DEF)
    asm.ldr_x(9, 15, 0xF0)
    asm.str_x(9, 14, V5_OFF_TMP_GRIDA_ST)
    asm.ldr_x(9, 15, 0xF8)
    asm.str_x(9, 14, V5_OFF_TMP_GRIDA_CH)

    asm.mov_w_zero(9)
    asm.strb(9, 14, V5_OFF_TMP_IS_FINE2X)
    asm.strh(9, 14, V5_OFF_TMP_OFF1160)
    asm.strb(9, 14, V53_OFF_TMP_BOX_SRC)
    asm.strh(9, 14, V53_OFF_TMP_BOX_CX)
    asm.strh(9, 14, V53_OFF_TMP_BOX_CY)
    asm.strh(9, 14, V53_OFF_TMP_BOX_W)
    asm.strh(9, 14, V53_OFF_TMP_BOX_H)
    asm.strb(9, 14, V53_OFF_TMP_K_VALID)
    asm.strb(9, 14, V53_OFF_TMP_SEEN_ST2)
    asm.strb(9, 14, V53_OFF_TMP_COL_SPAN_T)
    asm.strb(9, 14, V53_OFF_TMP_CLU_FOUND)
    asm.strb(9, 14, V53_OFF_TMP_CLU_REJ1)
    asm.strb(9, 14, V53_OFF_TMP_NEG_POL)
    asm.mov_w(9, 3)
    asm.strb(9, 14, V53_OFF_TMP_EYE_ST)
    asm.mov_w(9, 0xFFFF)
    asm.movk_w(9, 0x7FFF, 1)
    asm.str_w(9, 14, V53_OFF_TMP_EYE_DCAL)

    asm.mov_x64(9, BSS_PRE_SMOOTH_MODE)
    asm.ldrb(9, 9, 0)
    asm.and_w_imm7(9, 9)
    asm.strb(9, 14, V5_OFF_STG_PRE_MODE)

    # Read x_opt = [0xA037D9650 + 0x88]
    asm.mov_w_zero(16)                      # w16 = conf_gate
    asm.mov_w_zero(17)                      # w17 = subject_detect
    asm.mov_w_zero(3)                       # w3  = w_box
    asm.mov_w_zero(11)                      # w11 = row_shift_64
    asm.mov_w_zero(12)                      # w12 = portrait flag (orient not in {0, 3})

    asm.ldr_x(10, 15, 0x88)
    asm.cbz_x(10, 'tap0_after_opt')
    asm.ldr_w(8, 15, 0x40)                  # col_pitch
    asm.cmp_wi(8, 0)
    asm.b_cond('le', 'tap0_no_fine2x')
    asm.ldr_w(9, 15, 0x44)                  # col_w
    asm.cmp_w(8, 9)
    asm.b_cond('eq', 'tap0_no_fine2x')
    asm.sub_xi(8, 10, 0x28)                 # offset_1160
    asm.ldrh(8, 8, 0)
    asm.cmp_wi(8, 14)
    asm.b_cond('hi', 'tap0_no_fine2x')
    asm.strh(8, 14, V5_OFF_TMP_OFF1160)
    asm.mov_w(8, 1)
    asm.strb(8, 14, V5_OFF_TMP_IS_FINE2X)
    asm.label('tap0_no_fine2x')

    asm.ldr_w(17, 10, 0x148)                # subject_detect
    asm.ldr_w(11, 10, 0x64)                 # row_shift_64
    asm.ldr_w(9, 10, 0x140)                 # orient_140
    asm.and_w_imm3(8, 9)
    asm.bfi_w(16, 8, 4, 2)                  # conf_gate[5:4] = orient_140
    asm.cbz_w(9, 'tap0_after_opt')
    asm.cmp_wi(9, 3)
    asm.b_cond('eq', 'tap0_after_opt')
    asm.mov_w(12, 1)

    asm.label('tap0_after_opt')
    asm.ldr_w(10, 15, 0x4C)                 # y0
    asm.lsl_wi(9, 11, 1)
    asm.add_w(9, 9, 11)
    asm.lsl_wi(9, 9, 21)
    asm.asr_wi(9, 9, 16)
    asm.add_w(10, 10, 9)                    # y0_eff
    asm.str_w(10, 14, V53_OFF_TMP_Y0_EFF)

    asm.mov_w(9, 31)
    asm.strb(9, 14, V5_OFF_STG_EYE_COL)
    asm.strb(9, 14, V5_OFF_TMP_EYE_COL_A)
    asm.strb(9, 14, V5_OFF_STG_EYE_ROW)
    asm.strb(9, 14, V53_OFF_TMP_WIN_COL_A)
    asm.strb(9, 14, V53_OFF_TMP_WIN_ROW)

    asm.ldr_x(10, 15, 0xA0)                 # x_ipu
    asm.cbz_x(10, 'tap0_eval_cells')
    asm.ldr_w(8, 15, 0x40)
    asm.cmp_wi(8, 0)
    asm.b_cond('le', 'tap0_eval_cells')

    # Stock 0x40E09270 sub-box priority: +0x8C != 0 -> Whole; else Eye #1/#2 -> Head -> Body
    asm.ldrh(9, 10, 0x8C)
    asm.cbnz_w(9, 'tap0_try_whole')

    asm.ldr_w(9, 10, 0x14)
    asm.cmp_wi(9, 1)
    asm.b_cond('ne', 'tap0_try_eye2')
    asm.ldrsh_w(3, 10, 0x64)
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_try_head')
    asm.ldrsh_w(13, 10, 0x66)
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_try_head')
    asm.add_xi(10, 10, 0x60)
    asm.mov_w(9, 1)
    asm.cmp_wi(13, 0xC0)
    asm.cset_w(8, 'lt')
    asm.and_w(8, 8, 12)
    asm.bfi_w(16, 8, 9, 1)                  # bit 9 = eye_lt_0xc0
    asm.b('tap0_have_box')

    asm.label('tap0_try_eye2')
    asm.cmp_wi(9, 2)
    asm.b_cond('ne', 'tap0_try_head')
    asm.ldrsh_w(3, 10, 0x78)
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_try_head')
    asm.ldrsh_w(13, 10, 0x7A)
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_try_head')
    asm.add_xi(10, 10, 0x74)
    asm.mov_w(9, 1)
    asm.cmp_wi(13, 0xC0)
    asm.cset_w(8, 'lt')
    asm.and_w(8, 8, 12)
    asm.bfi_w(16, 8, 9, 1)
    asm.b('tap0_have_box')

    asm.label('tap0_try_head')
    asm.ldrsh_w(3, 10, 0x28)
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_try_body')
    asm.ldrsh_w(13, 10, 0x2A)
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_try_body')
    asm.add_xi(10, 10, 0x24)
    asm.mov_w(9, 2)
    asm.b('tap0_have_box')

    asm.label('tap0_try_whole')
    asm.ldrsh_w(3, 10, 0x8C)
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_eval_cells')
    asm.ldrsh_w(13, 10, 0x8E)
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_eval_cells')
    asm.add_xi(10, 10, 0x88)
    asm.mov_w(9, 3)
    asm.b('tap0_have_box')

    asm.label('tap0_try_body')
    asm.ldrsh_w(3, 10, 0x3C)
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'tap0_eval_cells')
    asm.ldrsh_w(13, 10, 0x3E)
    asm.cmp_wi(13, 0)
    asm.b_cond('le', 'tap0_eval_cells')
    asm.add_xi(10, 10, 0x38)
    asm.mov_w(9, 3)

    asm.label('tap0_have_box')
    asm.bfi_w(16, 9, 10, 2)                 # bits [11:10] = ipu_subbox_src
    asm.strb(9, 14, V53_OFF_TMP_BOX_SRC)
    asm.ldrsh_w(0, 10, 0x00)
    asm.ldrsh_w(1, 10, 0x02)
    asm.strh(0, 14, V53_OFF_TMP_BOX_CX)
    asm.strh(1, 14, V53_OFF_TMP_BOX_CY)
    asm.strh(3, 14, V53_OFF_TMP_BOX_W)
    asm.strh(13, 14, V53_OFF_TMP_BOX_H)

    # Map cx -> c_A_eye & c_B_eye
    asm.ldr_w(8, 15, 0x40)
    asm.ldr_w(9, 15, 0x44)
    asm.ldr_w(10, 15, 0x48)
    asm.sub_w(0, 0, 10)
    asm.asr_wi(9, 9, 1)
    asm.sub_w(0, 0, 9)
    asm.asr_wi(9, 8, 1)
    asm.add_w(0, 0, 9)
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
    asm.strb(0, 14, V5_OFF_TMP_EYE_COL_A)

    asm.ldrb(8, 14, V5_OFF_TMP_IS_FINE2X)
    asm.cbz_w(8, 'tap0_store_eye_col_b')
    asm.ldrh(9, 14, V5_OFF_TMP_OFF1160)
    asm.lsr_wi(0, 0, 1)
    asm.add_w(0, 0, 9)
    asm.mov_w(9, 28)
    asm.cmp_wi(0, 28)
    asm.csel_w(0, 0, 9, 'le')
    asm.label('tap0_store_eye_col_b')
    asm.strb(0, 14, V5_OFF_STG_EYE_COL)

    # Map cy -> r_eye & eye_strip_overlap (bit 8)
    asm.ldr_w(10, 14, V53_OFF_TMP_Y0_EFF)
    asm.sub_w(8, 1, 10)
    asm.add_wi(8, 8, 0x60)
    asm.cmp_wi(8, 0)
    asm.b_cond('gt', 'tap0_row_pos')
    asm.mov_w_zero(2)
    asm.b('tap0_row_clamped')
    asm.label('tap0_row_pos')
    asm.mov_w(9, 0x120)
    asm.sdiv_w(2, 8, 9)
    asm.mov_w(9, 16)
    asm.cmp_wi(2, 16)
    asm.csel_w(2, 2, 9, 'le')
    asm.label('tap0_row_clamped')
    asm.strb(2, 14, V5_OFF_STG_EYE_ROW)

    asm.mov_w(9, 0x120)
    asm.mul_w(8, 2, 9)
    asm.add_w(8, 10, 8)
    asm.add_wi(9, 8, 0x60)
    asm.asr_wi(12, 13, 1)
    asm.sub_w(10, 1, 12)
    asm.add_w(11, 10, 13)
    asm.cmp_w(10, 8)
    asm.csel_w(8, 10, 8, 'gt')
    asm.cmp_w(11, 9)
    asm.csel_w(9, 11, 9, 'lt')
    asm.cmp_w(8, 9)
    asm.cset_w(8, 'lt')
    asm.bfi_w(16, 8, 8, 1)                  # bit 8 = eye_strip_overlap

    # ---- Evaluate C_win and C_eye ----
    asm.label('tap0_eval_cells')
    asm.mov_x64(8, BSS_GRID_ACTUAL_WIN)
    asm.ldrh(0, 8, 0)
    asm.ldrh(1, 8, 2)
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
    asm.lsl_wi(0, 0, 1)
    asm.cmp_wi(0, 28)
    asm.b_cond('hi', 'tap0_win_oob_fine')
    asm.b_cond('eq', 'tap0_eval_win_ready')
    asm.ldr_x(8, 14, V5_OFF_TMP_GRIDA_DEF)
    asm.cbz_x(8, 'tap0_eval_win_ready')
    asm.mov_w(9, 29)
    asm.mul_w(9, 1, 9)
    asm.add_w(9, 9, 0)
    asm.add_wi(9, 9, 1)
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
    asm.mov_w(9, 31)
    asm.cmp_wi(0, 28)
    asm.csel_w(8, 0, 9, 'ls')
    asm.strb(8, 14, V53_OFF_TMP_WIN_COL_A)
    asm.cmp_wi(1, 16)
    asm.csel_w(8, 1, 9, 'ls')
    asm.strb(8, 14, V53_OFF_TMP_WIN_ROW)
    asm.bl('eval_grid_a_cell')
    asm.str_w(0, 14, V5_OFF_STG_T_CELL_WIN)
    asm.bfi_w(16, 1, 2, 2)                  # bits [3:2] = st_win

    asm.ldrb(0, 14, V5_OFF_TMP_EYE_COL_A)
    asm.ldrb(1, 14, V5_OFF_STG_EYE_ROW)
    asm.cmp_wi(0, 28)
    asm.b_cond('hi', 'tap0_probe_use_win')
    asm.cmp_wi(1, 16)
    asm.b_cond('ls', 'tap0_have_probe_xy')
    asm.label('tap0_probe_use_win')
    asm.ldrb(0, 14, V53_OFF_TMP_WIN_COL_A)
    asm.ldrb(1, 14, V53_OFF_TMP_WIN_ROW)
    asm.label('tap0_have_probe_xy')
    asm.bl('eval_grid_a_cell')              # w0 = T_eye, w1 = st_eye, w2 = d_eye_cal
    asm.str_w(0, 14, V5_OFF_STG_T_CELL_EYE)
    asm.str_w(2, 14, V53_OFF_TMP_EYE_DCAL)
    asm.strb(1, 14, V53_OFF_TMP_EYE_ST)
    asm.bfi_w(16, 1, 0, 2)                  # bits [1:0] = st_eye

    # =========================================================================
    # E7AT v5.3 Pure-Spatial 4-Slot Tournament (Slots A, B, C, D)
    # =========================================================================
    asm.ldr_x(8, 24, 0x50)                  # U
    asm.ldr_w(9, 8, 0x08)                   # w9 = stock T_raw
    asm.str_w(9, 14, V5_OFF_STG_T0_TRAW)
    asm.str_w(9, 14, V53_OFF_STG_T_NIKON_CLU)
    asm.str_w(9, 14, V53_OFF_STG_T_CORE_MED)
    asm.str_w(9, 14, V53_OFF_STG_T_BIMODAL)
    asm.str_w(9, 14, V53_OFF_STG_T_ADAPTIVE)

    # Gate 1: Subject Detection active (1 <= sd <= 7)
    asm.sub_wi(8, 17, 1)
    asm.cmp_wi(8, 6)
    asm.b_cond('ls', 'v53_chk_ipu')
    asm.mov_w(10, 1)                        # 1 = BYP_SD_INACTIVE
    asm.b('tap0_pack_finish')

    # Gate 2: Valid IPU sub-box & Grid A pitch
    asm.label('v53_chk_ipu')
    asm.ldrb(11, 14, V53_OFF_TMP_BOX_SRC)
    asm.cbz_w(11, 'v53_byp_no_box')
    asm.ldr_w(8, 15, 0x40)
    asm.cmp_wi(8, 0)
    asm.b_cond('le', 'v53_byp_no_box')
    asm.ldrsh_w(3, 14, V53_OFF_TMP_BOX_W)
    asm.cmp_wi(3, 0)
    asm.b_cond('le', 'v53_byp_no_box')
    asm.ldrsh_w(8, 14, V53_OFF_TMP_BOX_H)
    asm.cmp_wi(8, 0)
    asm.b_cond('gt', 'v53_chk_box_kind')
    asm.label('v53_byp_no_box')
    asm.mov_w(10, 2)                        # 2 = BYP_NO_IPU_BOX
    asm.b('tap0_pack_finish')

    # Gate 3: EYE (src==1) always scanned (Slot D caps <=514); HEAD (src==2 && w_box <= 0x23F=575); WHOLE/BODY bypass
    asm.label('v53_chk_box_kind')
    asm.cmp_wi(11, 1)
    asm.b_cond('eq', 'v53_scan_box')
    asm.cmp_wi(11, 2)
    asm.b_cond('ne', 'v53_byp_large')
    asm.cmp_wi(3, SHADOW_V53_MAX_HEAD_W)
    asm.b_cond('le', 'v53_scan_box')
    asm.label('v53_byp_large')
    asm.mov_w(10, 3)                        # 3 = BYP_LARGE_BODY_BOX
    asm.b('tap0_pack_finish')

    # ---- Core-Overlap + Nikon col_span Horizontal Scan ----
    asm.label('v53_scan_box')
    asm.ldrsh_w(8, 14, V53_OFF_TMP_BOX_CY)
    asm.ldrsh_w(9, 14, V53_OFF_TMP_BOX_H)
    asm.asr_wi(10, 9, 1)
    asm.sub_w(10, 8, 10)                    # yb0
    asm.add_w(11, 10, 9)                    # yb1
    asm.str_w(10, 14, V53_OFF_TMP_YB0)
    asm.str_w(11, 14, V53_OFF_TMP_YB1)

    asm.ldrsh_w(8, 14, V53_OFF_TMP_BOX_CX)
    asm.asr_wi(9, 3, 1)
    asm.sub_w(0, 8, 9)                      # w0 = xb0
    asm.add_w(1, 0, 3)                      # w1 = xb1

    # min_ov = max(1, min(col_w >> 2, w_box >> 2)) -> w2
    asm.ldr_w(9, 15, 0x44)                  # col_w
    asm.asr_wi(2, 9, 2)                     # col_w >> 2
    asm.asr_wi(8, 3, 2)                     # w_box >> 2
    asm.cmp_w(8, 2)
    asm.csel_w(2, 8, 2, 'lt')               # min(col_w>>2, w_box>>2)
    asm.mov_w(8, 1)
    asm.cmp_wi(2, 1)
    asm.csel_w(2, 8, 2, 'lt')               # min_ov >= 1

    asm.mov_w(8, 31)
    asm.strb(8, 14, V53_OFF_TMP_C0_ANY)
    asm.strb(8, 14, V53_OFF_TMP_C1_ANY)
    asm.strb(8, 14, V53_OFF_TMP_C0_CORE)
    asm.strb(8, 14, V53_OFF_TMP_C1_CORE)

    asm.ldr_w(8, 15, 0x40)                  # w8  = col_pitch
    asm.ldr_w(10, 15, 0x48)                 # w10 = x_cur = x0
    asm.mov_w_zero(11)                      # w11 = c = 0..28

    asm.label('v53_col_rng_loop')
    asm.add_w(12, 10, 9)                    # w12 = x_cur + col_w
    # ov_lo = max(xb0, x_cur) -> w13; ov_hi = min(xb1, x_cur + col_w) -> w12
    asm.cmp_w(0, 10)
    asm.csel_w(13, 0, 10, 'gt')
    asm.cmp_w(1, 12)
    asm.csel_w(12, 1, 12, 'lt')
    asm.sub_w(12, 12, 13)                   # w12 = ov_x
    asm.cmp_wi(12, 0)
    asm.b_cond('le', 'v53_col_check_done')

    # Any overlap (ov_x > 0) -> update [C0_ANY, C1_ANY]
    asm.ldrb(13, 14, V53_OFF_TMP_C0_ANY)
    asm.cmp_wi(13, 31)
    asm.b_cond('ne', 'v53_have_c0_any')
    asm.strb(11, 14, V53_OFF_TMP_C0_ANY)
    asm.label('v53_have_c0_any')
    asm.strb(11, 14, V53_OFF_TMP_C1_ANY)

    # Core overlap (ov_x >= min_ov) -> update [C0_CORE, C1_CORE]
    asm.cmp_w(12, 2)
    asm.b_cond('lt', 'v53_col_rng_next')
    asm.ldrb(13, 14, V53_OFF_TMP_C0_CORE)
    asm.cmp_wi(13, 31)
    asm.b_cond('ne', 'v53_have_c0_core')
    asm.strb(11, 14, V53_OFF_TMP_C0_CORE)
    asm.label('v53_have_c0_core')
    asm.strb(11, 14, V53_OFF_TMP_C1_CORE)
    asm.b('v53_col_rng_next')

    asm.label('v53_col_check_done')
    asm.cmp_w(10, 1)                        # if x_cur >= xb1, no further cols can overlap
    asm.b_cond('ge', 'v53_col_rng_done')

    asm.label('v53_col_rng_next')
    asm.add_wi(11, 11, 1)
    asm.add_w(10, 10, 8)
    asm.cmp_wi(11, 28)
    asm.b_cond('ls', 'v53_col_rng_loop')

    asm.label('v53_col_rng_done')
    asm.ldrb(8, 14, V53_OFF_TMP_C0_ANY)
    asm.cmp_wi(8, 31)
    asm.b_cond('ne', 'v53_calc_col_span_tier')
    # Off horizontal Grid A -> win_outside_box = 1 (if C_win valid)
    asm.ldrb(8, 14, V53_OFF_TMP_WIN_COL_A)
    asm.cmp_wi(8, 28)
    asm.b_cond('hi', 'v53_offgrid_inv')
    asm.ldrb(8, 14, V53_OFF_TMP_WIN_ROW)
    asm.cmp_wi(8, 16)
    asm.b_cond('hi', 'v53_offgrid_inv')
    asm.mov_w(8, 1)
    asm.bfi_w(16, 8, 15, 1)
    asm.label('v53_offgrid_inv')
    asm.mov_w(10, 5)                        # 5 = FALLBACK_ZERO_VALID_INVALID
    asm.b('tap0_pack_finish')

    # Compute col_span_tier = (<=2 -> 0, 3..4 -> 1, 5 -> 2, >=6 -> 3)
    asm.label('v53_calc_col_span_tier')
    asm.ldrb(9, 14, V53_OFF_TMP_C1_ANY)
    asm.sub_w(9, 9, 8)
    asm.add_wi(9, 9, 1)                     # w9 = col_span = c1_any - c0_any + 1
    asm.mov_w_zero(10)                      # tier 0 (<=2)
    asm.cmp_wi(9, 2)
    asm.b_cond('ls', 'v53_store_col_tier')
    asm.mov_w(10, 1)                        # tier 1 (3..4 Nikon MIN)
    asm.cmp_wi(9, 4)
    asm.b_cond('ls', 'v53_store_col_tier')
    asm.mov_w(10, 2)                        # tier 2 (5 Nikon Pair-Clu)
    asm.cmp_wi(9, 5)
    asm.b_cond('eq', 'v53_store_col_tier')
    asm.mov_w(10, 3)                        # tier 3 (>=6 Nikon P33-Clu)
    asm.label('v53_store_col_tier')
    asm.strb(10, 14, V53_OFF_TMP_COL_SPAN_T)

    # Select core column range first (fallback to any if C0_CORE == 31)
    asm.ldrb(8, 14, V53_OFF_TMP_C0_CORE)
    asm.cmp_wi(8, 31)
    asm.b_cond('eq', 'v53_use_any_for_t1')
    asm.ldrb(9, 14, V53_OFF_TMP_C1_CORE)
    asm.b('v53_set_t1_cols')
    asm.label('v53_use_any_for_t1')
    asm.ldrb(8, 14, V53_OFF_TMP_C0_ANY)
    asm.ldrb(9, 14, V53_OFF_TMP_C1_ANY)
    asm.label('v53_set_t1_cols')
    asm.strb(8, 14, V53_OFF_TMP_USE_C0)
    asm.strb(9, 14, V53_OFF_TMP_USE_C1)

    # Pass 1a: Tier-1 active 0x60 strips on core cols
    asm.mov_w_zero(0)
    asm.mov_w(1, 0x60)
    asm.bl('scan_box_band')
    asm.ldrb(8, 14, V53_OFF_TMP_K_VALID)
    asm.cbnz_w(8, 'v53_t1_hit')

    # Pass 1b: If core cols differed from any cols, retry Tier-1 on any cols
    asm.ldrb(8, 14, V53_OFF_TMP_C0_ANY)
    asm.ldrb(9, 14, V53_OFF_TMP_C1_ANY)
    asm.ldrb(10, 14, V53_OFF_TMP_USE_C0)
    asm.ldrb(11, 14, V53_OFF_TMP_USE_C1)
    asm.cmp_w(8, 10)
    asm.b_cond('ne', 'v53_t1_retry_any')
    asm.cmp_w(9, 11)
    asm.b_cond('eq', 'v53_run_tier2')
    asm.label('v53_t1_retry_any')
    asm.strb(8, 14, V53_OFF_TMP_USE_C0)
    asm.strb(9, 14, V53_OFF_TMP_USE_C1)
    asm.mov_w_zero(0)
    asm.mov_w(1, 0x60)
    asm.bl('scan_box_band')
    asm.ldrb(8, 14, V53_OFF_TMP_K_VALID)
    asm.cbz_w(8, 'v53_run_tier2')

    asm.label('v53_t1_hit')
    asm.mov_w_zero(10)                      # 0 = S1_ACTIVE_BOX_TIER1_ST01
    asm.b('v53_have_box_cells')

    # Pass 2a: Tier-2 gap rescue [ys0-0x60, ys0+0xC0) on core cols (if available)
    asm.label('v53_run_tier2')
    asm.ldrb(8, 14, V53_OFF_TMP_C0_CORE)
    asm.cmp_wi(8, 31)
    asm.b_cond('eq', 'v53_use_any_for_t2')
    asm.ldrb(9, 14, V53_OFF_TMP_C1_CORE)
    asm.b('v53_set_t2_cols')
    asm.label('v53_use_any_for_t2')
    asm.ldrb(8, 14, V53_OFF_TMP_C0_ANY)
    asm.ldrb(9, 14, V53_OFF_TMP_C1_ANY)
    asm.label('v53_set_t2_cols')
    asm.strb(8, 14, V53_OFF_TMP_USE_C0)
    asm.strb(9, 14, V53_OFF_TMP_USE_C1)
    asm.mov_w(0, 0x60)
    asm.mov_w(1, 0xC0)
    asm.bl('scan_box_band')
    asm.ldrb(8, 14, V53_OFF_TMP_K_VALID)
    asm.cbnz_w(8, 'v53_t2_hit')

    # Pass 2b: Retry Tier-2 on any cols if core != any
    asm.ldrb(8, 14, V53_OFF_TMP_C0_ANY)
    asm.ldrb(9, 14, V53_OFF_TMP_C1_ANY)
    asm.ldrb(10, 14, V53_OFF_TMP_USE_C0)
    asm.ldrb(11, 14, V53_OFF_TMP_USE_C1)
    asm.cmp_w(8, 10)
    asm.b_cond('ne', 'v53_t2_retry_any')
    asm.cmp_w(9, 11)
    asm.b_cond('eq', 'v53_zero_valid_fallback')
    asm.label('v53_t2_retry_any')
    asm.strb(8, 14, V53_OFF_TMP_USE_C0)
    asm.strb(9, 14, V53_OFF_TMP_USE_C1)
    asm.mov_w(0, 0x60)
    asm.mov_w(1, 0xC0)
    asm.bl('scan_box_band')
    asm.ldrb(8, 14, V53_OFF_TMP_K_VALID)
    asm.cbz_w(8, 'v53_zero_valid_fallback')

    asm.label('v53_t2_hit')
    asm.mov_w(10, 7)                        # 7 = S1_ACTIVE_TIER2_GAP_RESCUED
    asm.b('v53_have_box_cells')

    # Zero valid st<=1 cells -> fallback reason 4 (seen st==2) vs 5 (all invalid)
    asm.label('v53_zero_valid_fallback')
    asm.ldrb(8, 14, V53_OFF_TMP_SEEN_ST2)
    asm.cbnz_w(8, 'v53_fb_low_snr')
    asm.and_w_imm3(8, 16)
    asm.cmp_wi(8, 2)
    asm.b_cond('eq', 'v53_fb_low_snr')
    asm.mov_w(10, 5)
    asm.b('v53_chk_win_outside_only')
    asm.label('v53_fb_low_snr')
    asm.mov_w(10, 4)

    asm.label('v53_chk_win_outside_only')
    asm.ldrb(8, 14, V53_OFF_TMP_WIN_COL_A)
    asm.cmp_wi(8, 28)
    asm.b_cond('hi', 'tap0_pack_finish')
    asm.ldrb(9, 14, V53_OFF_TMP_WIN_ROW)
    asm.cmp_wi(9, 16)
    asm.b_cond('hi', 'tap0_pack_finish')
    asm.ldrb(11, 14, V53_OFF_TMP_C0_ANY)
    asm.cmp_w(8, 11)
    asm.b_cond('lo', 'v53_mark_win_out_fb')
    asm.ldrb(11, 14, V53_OFF_TMP_C1_ANY)
    asm.cmp_w(8, 11)
    asm.b_cond('hi', 'v53_mark_win_out_fb')
    asm.ldrb(11, 14, V53_OFF_TMP_R0)
    asm.cmp_wi(11, 31)
    asm.b_cond('eq', 'v53_mark_win_out_fb')
    asm.cmp_w(9, 11)
    asm.b_cond('lo', 'v53_mark_win_out_fb')
    asm.ldrb(11, 14, V53_OFF_TMP_R1)
    asm.cmp_w(9, 11)
    asm.b_cond('ls', 'tap0_pack_finish')
    asm.label('v53_mark_win_out_fb')
    asm.mov_w(8, 1)
    asm.bfi_w(16, 8, 15, 1)
    asm.b('tap0_pack_finish')

    # ---- Active Box Has 1 <= k_valid <= 32 Sorted st<=1 d_cal Cells ----
    asm.label('v53_have_box_cells')
    asm.str_w_sp(10, 0x80)                  # save s1_reason (0 or 7)

    # Check win_outside_box against full Nikon overlapping bounds [C0_ANY..C1_ANY, R0..R1]
    asm.ldrb(8, 14, V53_OFF_TMP_WIN_COL_A)
    asm.cmp_wi(8, 28)
    asm.b_cond('hi', 'v53_after_win_out')
    asm.ldrb(9, 14, V53_OFF_TMP_WIN_ROW)
    asm.cmp_wi(9, 16)
    asm.b_cond('hi', 'v53_after_win_out')
    asm.ldrb(11, 14, V53_OFF_TMP_C0_ANY)
    asm.cmp_w(8, 11)
    asm.b_cond('lo', 'v53_set_win_out')
    asm.ldrb(11, 14, V53_OFF_TMP_C1_ANY)
    asm.cmp_w(8, 11)
    asm.b_cond('hi', 'v53_set_win_out')
    asm.ldrb(11, 14, V53_OFF_TMP_R0)
    asm.cmp_w(9, 11)
    asm.b_cond('lo', 'v53_set_win_out')
    asm.ldrb(11, 14, V53_OFF_TMP_R1)
    asm.cmp_w(9, 11)
    asm.b_cond('ls', 'v53_after_win_out')
    asm.label('v53_set_win_out')
    asm.mov_w(8, 1)
    asm.bfi_w(16, 8, 15, 1)

    asm.label('v53_after_win_out')
    asm.ldrb(17, 14, V53_OFF_TMP_K_VALID)   # w17 = k (1..32, preserved across helpers!)

    # 1. Compute collapse-free exact median d_med (64-bit exact midpoint for even k!)
    asm.add_xi(9, 14, V53_OFF_TMP_DCAL_BUF)
    asm.lsr_wi(8, 17, 1)                    # w8 = k >> 1
    asm.and_w_imm1(10, 17)                  # w10 = k & 1
    asm.cbnz_w(10, 'v53_med_odd')
    # Even k >= 2: d_med = (sxtw(d[(k>>1)-1]) + sxtw(d[k>>1])) >> 1
    asm.sub_wi(11, 8, 1)
    asm.lsl_wi(11, 11, 2)
    asm.add_x(11, 9, 11)
    asm.ldr_w(12, 11, 0)                    # d[(k>>1)-1]
    asm.ldr_w(13, 11, 4)                    # d[k>>1]
    asm.sxtw(12, 12)
    asm.sxtw(13, 13)
    asm.add_x(12, 12, 13)
    asm.asr_xi(0, 12, 1)                    # w0 = exact midpoint
    asm.b('v53_med_have')
    asm.label('v53_med_odd')
    asm.lsl_wi(8, 8, 2)
    asm.add_x(8, 9, 8)
    asm.ldr_w(0, 8, 0)                      # d[k>>1]
    asm.label('v53_med_have')
    asm.str_w(0, 14, V53_OFF_TMP_D_MED)
    asm.bl('conv_dcal_to_target')           # w0 = T_core_med (Slot B)
    asm.str_w(0, 14, V53_OFF_STG_T_CORE_MED)

    # 2. Compute Slot A (Nikon 0x40E0B048-style Nearest Pair-Consensus Cluster)
    asm.mov_wr(0, 17)
    asm.bl('nikon_pair_cluster')            # w0 = d_clu, w1 = clu_found, w2 = clu_rej1
    asm.strb(1, 14, V53_OFF_TMP_CLU_FOUND)
    asm.strb(2, 14, V53_OFF_TMP_CLU_REJ1)
    asm.cbnz_w(1, 'v53_clu_convert')
    # Fallback when no >=2 pair exists: C_eye if st_eye <= 1 & valid, else d_med
    asm.ldrb(8, 14, V53_OFF_TMP_EYE_ST)
    asm.cmp_wi(8, 1)
    asm.b_cond('hi', 'v53_clu_use_med')
    asm.ldr_w(0, 14, V53_OFF_TMP_EYE_DCAL)
    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.cmp_w(0, 12)
    asm.b_cond('ne', 'v53_clu_convert')
    asm.label('v53_clu_use_med')
    asm.ldr_w(0, 14, V53_OFF_TMP_D_MED)
    asm.label('v53_clu_convert')
    asm.bl('conv_dcal_to_target')           # w0 = T_clu (Slot A)
    asm.str_w(0, 14, V53_OFF_STG_T_NIKON_CLU)

    # 3. Compute T_near, T_far, spread_tier (w15), and mount-polarity flag neg_pol
    asm.mov_w_zero(15)                      # spread_tier = 0 (k == 1)
    asm.cmp_wi(17, 1)
    asm.b_cond('ls', 'v53_slot_c')

    asm.ldr_w(0, 14, V53_OFF_TMP_DCAL_BUF)  # d[0] (nearest)
    asm.bl('conv_dcal_to_target')
    asm.str_w(0, 14, V53_OFF_TMP_T_NEAR)

    asm.sub_wi(8, 17, 1)
    asm.lsl_wi(8, 8, 2)
    asm.add_xi(9, 14, V53_OFF_TMP_DCAL_BUF)
    asm.add_x(9, 9, 8)
    asm.ldr_w(0, 9, 0)                      # d[k-1] (farthest)
    asm.bl('conv_dcal_to_target')
    asm.str_w(0, 14, V53_OFF_TMP_T_FAR)

    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.cmp_w(0, 12)
    asm.b_cond('eq', 'v53_slot_c')
    asm.ldr_w(8, 14, V53_OFF_TMP_T_NEAR)    # w8 = T_near, w0 = T_far
    asm.cmp_w(8, 12)
    asm.b_cond('eq', 'v53_slot_c')

    # neg_pol = 1 iff T_near < T_far (signed), so s(T) = (neg_pol ? -T : T) has s(near) >= s(far)
    asm.cmp_w(8, 0)
    asm.cset_w(10, 'lt')
    asm.strb(10, 14, V53_OFF_TMP_NEG_POL)

    asm.sub_w(9, 8, 0)
    asm.sub_w(10, 0, 8)
    asm.cmp_wi(9, 0)
    asm.csel_w(9, 10, 9, 'lt')              # |T_near - T_far|
    asm.mov_w(15, 1)
    asm.cmp_wi(9, SHADOW_V53_SPREAD_COHERENT_MAX)
    asm.b_cond('le', 'v53_slot_c')
    asm.mov_w(15, 2)
    asm.cmp_wi(9, SHADOW_V53_SPREAD_CONTOUR_MAX)
    asm.b_cond('le', 'v53_slot_c')
    asm.mov_w(15, 3)

    # 4. Compute Slot C (d_v53_bimodal_guard):
    #    - spread_tier == 0: T_clu (Slot A)
    #    - spread_tier in {1, 2}: T_core_med (Slot B)
    #    - spread_tier == 3:
    #        * if clu_rej1 == 1: T_clu (1-cell near twig rejected!)
    #        * else if clu_found == 1:
    #            if s(T_clu) > s(T_raw): T_clu (recover P33 background leak!)
    #            else: clamp farward pull to max 32 steps from T_raw in s-space
    #        * else (k==2 bimodal no pair): clamp T_core_med to [s(T_raw)-32, s(T_raw)] in s-space
    asm.label('v53_slot_c')
    asm.bfi_w(16, 15, 6, 2)                 # conf_gate[7:6] = spread_tier

    asm.cbnz_w(15, 'v53_c_nz')
    asm.ldr_w(8, 14, V53_OFF_STG_T_NIKON_CLU)
    asm.b('v53_c_store')

    asm.label('v53_c_nz')
    asm.cmp_wi(15, 3)
    asm.b_cond('eq', 'v53_c_bimodal')
    asm.ldr_w(8, 14, V53_OFF_STG_T_CORE_MED)
    asm.b('v53_c_store')

    asm.label('v53_c_bimodal')
    asm.ldrb(9, 14, V53_OFF_TMP_CLU_REJ1)
    asm.cbnz_w(9, 'v53_c_use_clu')

    asm.ldr_w(10, 14, V5_OFF_STG_T0_TRAW)   # w10 = T_raw
    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.cmp_w(10, 12)
    asm.b_cond('eq', 'v53_c_use_clu')       # if T_raw invalid, use T_clu directly

    asm.ldrb(11, 14, V53_OFF_TMP_NEG_POL)   # w11 = neg_pol (0 or 1)
    # s_raw = neg_pol ? -T_raw : T_raw -> w10
    asm.neg_w(12, 10)
    asm.cmp_wi(11, 0)
    asm.csel_w(10, 12, 10, 'ne')            # w10 = s(T_raw)

    asm.ldrb(9, 14, V53_OFF_TMP_CLU_FOUND)
    asm.cbz_w(9, 'v53_c_bim_nopair')

    # clu_found == 1: w8 = T_clu, convert to s(T_clu) -> w9
    asm.ldr_w(8, 14, V53_OFF_STG_T_NIKON_CLU)
    asm.neg_w(12, 8)
    asm.cmp_wi(11, 0)
    asm.csel_w(9, 12, 8, 'ne')              # w9 = s(T_clu)
    asm.cmp_w(9, 10)
    asm.b_cond('gt', 'v53_c_store')         # s(T_clu) > s(T_raw) -> keep T_clu!
    # Clamp s_target = max(s(T_clu), s(T_raw) - 32)
    asm.sub_wi(12, 10, SHADOW_V53_BIMODAL_FAR_BOUND)
    asm.cmp_w(9, 12)
    asm.csel_w(9, 12, 9, 'lt')
    asm.neg_w(12, 9)
    asm.cmp_wi(11, 0)
    asm.csel_w(8, 12, 9, 'ne')
    asm.b('v53_c_store')

    asm.label('v53_c_bim_nopair')
    # clu_found == 0 on bimodal (e.g. k==2): clamp s(T_med) into [s(T_raw) - 32, s(T_raw)]
    asm.ldr_w(8, 14, V53_OFF_STG_T_CORE_MED)
    asm.neg_w(12, 8)
    asm.cmp_wi(11, 0)
    asm.csel_w(9, 12, 8, 'ne')              # w9 = s(T_med)
    asm.cmp_w(9, 10)
    asm.csel_w(9, 10, 9, 'gt')              # min(s(T_med), s(T_raw))
    asm.sub_wi(12, 10, SHADOW_V53_BIMODAL_FAR_BOUND)
    asm.cmp_w(9, 12)
    asm.csel_w(9, 12, 9, 'lt')              # max(..., s(T_raw) - 32)
    asm.neg_w(12, 9)
    asm.cmp_wi(11, 0)
    asm.csel_w(8, 12, 9, 'ne')
    asm.b('v53_c_store')

    asm.label('v53_c_use_clu')
    asm.ldr_w(8, 14, V53_OFF_STG_T_NIKON_CLU)

    asm.label('v53_c_store')
    asm.str_w(8, 14, V53_OFF_STG_T_BIMODAL)

    # 5. Compute Slot D (d_v53_adaptive):
    #    - EYE (src==1) && w_box <= 514 -> Slot C (T_bimodal)
    #    - HEAD (src==2) && w_box <= 575 (0x23F):
    #        * spread_tier == 1 -> Slot B (T_core_med)
    #        * else if clu_found == 1 && (clu_rej1 == 1 || s(T_clu) > s(T_raw) + 8) -> Slot A (T_clu)
    #        * else -> stock T_raw
    #    - Otherwise -> stock T_raw
    asm.ldrb(9, 14, V53_OFF_TMP_BOX_SRC)
    asm.ldrsh_w(3, 14, V53_OFF_TMP_BOX_W)
    asm.cmp_wi(9, 1)
    asm.b_cond('ne', 'v53_d_chk_head')
    asm.cmp_wi(3, SHADOW_V53_MAX_EYE_W)
    asm.b_cond('gt', 'v53_d_traw')
    asm.ldr_w(8, 14, V53_OFF_STG_T_BIMODAL)
    asm.b('v53_d_store')

    asm.label('v53_d_chk_head')
    asm.cmp_wi(9, 2)
    asm.b_cond('ne', 'v53_d_traw')
    asm.cmp_wi(3, SHADOW_V53_MAX_HEAD_W)
    asm.b_cond('gt', 'v53_d_traw')
    asm.cmp_wi(15, 1)
    asm.b_cond('eq', 'v53_d_use_med')
    asm.ldrb(9, 14, V53_OFF_TMP_CLU_FOUND)
    asm.cbz_w(9, 'v53_d_traw')
    asm.ldrb(9, 14, V53_OFF_TMP_CLU_REJ1)
    asm.cbnz_w(9, 'v53_d_use_clu')

    # Check s(T_clu) > s(T_raw) + 8 (rescuing col_span >= 6 P33 background leaks)
    asm.ldr_w(10, 14, V5_OFF_STG_T0_TRAW)
    asm.mov_w(12, 0xFFFF)
    asm.movk_w(12, 0x7FFF, 1)
    asm.cmp_w(10, 12)
    asm.b_cond('eq', 'v53_d_use_clu')
    asm.ldr_w(8, 14, V53_OFF_STG_T_NIKON_CLU)
    asm.ldrb(11, 14, V53_OFF_TMP_NEG_POL)
    asm.neg_w(12, 10)
    asm.cmp_wi(11, 0)
    asm.csel_w(10, 12, 10, 'ne')            # s(T_raw)
    asm.neg_w(12, 8)
    asm.cmp_wi(11, 0)
    asm.csel_w(9, 12, 8, 'ne')              # s(T_clu)
    asm.add_wi(10, 10, SHADOW_V53_HEAD_RESCUE_MARGIN)
    asm.cmp_w(9, 10)
    asm.b_cond('gt', 'v53_d_store')         # w8 = T_clu wins!
    asm.b('v53_d_traw')

    asm.label('v53_d_use_med')
    asm.ldr_w(8, 14, V53_OFF_STG_T_CORE_MED)
    asm.b('v53_d_store')

    asm.label('v53_d_use_clu')
    asm.ldr_w(8, 14, V53_OFF_STG_T_NIKON_CLU)
    asm.b('v53_d_store')

    asm.label('v53_d_traw')
    asm.ldr_w(8, 14, V5_OFF_STG_T0_TRAW)

    asm.label('v53_d_store')
    asm.str_w(8, 14, V53_OFF_STG_T_ADAPTIVE)
    asm.ldr_w_sp(10, 0x80)                  # restore w10 = s1_reason (0 or 7)

    # ---- Pack conf_gate & v53_box_byte ----
    asm.label('tap0_pack_finish')
    asm.bfi_w(16, 10, 12, 3)                # bits [14:12] = s1_reason (0..7)
    asm.strh(16, 14, V5_OFF_STG_CONF_GATE)

    # v53_box_byte = min(k_valid,15)[3:0] | is_fine2x[4] | col_span_tier[6:5] | clu_rej_near1[7]
    asm.ldrb(8, 14, V53_OFF_TMP_K_VALID)
    asm.mov_w(9, 15)
    asm.cmp_wi(8, 15)
    asm.csel_w(8, 8, 9, 'ls')
    asm.ldrb(9, 14, V5_OFF_TMP_IS_FINE2X)
    asm.bfi_w(8, 9, 4, 1)
    asm.ldrb(9, 14, V53_OFF_TMP_COL_SPAN_T)
    asm.bfi_w(8, 9, 5, 2)
    asm.ldrb(9, 14, V53_OFF_TMP_CLU_REJ1)
    asm.bfi_w(8, 9, 7, 1)
    asm.strb(8, 14, V53_OFF_STG_BOX_BYTE)

    asm.mov_w(8, 1)
    asm.strb(8, 14, V5_OFF_STG_TAP0_VALID)

    asm.label('tap0_done')
    asm.emit_restore_context()
    asm.emit(TAP0_ORIG, 'mov', 'w0, #1')
    asm.ret()

    # =========================================================================
    # TAP 1: 0x40E14D2C (BL tap1_temporal_exit)
    # =========================================================================
    asm.label('tap1_temporal_exit')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V53)

    asm.and_w_imm7f(14, 21)
    asm.strb(14, 10, V5_OFF_STG_WIN_CAP)
    asm.and_w_imm1(13, 27)
    asm.strb(13, 10, V5_OFF_STG_STATE_IDX)

    asm.cbz_x(9, 'tap1_no_u')
    asm.ldr_w(12, 9, 8)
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
    # =========================================================================
    asm.label('tap2_deadband_q')
    asm.emit(TAP2_ORIG, 'str', 'w8, [sp, #0x20]')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V53)
    asm.str_w(8, 10, V5_OFF_STG_Q_SCALED)
    asm.mov_w(11, 1)
    asm.strb(11, 10, V5_OFF_STG_Q_VALID)
    asm.emit_restore_context()
    asm.ret()

    # =========================================================================
    # TAP 3: 0x40E104E0 (BL tap3_solver_commit)
    # =========================================================================
    asm.label('tap3_solver_commit')
    asm.emit(TAP3_ORIG, 'str', 'w9, [x20, #0x10]')
    asm.emit_save_context()
    asm.cbz_x(20, 'tap3_done')

    asm.mov_x64(8, BSS_E7AT_V53)

    asm.ldrh(9, 8, V5_OFF_SOLVER_SEQ)
    asm.add_wi(9, 9, 1)
    asm.and_w_imm_ffff(9, 9)
    asm.cbnz_w(9, 'tap3_seq_nonzero')
    asm.mov_w(9, 1)
    asm.label('tap3_seq_nonzero')
    asm.strh(9, 8, V5_OFF_SOLVER_SEQ)

    asm.ldrb(10, 8, V5_OFF_COMMITTED_SLOT)
    asm.eor_w_imm1(10, 10)
    asm.and_w_imm1(10, 10)
    asm.lsl_wi(11, 10, 6)
    asm.add_xi(12, 8, V5_SLOT0_OFF)
    asm.add_x(12, 12, 11)
    asm.strh(9, 12, SLOT_SOLVER_SEQ)

    asm.mov_x64(13, BSS_ENG1_LENS_POS)
    asm.ldr_w(13, 13, 0)
    asm.str_w(13, 12, SLOT_H0)

    asm.mov_x64(14, BSS_PHOTO_SOLVER_CTX)
    asm.mov_w_zero(17)
    asm.ldr_x(16, 14, 0x30)
    asm.cbz_x(16, 'tap3_store_fq8')
    asm.ldrh(15, 16, 2)
    asm.cbz_w(15, 'tap3_store_fq8')
    asm.cmp_wi(15, 0x2D4)
    asm.cset_w(17, 'lo')
    asm.label('tap3_store_fq8')
    asm.strb(17, 12, SLOT_F_LT_2D4)

    asm.mov_w(0, 0xFFFF)
    asm.movk_w(0, 0x7FFF, 1)
    asm.ldr_x(16, 14, 0x58)
    asm.cbz_x(16, 'tap3_conv_tavg')
    asm.ldr_w(0, 16, 0x44)
    asm.label('tap3_conv_tavg')
    asm.mov_wr(1, 13)
    asm.bl('clamp_delta_i16')
    asm.strh(0, 12, SLOT_D_TAVG)

    asm.ldrb(16, 8, V5_OFF_STG_TAP1_VALID)
    asm.cbz_w(16, 'tap3_no_tap1')
    asm.mov_w_zero(16)
    asm.strb(16, 8, V5_OFF_STG_TAP1_VALID)
    asm.ldr_w(17, 8, V5_OFF_STG_T_RAW)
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
    asm.movk_w(17, 0x7FFF, 1)
    asm.mov_w(15, 0x7FFF)
    asm.strh(15, 12, SLOT_D_TRAW)
    asm.label('tap3_after_tap1')

    asm.mov_w_zero(16)
    asm.strb(16, 8, V5_OFF_STG_Q_VALID)

    asm.ldrb(14, 20, 3)
    asm.and_w_imm_f(14, 14)
    asm.strb(14, 12, SLOT_DB_SUB)

    asm.ldrb(15, 20, 4)
    asm.and_w_imm7(15, 15)
    asm.strb(15, 12, SLOT_DRV_DEC)

    asm.ldr_w(0, 20, 0x0C)
    asm.mov_wr(1, 13)
    asm.bl('clamp_delta_i16')
    asm.strh(0, 12, SLOT_D_TDRV)

    asm.ldrb(16, 8, V5_OFF_STG_TAP0_VALID)
    asm.cbz_w(16, 'tap3_no_tap0')
    asm.mov_w_zero(16)
    asm.strb(16, 8, V5_OFF_STG_TAP0_VALID)

    for src_off, dst_off in (
        (V5_OFF_STG_T_CELL_EYE, SLOT_D_CELL_EYE),
        (V5_OFF_STG_T_CELL_WIN, SLOT_D_CELL_WIN),
        (V53_OFF_STG_T_NIKON_CLU, SLOT_D_V53_CLU),
        (V53_OFF_STG_T_CORE_MED, SLOT_D_V53_MED),
        (V53_OFF_STG_T_BIMODAL, SLOT_D_V53_BIM),
        (V53_OFF_STG_T_ADAPTIVE, SLOT_D_V53_ADAPT),
    ):
        asm.ldr_w(0, 8, src_off)
        asm.mov_wr(1, 13)
        asm.bl('clamp_delta_i16')
        asm.strh(0, 12, dst_off)

    asm.ldrh(15, 8, V5_OFF_STG_CONF_GATE)
    asm.strh(15, 12, SLOT_CONF_GATE)
    asm.ldrb(15, 8, V53_OFF_STG_BOX_BYTE)
    asm.strb(15, 12, SLOT_V53_BOX_BYTE)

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
    asm.mov_wr(0, 17)
    asm.mov_wr(1, 13)
    asm.bl('clamp_delta_i16')
    asm.strh(0, 12, SLOT_D_V53_CLU)
    asm.strh(0, 12, SLOT_D_V53_MED)
    asm.strh(0, 12, SLOT_D_V53_BIM)
    asm.strh(0, 12, SLOT_D_V53_ADAPT)
    asm.mov_w(15, (6 << 12) | 0x000F)
    asm.strh(15, 12, SLOT_CONF_GATE)
    asm.mov_w_zero(15)
    asm.strb(15, 12, SLOT_V53_BOX_BYTE)

    asm.mov_x64(16, BSS_PRE_SMOOTH_MODE)
    asm.ldrb(16, 16, 0)
    asm.mov_w(15, 0x03FF)
    asm.bfi_w(15, 16, 10, 3)

    asm.label('tap3_finish_eye_info')
    asm.ldrb(16, 12, SLOT_F_LT_2D4)
    asm.bfi_w(15, 16, 13, 1)
    asm.ldrb(16, 8, V5_OFF_DEDUP_CNT)
    asm.bfi_w(15, 16, 14, 2)
    asm.strh(15, 12, SLOT_GRID_EYE_INFO)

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

    asm.dmb_ish()
    asm.strb(10, 8, V5_OFF_COMMITTED_SLOT)
    asm.dmb_ish()
    asm.mov_w(14, 1)
    asm.strb(14, 8, V5_OFF_HAS_COMMITTED)

    asm.label('tap3_done')
    asm.emit_restore_context()
    asm.ret()

    # =========================================================================
    # TAP 4a / 4b: Motor Dedup Counters
    # =========================================================================
    asm.label('tap4a_dedup_hit')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V53)
    asm.ldrb(11, 10, V5_OFF_DEDUP_CNT)
    asm.add_wi(11, 11, 1)
    asm.strb(11, 10, V5_OFF_DEDUP_CNT)
    asm.mov_w(11, 1)
    asm.strb(11, 10, V5_OFF_DEDUP_LAST)
    asm.emit_restore_context()
    asm.emit(TAP4A_ORIG, 'mov', 'w0, #1')
    asm.ret()

    asm.label('tap4b_dedup_pass')
    asm.emit(TAP4B_ORIG, 'ldr', 'w8, [x19]')
    asm.emit_save_context()
    asm.mov_x64(10, BSS_E7AT_V53)
    asm.mov_w_zero(11)
    asm.strb(11, 10, V5_OFF_DEDUP_LAST)
    asm.emit_restore_context()
    asm.ret()

    # =========================================================================
    # Subroutine: e7at_snapshot(x8 = dst_48b_ptr, w9 = version_byte 0x08/0x88)
    #   100% AAPCS64-safe: preserves x4..x7, x16..x18, x30 across
    #   BL 0x4117A320 (which calls BL 0x40CA5260 -> BL 0x40C16984).
    # =========================================================================
    asm.label('e7at_snapshot')
    asm.sub_sp(0x40)
    asm.str_x_sp(30, 0x00)
    asm.str_x_sp(18, 0x08)
    asm.mov_xr(16, 8)
    asm.mov_wr(17, 9)
    asm.stp_sp(16, 17, 0x10)
    asm.stp_sp(4, 5, 0x20)
    asm.stp_sp(6, 7, 0x30)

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
    asm.ldp_sp(16, 17, 0x10)                # restore dst_48b_ptr & ver after external BL!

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
    asm.strb(15, 16, 0x2F)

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

    asm.mov_x64(8, BSS_E7AT_V53)
    asm.ldrb(9, 8, V5_OFF_HAS_COMMITTED)
    asm.cbz_w(9, 'snap_no_solver_yet')
    asm.dmb_ish()

    asm.ldrb(9, 8, V5_OFF_COMMITTED_SLOT)
    asm.dmb_ish()
    asm.and_w_imm1(9, 9)
    asm.lsl_wi(9, 9, 6)
    asm.add_xi(10, 8, V5_SLOT0_OFF)
    asm.add_x(10, 10, 9)

    asm.ldrh(11, 10, SLOT_SOLVER_SEQ)
    asm.strh(11, 16, 0x06)
    asm.ldr_w(11, 10, SLOT_H0)
    asm.str_w(11, 16, 0x0C)

    for slot_off, pkt_off in (
        (SLOT_D_TRAW, 0x10),
        (SLOT_D_TAVG, 0x12),
        (SLOT_D_TDRV, 0x14),
        (SLOT_D_CELL_EYE, 0x16),
        (SLOT_D_CELL_WIN, 0x18),
        (SLOT_D_V53_CLU, 0x1A),
        (SLOT_D_V53_MED, 0x1C),
        (SLOT_D_V53_BIM, 0x1E),
        (SLOT_D_V53_ADAPT, 0x20),
        (SLOT_CONF_GATE, 0x22),
        (SLOT_GRID_WIN_ACT, 0x26),
        (SLOT_GRID_SEED_FLG, 0x28),
    ):
        asm.ldrh(11, 10, slot_off)
        asm.strh(11, 16, pkt_off)

    asm.ldrh(11, 10, SLOT_GRID_EYE_INFO)
    asm.ldrb(12, 8, V5_OFF_DEDUP_CNT)
    asm.bfi_w(11, 12, 14, 2)
    asm.strh(11, 16, 0x24)

    asm.ldrb(11, 10, SLOT_WIN_CAP_BYTE)
    asm.strb(11, 16, 0x2A)
    asm.ldrb(11, 10, SLOT_V53_BOX_BYTE)
    asm.strb(11, 16, 0x2B)

    asm.ldrb(14, 10, SLOT_DB_SUB)
    asm.and_w_imm_f(14, 14)
    asm.ldrb(15, 10, SLOT_DRV_DEC)
    asm.bfi_w(14, 15, 4, 3)
    asm.b('snap_finish_live_bytes')

    asm.label('snap_no_solver_yet')
    asm.mov_w_zero(11)
    asm.strh(11, 16, 0x06)
    asm.strb(11, 16, 0x2A)
    asm.strb(11, 16, 0x2B)

    asm.mov_x64(12, BSS_ENG1_LENS_POS)
    asm.ldr_w(12, 12, 0)
    asm.str_w(12, 16, 0x0C)

    asm.mov_w(13, 0x7FFF)
    for pkt_off in (0x10, 0x12, 0x14, 0x16, 0x18, 0x1A, 0x1C, 0x1E, 0x20):
        asm.strh(13, 16, pkt_off)

    asm.mov_w(13, (6 << 12) | 0x000F)
    asm.strh(13, 16, 0x22)
    asm.mov_w(13, 0x03FF)
    asm.strh(13, 16, 0x24)
    asm.mov_w(13, 0x1FFF)
    asm.strh(13, 16, 0x26)
    asm.mov_w(13, 0x03FF)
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
    asm.strb(14, 16, 0x2D)

    asm.mov_x64(12, BSS_PHOTO_PDAF_PKT)
    asm.ldrb(14, 12, 0x04)
    asm.strb(14, 16, 0x2C)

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
    asm.strb(14, 16, 0x2E)

    asm.ldp_sp(6, 7, 0x30)
    asm.ldp_sp(4, 5, 0x20)
    asm.ldr_x_sp(18, 0x08)
    asm.ldr_x_sp(30, 0x00)
    asm.add_sp(0x40)
    asm.ret()

    # =========================================================================
    # Shutter Hooks A, B, C (identical to v5.2, ver = 0x08 / 0x88)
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
        require(0 <= cursor <= lo <= hi <= len(base), f'{label}: invalid span ({lo:#x}, {hi:#x})')
        require(base[cursor:lo] == candidate[cursor:lo],
                f'{label}: unexpected byte diff outside declared spans in [{cursor:#x}, {lo:#x})')
        cursor = hi
    require(base[cursor:] == candidate[cursor:],
            f'{label}: unexpected trailing byte diff in [{cursor:#x}, {len(base):#x})')


def verify_bss_window_unreferenced(eg: bytes, require):
    seg_off = 0x401680E0 - EG_BASE_VA
    bss_phys_off, bss_sz, bss_va = struct.unpack_from('<QQQ', eg, seg_off)
    attr_insn = struct.unpack_from('<I', eg, 0x4016136C - EG_BASE_VA)[0]
    require(
        bss_phys_off == 0x2FB000 and bss_va == 0xA02AFB000 and bss_sz == 0x0208E000 and attr_insn == 0x321E07E3,
        'Unexpected stock .bss segment descriptor @ 0x401680E0',
    )
    require(bss_va <= BSS_E7AT_V53 and BSS_E7AT_V53 + 0x1000 <= bss_va + bss_sz,
            'BSS_E7AT_V53 outside boot-zeroed .bss range')
    for off in range(0, len(eg) - 8, 4):
        q = struct.unpack_from('<Q', eg, off)[0]
        require(not (0xA04B80000 <= q < 0xA04B89000),
                f'Unexpected 64-bit literal reference {q:#x} in reserved BSS window at eg+{off:#x}')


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
    ap.add_argument('--toolkit', type=Path, default=WORKSPACE / 'NikonFirmwarePatch-v0.5.1',
                    help='Path to NikonFirmwarePatch v0.5.1 toolkit')
    ap.add_argument('--mode', choices=('stock',), default='stock',
                    help='Strictly read-only stock mode only (0 AF control mutations)')
    ap.add_argument('--version', default='04.35', help='Output version NN.NN (default: 04.35)')
    ap.add_argument('--tag', default='t8', help='Internal revision suffix: lowercase letter + digit (default: t8)')
    ap.add_argument('--output', type=Path, default=WORKSPACE / 'build' / 'telemetry-v53-stock-0435',
                    help='Output directory (must not exist)')
    args = ap.parse_args()

    firmware_path = args.firmware.resolve()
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
    import verify as nfp_verify

    require(args.mode == 'stock', 'E7AT v5.3 permits --mode stock ONLY (read-only shadow mode)')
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
    cave_bytes, labels, cave_listing = build_telemetry_v53_cave(md)
    require(len(cave_bytes) <= CAVE_CAP_BYTES,
            f'Telemetry v5.3 code cave overflow: {len(cave_bytes)} > {CAVE_CAP_BYTES}')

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
    hook_audit_lines = ['=== Hook Call Sites & Boot Text Loader (E7AT v5.3 Read-Only Pure-Spatial 4-Slot Tournament) ===']
    for name, site_va, site_off, orig_word, is_bl, target_lbl in hook_specs:
        inc = find_incoming_branches(eg, site_va)
        if site_va == TAP0_VA:
            require(len(inc) == 0, f'{name} @ {site_va:#x} must have 0 incoming branches')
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

    img = Image(eg)
    img.put(CAVE_EG_OFF, cave_bytes, 'af-telemetry-v53: E7AT v5.3 code cave', expect_zero=True)
    for name, site_va, site_off, orig_bytes, patch_bytes, _ in hook_patches:
        img.put(site_off, patch_bytes, f'af-telemetry-v53: {name} (0x{site_va:08X})', expect=orig_bytes)
    img.put(LOADER_SITE_OFF, loader_words, f'af-telemetry-v53: text copy ceiling 0x{LOADER_CEIL_VA:08X}',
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

    telemetry_spans = [
        (CAVE_EG_OFF, CAVE_EG_OFF + len(cave_bytes)),
        (LOADER_SITE_OFF, LOADER_SITE_OFF + 8),
    ] + [(site_off, site_off + 4) for _, _, site_off, _, _, _ in hook_patches]
    identity_spans = [
        (0xEB29FC, 0xEB2A08),
        (0x14EAA90, 0x14EAA98),
        (len(eg) - 11, len(eg) - 3),
        (len(eg) - 2, len(eg)),
    ]
    verify_exact_diff_spans(eg, decoded_eg, telemetry_spans + identity_spans, 'E7AT v5.3 stock vs stock EG', require)

    output_dir.mkdir(parents=True)
    bin_name = 'Z_8_' + args.version.replace('.', '') + '.bin'
    bin_path = output_dir / bin_name
    bin_path.write_bytes(packet)

    disasm_report = '\n'.join(hook_audit_lines) + '\n\n=== E7AT v5.3 Code Cave Disassembly (0x40BC0000) ===\n' + cave_listing + '\n'
    (output_dir / 'telemetry_v53_disassembly_audit.txt').write_text(disasm_report, encoding='utf-8')

    sha_lines = [
        f'{sha(packet)}  {bin_name}',
        f'{sha(result_eg)}  {module_name}',
    ]
    (output_dir / 'SHA256SUMS.txt').write_text('\n'.join(sha_lines) + '\n', encoding='utf-8')

    summary = dict(
        status='BUILT_AND_LOCALLY_VERIFIED',
        patch='E7AT_v53_AF_Telemetry_CoreOverlap_PairClu_4Slot_ShadowTournament_ReadOnly',
        schema_version=8,
        tool='af_telemetry_v53_build (100% Read-Only Shadow Mode)',
        mode=args.mode,
        version=args.version,
        tag=args.tag,
        runtime_identity=f'{args.version}.{args.tag}',
        module_name=module_name,
        input_firmware=firmware_path.name,
        input_sha256=sha(raw),
        input_identity=input_identity,
        output_firmware=bin_name,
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
            isolated_bss_window=f'{BSS_E7AT_V53:#x}..{BSS_E7AT_V53 + 0x3FF:#x}',
            payload_format='E7AT v5.3 (48 bytes @ AFInfo2[12..59], magic=0x4537, ver=0x08/0x88, <HBB2H2i9h4H6B)',
            shadow_tournament_rules=dict(
                scanner='Core horizontal overlap ov_x >= min(col_w>>2, w_box>>2) (fallback ov_x>0), Tier-1 0x60 strips -> Tier-2 gap rescue, st <= 1 included (K_CAP=32), ascending d_cal sort',
                slotA_d_v53_nikon_clu='Nikon 0x40E0B048-style nearest >=2 pair-consensus cluster mean (tol = (|d|>0x12C00)?(|d|>>2):0x3200)',
                slotB_d_v53_core_med='Collapse-free core-overlap exact median P50_exact (64-bit exact midpoint for even k)',
                slotC_d_v53_bimodal_guard='P50_exact on spread<=48; pair-consensus + <=32-step polarity-invariant farward bound on spread>48',
                slotD_d_v53_adaptive='EYE<=514 -> Slot C; HEAD<=575 (0x23F) -> P50 on sp1, Slot A rescue on clu_rej1 or >8-step P33 background leak, else T_raw',
            ),
            hooks=[
                dict(name=n, site_va=hex(sva), orig=ob.hex(), patched=pb.hex(), target_va=hex(tva))
                for n, sva, _, ob, pb, tva in hook_patches
            ],
        ),
    )
    (output_dir / 'BUILD_MANIFEST.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')

    print(f'Built {bin_path}')
    print(f'  Mode        : {args.mode} (100% Read-Only Pure-Spatial 4-Slot Shadow Tournament)')
    print(f'  Identity    : {args.version}.{args.tag}')
    print(f'  Cave usage  : {len(cave_bytes)} / {CAVE_CAP_BYTES} bytes @ 0x{CAVE_VA:08X}')
    print(f'  SHA-256     : {summary["output_sha256"]}')
    print('  CRC checks  : outer=0x0000, EG=0x0000, exact-span byte diff audit=PASS')


if __name__ == '__main__':
    main()
