#!/usr/bin/env python3
"""Decode E7AT v1, v2, v3, v4, v5, v5.1 (v6), v5.2 (v7) & v5.3 (v8) 48-byte internal AF telemetry from Nikon Z8 .NEF / .JPG bursts.

Zero mandatory third-party dependencies (includes a fast native TIFF/EXIF/MakerNote
parser for both .NEF and .JPG). If OpenCV (`cv2`) and `numpy` are installed and
`--sharpness` is passed, also measures optical Tenengrad sharpness inside the AF box.
"""
import argparse
import csv
from datetime import datetime
import math
from pathlib import Path
import statistics
import struct
import sys

sys.dont_write_bytecode = True

E7AT_MAGIC = 0x4537
E7AT_V1_FMT = '<HBBI7i2H4Bi'
E7AT_V2_FMT = '<HBBI6iI2H4Bh2B'
E7AT_V3_FMT = '<HBB2H7ihH4BH2B'
E7AT_V4_FMT = '<HBB2H6ihHbB2H6B'
E7AT_V5_FMT = '<HBB2H2i9h4H6B'
E7AT_V51_FMT = '<HBB2H2i9h4H6B'
E7AT_V52_FMT = '<HBB2H2i9h4H6B'
E7AT_V53_FMT = '<HBB2H2i9h4H6B'
assert struct.calcsize(E7AT_V1_FMT) == 48, f'Unexpected E7AT v1 size: {struct.calcsize(E7AT_V1_FMT)}'
assert struct.calcsize(E7AT_V2_FMT) == 48, f'Unexpected E7AT v2 size: {struct.calcsize(E7AT_V2_FMT)}'
assert struct.calcsize(E7AT_V3_FMT) == 48, f'Unexpected E7AT v3 size: {struct.calcsize(E7AT_V3_FMT)}'
assert struct.calcsize(E7AT_V4_FMT) == 48, f'Unexpected E7AT v4 size: {struct.calcsize(E7AT_V4_FMT)}'
assert struct.calcsize(E7AT_V5_FMT) == 48, f'Unexpected E7AT v5 size: {struct.calcsize(E7AT_V5_FMT)}'
assert struct.calcsize(E7AT_V51_FMT) == 48, f'Unexpected E7AT v5.1 size: {struct.calcsize(E7AT_V51_FMT)}'
assert struct.calcsize(E7AT_V52_FMT) == 48, f'Unexpected E7AT v5.2 size: {struct.calcsize(E7AT_V52_FMT)}'
assert struct.calcsize(E7AT_V53_FMT) == 48, f'Unexpected E7AT v5.3 size: {struct.calcsize(E7AT_V53_FMT)}'

# Exact 80-entry AF channel descriptor table from Z8 C 3.11 (eg2070_0311b0.bi @ +0x4CF3708)
AF_CHANNEL_NAMES = {
    0: '5PN0-S',   1: '5PN0-E',   2: '5PN1-S',   3: '5PN1-E',
    4: '5PN2-S',   5: '5PN2-E',   6: '5PN0A-S',  7: '5PN0A-E',
    8: '5PN1A-S',  9: '5PN1A-E',  10: '5PN2A-S', 11: '5PN2A-E',
    12: '4PN2-S',  13: '4PN2-E',  14: '3PIN2-S', 15: '3PIN2-E',
    16: '4PRN1-S', 17: '4PRN1-E', 18: '4PRN2-S', 19: '4PRN2-E',
    20: '4PRN12S', 21: '4PRN12E', 22: '4PRN22S', 23: '4PRN22E',
    24: '5PPLS-S', 25: '5PPLS-E', 26: '3PN2-S',  27: '3PN2-E',
    28: '3PN0-S',  29: '3PN0-E',  30: '3PN1-S',  31: '3PN1-E',
    32: '3PRN1-S', 33: '3PRN1-E', 34: '3PNA1-S', 35: '3PNA1-E',
    36: '5PMN1-S', 37: '5PMN1-E', 38: '5PMA1-S', 39: '3PMA1-E',
    40: '3PPLS-S', 41: '3PPLS-E', 42: '3PRN2-S', 43: '3PRN2-E',
    44: '5PNO1-S', 45: '5PNO1-E', 46: '5PNO2-S', 47: '5PNO2-E',
    48: '5PNP1-S', 49: '5PNP1-E', 50: '5PNP2-S', 51: '5PNP2-E',
    52: '5PN1L-S', 53: '5PN1L-E', 54: '5PN1B-S', 55: '5PN1B-E',
    56: '5PFIX1-S', 57: '5PFIX1-S2', 58: '5PFIX2-S', 59: '5PFIX2-S2',
    60: '3PFIX1-S', 61: '3PFIX1-S2', 62: '3PFIX2-S', 63: '3PFIX2-S2',
    64: '5PMou1-S', 65: '5PMou1-E', 66: '5PMou2-S', 67: '5PMou2-E',
    68: '5PEy11-S', 69: '5PEy11-E', 70: '5PEy21-S', 71: '5PEy21-E',
    72: '5PEy12-S', 73: '5PEy12-E', 74: '5PEy22-S', 75: '5PEy22-E',
    76: '5PEyM1-S', 77: '5PEyM1-E', 78: '5PEyM2-S', 79: '5PEyM2-E',
    89: 'UNLOCKED',
}

UNLOCK_REASONS = {
    0x00: 'NONE',
    0xBE: 'CONTRAST_3PT_STEP',
    0xE9: 'HOLD_TIMER_EXPIRED',
    0xEA: 'LOCK_LOST',
    0xEB: 'NO_CONSENSUS',
    0xEC: 'RANGE_LIMIT',
    0xFF: 'INIT_RESET',
}

MOUNT_NAMES = {0: 'UNKNOWN', 1: 'Z_NATIVE', 2: 'Z_THIRD_PARTY', 3: 'FTZ_F_MOUNT'}

# E7AT v3 Photo / Stills AF (mode == 3) opcode & state tables (verified @ 0x40E0E530 & 0x41067xxx)
DRIVE_OPCODES = {
    0: 'NONE',
    1: 'INIT_1',
    2: 'INIT_IDLE',
    3: 'STEP_TO_TARGET',
    4: 'STEP_CLAMPED',
    5: 'SPEED_DRIVE',
    6: 'ABS_TARGET',
    7: 'PULSE_DRIVE',
    8: 'SCAN_DRIVE',
    9: 'WOBBLE_SCAN',
    10: 'STOP',
}

DEADBAND_SUBSTATES = {
    0: 'IN_DEADBAND_HOLD',
    1: 'STATIC_ERR_DRIVE',
    2: 'VEL_PRED_LEAD',
    3: 'TRACK_FOLLOW_3',
    4: 'TRACK_FOLLOW_4',
    5: 'TRACK_FOLLOW_5',
    7: 'SERVO_STOP_IDLE',
    15: 'BYPASS',
}

PHOTO_FOCUS_STATUS = {
    0: 'IDLE',
    1: 'DRIVING',
    2: 'IN_FOCUS_LOCKED',
    3: 'LOST_OR_WAIT',
}

SPATIAL_BRANCH_NAMES = {
    0: 'PRIMARY_CELL',
    1: 'NEIGHBOR_3X3_1',
    2: 'NEIGHBOR_3X3_2',
    3: 'NEIGHBOR_3X3_3',
    4: 'NEIGHBOR_5X5_4',
    5: 'STEP_LATCH_5',
    6: 'STEP_LATCH_6',
    7: 'NONE',
}

CAND_PATH_NAMES = {
    0: 'NONE',
    1: 'CAND_A_1',
    2: 'CAND_A_2',
    3: 'CAND_A_3',
    4: 'CAND_B_FALLBACK',
}

IPU_SUBBOX_NAMES = {
    0: 'NONE',
    1: 'EYE_SUBBOX',
    2: 'HEAD_SUBBOX',
    3: 'WHOLE_OR_BODY',
}

S1_REASON_NAMES = {
    0: 'S1_ACTIVE_EYE_CELL',
    1: 'BYP_NOT_BIRDS',
    2: 'BYP_NO_IPU_BOX',
    3: 'BYP_LARGE_BODY_BOX',
    4: 'FALLBACK_EYE_MED_SNR',
    5: 'FALLBACK_EYE_INVALID',
    6: 'BYP_NO_TAP0',
}

S1_V51_REASON_NAMES = {
    0: 'S1_ACTIVE_EYE_CELL',
    1: 'BYP_SD_INACTIVE',
    2: 'BYP_NO_IPU_BOX',
    3: 'BYP_LARGE_BODY_BOX',
    4: 'FALLBACK_EYE_MED_SNR',
    5: 'FALLBACK_EYE_INVALID',
    6: 'BYP_NO_TAP0',
}

TWIN_MODE_NAMES = {
    0: 'SINGLE_OR_WIDE',
    1: 'TWIN_KEPT_EYE',
    2: 'TWIN_MAX_PICKED_TWIN',
    3: 'TWIN_RESCUED_LOW_SNR',
}

S1_V52_REASON_NAMES = {
    0: 'S1_ACTIVE_BOX_TIER1_ST0',
    1: 'BYP_SD_INACTIVE',
    2: 'BYP_NO_IPU_BOX',
    3: 'BYP_LARGE_BODY_BOX',
    4: 'FALLBACK_ZERO_ST0_LOW_SNR',
    5: 'FALLBACK_ZERO_ST0_INVALID',
    6: 'BYP_NO_TAP0',
    7: 'S1_ACTIVE_TIER2_GAP_RESCUED',
}

S1_V53_REASON_NAMES = {
    0: 'S1_ACTIVE_BOX_TIER1_ST01',
    1: 'BYP_SD_INACTIVE',
    2: 'BYP_NO_IPU_BOX',
    3: 'BYP_LARGE_BODY_BOX',
    4: 'FALLBACK_ZERO_ST01_LOW_SNR',
    5: 'FALLBACK_ZERO_ST01_INVALID',
    6: 'BYP_NO_TAP0',
    7: 'S1_ACTIVE_TIER2_GAP_RESCUED',
}

COL_SPAN_TIER_NAMES = {
    0: 'LE2_COLS',
    1: 'C3_4_MIN',
    2: 'C5_PAIR_CLU',
    3: 'GE6_P33_CLU',
}

SPREAD_TIER_NAMES = {
    0: 'SINGLE_OR_NONE',
    1: 'COHERENT_LE16',
    2: 'CONTOUR_17_48',
    3: 'BIMODAL_GT48',
}

ORIENT_140_NAMES = {
    0: 'HORIZ_0',
    1: 'VERT_90',
    2: 'VERT_270',
    3: 'HORIZ_180',
}

# Nikon Z8 AFInfo2 v0400 AFAreaMode codes (verified against ExifTool Nikon.pm & Z8 captures)
AF_AREA_NAMES = {
    0xC0: 'Pinpoint',
    0xC1: 'Single-Point',
    0xC3: 'Wide-S',
    0xC4: 'Wide-L',
    0xC5: 'Wide-L(People)',
    0xC6: 'Wide-L(Animal)',
    0xC7: 'Auto-Area',
    0xC8: 'Auto-Area(People)',
    0xC9: 'Auto-Area(Animal)',
    0xCC: 'Dynamic-S',
    0xCD: 'Dynamic-M',
    0xCE: 'Dynamic-L',
    0xCF: '3D-Tracking',
    0xD0: 'Wide-C1',
    0xD1: 'Wide-C2',
}

# Nikon Z8 ShotInfo 0806 SettingsZ8 codes
A1_NAMES = {0: 'Release', 1: 'Focus'}
A3_MOTION_NAMES = {0: 'Erratic', 1: 'Steady'}
VR_NAMES = {0: 'Off', 1: 'Normal(1)', 2: 'Sport(2)'}
SUBJECT_DETECT_NAMES = {0: 'Off', 1: 'Auto', 2: 'People', 3: 'Animal', 4: 'Vehicle', 5: 'Birds', 6: 'Airplanes'}

TABLE_SERIAL = bytes.fromhex(
    'c1bf6d0d59c5139d83616b4fc77f3d3d5359e3c7e92f95a7951fdf7f2b29c70d'
    'df07ef71893d133d3b13fb0d89c1651fb30d6b29e3fbefa36b477f9535a7474f'
    'c7f1599535112961f13db32b0d4389c19d9d8965f1e9dfbf3d7f5397e5e99517'
    '1d3d8bfbc7e367a707f171a753b52989e52ba71729e94fc5656d6bef0d89492f'
    'b34353651d49a3138959ef6bef651d0b5913e34f9db329432b071d95595947fb'
    'e5e961472f357f177fef7f959571d3a30b71a3ad0b3bb5fba3bf4f831dade92f'
    '7165a3e507353d0db5e9e5473b9def35a3bfb3df53d397534971073561712f43'
    '2f11df1797fb953b7f6bd325bfadc7c5c5b58bef2fd3076b25499525496d71c7'
)
TABLE_COUNTER = bytes.fromhex(
    'a7bcc9ad91df85e5d478d517467c294c4d03e925681186b3bdf76f6122a22634'
    '2abe1e4614689d4418c240f47e5f1bad0b94b667b40be1ea959c66dce75d6c05'
    'dad5df7aeff6db1f824cc06847a1bdee3950564adddfa5f8c6daca90ca01429d'
    '8b0c7343750594de24b38034e52cdc9b3fca3345d0db5ff552c321dae222726b'
    '3ed05ba8878c065d0fdd091993d0b9fc8b0f8460331c9b45f1f0a3943a127733'
    '4d4478283c9efd655716946bfb59d0c82236dbd2639843a1048786f7a626bbd6'
    '594dbf6a2eaa2befe678b64ee02fdc7cbe5719327e2ad0b8ba29003c527da849'
    '3b2deb2549faa3aa39a7c5a7501136fbc6674af5a512657eb0dfaf4eb3617f2f'
)

TIFF_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8}


def unpack_nikon_note(data: bytes, serial: int, counter: int) -> bytearray:
    a = TABLE_SERIAL[serial & 255]
    c0, c1, c2, c3 = (counter & 0xFFFFFFFF).to_bytes(4, 'little')
    b = TABLE_COUNTER[c0 ^ c1 ^ c2 ^ c3]
    plain = bytearray(data)
    for i in range(4, len(plain)):
        b = (b + a * (0x60 + i - 4)) & 255
        plain[i] ^= b
    return plain


def locate_tiff_base(fp) -> tuple:
    fp.seek(0)
    head = fp.read(16)
    if head[:2] in (b'II', b'MM'):
        endian = '<' if head[:2] == b'II' else '>'
        magic = struct.unpack_from(endian + 'H', head, 2)[0]
        if magic == 42:
            return 0, endian
    if head[:2] == b'\xFF\xD8':
        fp.seek(2)
        while True:
            marker_hdr = fp.read(4)
            if len(marker_hdr) < 4 or marker_hdr[0] != 0xFF:
                break
            marker = marker_hdr[1]
            if marker == 0xDA:
                break
            seg_len = struct.unpack('>H', marker_hdr[2:4])[0]
            seg_start = fp.tell()
            if marker == 0xE1 and seg_len >= 14:
                exif_hdr = fp.read(8)
                if exif_hdr[:6] == b'Exif\x00\x00' and exif_hdr[6:8] in (b'II', b'MM'):
                    tiff_base = seg_start + 6
                    endian = '<' if exif_hdr[6:8] == b'II' else '>'
                    return tiff_base, endian
            fp.seek(seg_start + seg_len - 2)
    raise ValueError('No valid TIFF / Exif header found')


def read_ifd_entries(fp, base: int, ifd_rel_off: int, endian: str) -> dict:
    fp.seek(base + ifd_rel_off)
    raw_cnt = fp.read(2)
    if len(raw_cnt) < 2:
        return {}
    count = struct.unpack(endian + 'H', raw_cnt)[0]
    table = fp.read(count * 12)
    entries = {}
    for i in range(count):
        chunk = table[i * 12:(i + 1) * 12]
        if len(chunk) < 12:
            break
        tag, typ, cnt = struct.unpack_from(endian + 'HHI', chunk, 0)
        val_raw = chunk[8:12]
        unit = TIFF_TYPE_SIZES.get(typ, 1)
        total_bytes = cnt * unit
        if total_bytes <= 4:
            data_off = None
            inline = val_raw[:total_bytes]
        else:
            rel = struct.unpack(endian + 'I', val_raw)[0]
            data_off = base + rel
            inline = None
        entries[tag] = (typ, cnt, total_bytes, inline, data_off)
    return entries


def read_entry_bytes(fp, entry: tuple) -> bytes:
    _, _, total_bytes, inline, data_off = entry
    if inline is not None:
        return inline
    fp.seek(data_off)
    return fp.read(total_bytes)


def read_entry_str(fp, entry: tuple) -> str:
    return read_entry_bytes(fp, entry).split(b'\x00', 1)[0].decode('ascii', 'replace').strip()


def read_entry_u32(fp, entry: tuple, endian: str) -> int:
    typ, _, _, _, _ = entry
    raw = read_entry_bytes(fp, entry)
    if typ == 3 and len(raw) >= 2:
        return struct.unpack_from(endian + 'H', raw, 0)[0]
    if len(raw) >= 4:
        return struct.unpack_from(endian + 'I', raw, 0)[0]
    return 0


def read_entry_rational(fp, entry: tuple, endian: str) -> float:
    raw = read_entry_bytes(fp, entry)
    if len(raw) >= 8:
        num, den = struct.unpack_from(endian + 'II', raw, 0)
        return (num / den) if den else 0.0
    return 0.0


def find_nef_preview_jpeg(fp, tiff_base: int, endian: str, ifd0: dict) -> tuple:
    best = (0, 0)
    if 0x014A in ifd0:
        raw = read_entry_bytes(fp, ifd0[0x014A])
        n = len(raw) // 4
        sub_offs = struct.unpack(endian + f'{n}I', raw[:n * 4])
        for rel in sub_offs:
            sub = read_ifd_entries(fp, tiff_base, rel, endian)
            if 0x0201 in sub and 0x0202 in sub:
                j_off = read_entry_u32(fp, sub[0x0201], endian)
                j_len = read_entry_u32(fp, sub[0x0202], endian)
                if j_len > best[1]:
                    best = (tiff_base + j_off, j_len)
    return best


def measure_box_tenengrad(path: Path, fp, tiff_base: int, endian: str, ifd0: dict, af_box: dict) -> float:
    import cv2
    import numpy as np

    if af_box.get('af_w', 0) <= 0 or af_box.get('af_h', 0) <= 0:
        return 0.0
    if path.suffix.lower() in ('.jpg', '.jpeg'):
        buf = np.fromfile(str(path), dtype=np.uint8)
    else:
        j_off, j_len = find_nef_preview_jpeg(fp, tiff_base, endian, ifd0)
        if j_len <= 0:
            return 0.0
        fp.seek(j_off)
        buf = np.frombuffer(fp.read(j_len), dtype=np.uint8)
    img = cv2.imdecode(buf, cv2.IMREAD_GRAYSCALE)
    if img is None:
        return 0.0
    ih, iw = img.shape[:2]
    vis_w = float(af_box.get('vis_w') or af_box['af_w'])
    vis_h = float(af_box.get('vis_h') or af_box['af_h'])
    ax = float(af_box['af_x']) - (float(af_box['af_w']) - vis_w) * 0.5
    ay = float(af_box['af_y']) - (float(af_box['af_h']) - vis_h) * 0.5
    sx = iw / vis_w
    sy = ih / vis_h
    cx = ax * sx
    cy = ay * sy
    bw = max(24.0, af_box['box_w'] * sx)
    bh = max(24.0, af_box['box_h'] * sy)
    x0 = max(0, int(round(cx - bw * 0.5)))
    x1 = min(iw, int(round(cx + bw * 0.5)))
    y0 = max(0, int(round(cy - bh * 0.5)))
    y1 = min(ih, int(round(cy + bh * 0.5)))
    if x1 - x0 < 8 or y1 - y0 < 8:
        return 0.0
    roi = img[y0:y1, x0:x1].astype(np.float32)
    gx = cv2.Sobel(roi, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(roi, cv2.CV_32F, 0, 1, ksize=3)
    return round(float(np.mean(gx * gx + gy * gy)), 2)


def parse_photo(path: Path, compute_sharpness: bool = False) -> dict:
    row = {
        'file': path.name,
        'timestamp': '',
        'epoch_s': 0.0,
        'firmware': '',
        'shutter_count': 0,
        'burst_tag': 0,
        'burst_shot': 0,
        'iso': 0,
        'shutter_s': '',
        'fnumber': 0.0,
        'focal_mm': 0.0,
        'lens_model': '',
        'focus_mode': '',
        'af_mode_byte': '',
        'af_area_code': '',
        'af_area_name': '',
        'focus_result': '',
        'af_w': 0, 'af_h': 0, 'af_x': 0, 'af_y': 0, 'box_w': 0, 'box_h': 0,
        'lens_dist_code': '', 'lens_reported_m': '',
        'a1': '', 'a3_occlusion': '', 'a3_motion': '', 'a6_af_activation': '',
        'subject_detect': '', 'vr_actual': '', 'menu_vr': '',
        'has_e7at': 0,
        'e7at_ver': '',
        'ring_slot': '',
        'mount': '',
        'af_seq': '',
        'lens_pkt_seq': '',
        'hw_lens_enc': '',
        'drive_age_ms': '',
        'drive_ring_slot': '',
        'lens_pos_at_drive': '',
        'travel_since_drive': '',
        'drive_target_pos': '',
        'servo_cmd_step': '',
        'drive_opcode': '',
        'drive_opcode_name': '',
        'pdaf_defocus': '',
        'pdaf_defocus_q8': '',
        'pdaf_final_def': '',
        'pdaf_rel_span': '',
        'pdaf_contrast_span': '',
        'target_velocity': '',
        'lock_flag': '',
        'af_focus_status': '',
        'af_focus_status_name': '',
        'lock_hold_bit': '',
        'range_limit_state': '',
        'locked_channel': '',
        'channel_name': '',
        'deadband_substate': '',
        'deadband_substate_name': '',
        'drive_decision_mode': '',
        'pred_mode': '',
        'hybrid_mode': '',
        'eng1_active_bit': '',
        'eng2_active_bit': '',
        'pdaf_detect_status': '',
        'master_af_seq': '',
        'lens_pos_0': '',
        'lens_pos_prev': '',
        'delta_pos': '',
        'live_pos_lag_01': '',
        'pdaf_target': '',
        'pdaf_corr': '',
        'eng2_defocus': '',
        'hold_frames': '',
        'unlock_reason_hex': '',
        'unlock_reason': '',
        'servo_dir': '',
        'same_sign_cnt': '',
        'drive_state': '',
        'master_status': '',
        'latched_target': '',
        'solver_seq': '',
        'h0_at_solver': '',
        't_raw_spatial': '',
        't_avg_temporal': '',
        'raw_drive_target_pos': '',
        't_shadow_s2': '',
        'shadow_delta_steps': '',
        'spatial_pull_steps': '',
        'temporal_shift_steps': '',
        'q_scaled': '',
        'f_q8_gate': '',
        'win_cap': '',
        'avg_cnt': '',
        'jump_bypass': '',
        'tap1_state_idx': '',
        'box_col': '',
        'box_row': '',
        'win_col': '',
        'win_row': '',
        'actual_win_col': '',
        'actual_win_row': '',
        'area_seed_col': '',
        'area_seed_row': '',
        'eye_col': '',
        'eye_row': '',
        'eye_vs_win_overridden': '',
        'win_minus_eye_row': '',
        'grid_cell_overridden': '',
        'spatial_sel_branch': '',
        'spatial_sel_name': '',
        'bird_latch_bit': '',
        'cand_path': '',
        'cand_path_name': '',
        'cand_b_q_div4096': '',
        'post_mode': '',
        'dedup_hit_last': '',
        'dedup_cnt_mod16': '',
        'dedup_cnt_mod4': '',
        'shadow_s2_held': '',
        'shadow_hold_cnt_mod16': '',
        'd_cell_eye': '',
        'd_cell_win': '',
        'd_cell_above': '',
        'd_cell_below': '',
        't_cell_eye': '',
        't_cell_win': '',
        't_cell_above': '',
        't_cell_below': '',
        'st_cell_eye': '',
        'st_cell_win': '',
        'st_cell_above': '',
        'st_cell_below': '',
        'win_minus_eye_steps': '',
        't_shadow_s1': '',
        'shadow_s1_delta_steps': '',
        's1_reason': '',
        's1_reason_name': '',
        'ipu_subbox_src': '',
        'ipu_subbox_src_name': '',
        'eye_lt_0xc0': '',
        'eye_strip_overlap': '',
        'dilate_gate_active': '',
        'pre_smooth_mode': '',
        'f_lt_2d4': '',
        'd_cell_twin': '',
        't_cell_twin': '',
        'st_cell_twin': '',
        'twin_mode': '',
        'twin_mode_name': '',
        'is_fine2x': '',
        'eye_col_a_lsb': '',
        'twin_dir_pos': '',
        'eye_col_b_fine': '',
        'twin_col_b_fine': '',
        'd_s1_single': '',
        'd_s1_twin': '',
        'd_s1_gsafe': '',
        'd_s1_smooth': '',
        't_s1_single': '',
        't_s1_twin': '',
        't_s1_twin_gsafe': '',
        't_s1_sim_smooth': '',
        'gsafe_hold_cnt': '',
        'gsafe_held': '',
        'gsafe_anc_ok': '',
        'd_box_near_st0': '',
        'd_box_p25_st0': '',
        'd_box_med_st0': '',
        'd_v52_adaptive': '',
        't_box_near_st0': '',
        't_box_p25_st0': '',
        't_box_med_st0': '',
        't_v52_adaptive': '',
        'k_st0': '',
        'spread_tier': '',
        'spread_tier_name': '',
        'orient_140': '',
        'orient_140_name': '',
        'win_outside_box': '',
        'ipu_fresh': '',
        'ipu_frame_mod4': '',
        'd_v53_nikon_clu': '',
        'd_v53_core_med': '',
        'd_v53_bimodal_guard': '',
        'd_v53_adaptive': '',
        't_v53_nikon_clu': '',
        't_v53_core_med': '',
        't_v53_bimodal_guard': '',
        't_v53_adaptive': '',
        'k_valid_st01': '',
        'col_span_tier': '',
        'col_span_tier_name': '',
        'clu_rejected_near1': '',
        'box_tenengrad': '',
    }

    with path.open('rb') as fp:
        tiff_base, endian = locate_tiff_base(fp)
        fp.seek(tiff_base + 4)
        ifd0_off = struct.unpack(endian + 'I', fp.read(4))[0]
        ifd0 = read_ifd_entries(fp, tiff_base, ifd0_off, endian)

        if 0x0131 in ifd0:
            row['firmware'] = read_entry_str(fp, ifd0[0x0131])

        if 0x8769 not in ifd0:
            return row
        exif_off = read_entry_u32(fp, ifd0[0x8769], endian)
        exif = read_ifd_entries(fp, tiff_base, exif_off, endian)

        dt_str = read_entry_str(fp, exif[0x9003]) if 0x9003 in exif else ''
        subsec = read_entry_str(fp, exif[0x9291]) if 0x9291 in exif else '00'
        if dt_str:
            row['timestamp'] = f'{dt_str}.{subsec}'
            try:
                dt = datetime.strptime(dt_str, '%Y:%m:%d %H:%M:%S')
                frac = float('0.' + ''.join(ch for ch in subsec if ch.isdigit()))
                row['epoch_s'] = dt.timestamp() + frac
            except ValueError:
                pass

        if 0x8827 in exif:
            row['iso'] = read_entry_u32(fp, exif[0x8827], endian)
        if 0x829A in exif:
            exp_s = read_entry_rational(fp, exif[0x829A], endian)
            row['shutter_s'] = f'1/{int(round(1.0 / exp_s))}' if 0 < exp_s < 0.25 else f'{exp_s:.4f}'
        if 0x829D in exif:
            row['fnumber'] = round(read_entry_rational(fp, exif[0x829D], endian), 1)
        if 0x920A in exif:
            row['focal_mm'] = round(read_entry_rational(fp, exif[0x920A], endian), 1)
        if 0xA434 in exif:
            row['lens_model'] = read_entry_str(fp, exif[0xA434])

        if 0x927C not in exif:
            return row
        _, _, mn_len, _, mn_abs_off = exif[0x927C]
        if mn_abs_off is None or mn_len < 24:
            return row

        fp.seek(mn_abs_off)
        mn_hdr = fp.read(18)
        if mn_hdr[:6] == b'Nikon\x00' and mn_hdr[10:12] in (b'II', b'MM'):
            mn_base = mn_abs_off + 10
            mn_endian = '<' if mn_hdr[10:12] == b'II' else '>'
            mn_ifd_off = struct.unpack(mn_endian + 'I', mn_hdr[14:18])[0]
        else:
            mn_base = tiff_base
            mn_endian = endian
            mn_ifd_off = mn_abs_off - tiff_base

        mn = read_ifd_entries(fp, mn_base, mn_ifd_off, mn_endian)

        serial = 0
        if 0x001D in mn:
            s_txt = read_entry_str(fp, mn[0x001D])
            digits = ''.join(ch for ch in s_txt if ch.isdigit())
            serial = int(digits) if digits else 0
        counter = read_entry_u32(fp, mn[0x00A7], mn_endian) if 0x00A7 in mn else 0
        row['shutter_count'] = counter

        if 0x0007 in mn:
            row['focus_mode'] = read_entry_str(fp, mn[0x0007])

        if 0x001F in mn:
            vr_raw = read_entry_bytes(fp, mn[0x001F])
            if len(vr_raw) >= 7 and vr_raw[:4] in (b'0100', b'0200'):
                if vr_raw[4] == 1:
                    vr_m = {0: 'ON', 1: 'ON(Normal)', 2: 'ON(Active)', 3: 'ON(Sport)'}.get(vr_raw[6], f'ON({vr_raw[6]})')
                    row['vr_actual'] = vr_m
                elif vr_raw[4] in (0, 2):
                    row['vr_actual'] = 'OFF'

        if 0x0056 in mn:
            b_raw = read_entry_bytes(fp, mn[0x0056])
            if len(b_raw) >= 12:
                b_tag, b_shot = struct.unpack_from('<II', b_raw, 4)
                row['burst_tag'] = b_tag
                row['burst_shot'] = b_shot

        vis_w, vis_h = 0, 0
        if 0x0045 in mn:
            c_raw = read_entry_bytes(fp, mn[0x0045])
            if len(c_raw) >= 8:
                _, _, vis_w, vis_h = struct.unpack_from(mn_endian + '4H', c_raw, 0)

        # Decode LensData (0x0098)
        if 0x0098 in mn and serial and counter:
            lens_enc = read_entry_bytes(fp, mn[0x0098])
            if lens_enc[:4] == b'0802':
                lens = unpack_nikon_note(lens_enc, serial, counter)
                if len(lens) > 11 and any(lens[4:20]):
                    code = lens[11]
                    row['lens_dist_code'] = code
                    row['lens_reported_m'] = round(0.01 * (10.0 ** (code / 40.0)), 3) if code else ''

        # Decode ShotInfo (0x0091) across stock C 3.00 / 3.11 and patched 04.xx versions
        menu_af_area = None
        if 0x0091 in mn and serial and counter:
            info_enc = read_entry_bytes(fp, mn[0x0091])
            if info_enc[:4] == b'0806' and len(info_enc) > 0x100:
                info = unpack_nikon_note(info_enc, serial, counter)
                ver_tag = bytes(info[4:9])
                if len(ver_tag) == 5 and ver_tag[2:3] == b'.' and ver_tag[:2].isdigit() and ver_tag[3:5].isdigit():
                    menu = struct.unpack_from('<I', info, 0x8C)[0]
                    if 0 < menu < len(info) - 0x14:
                        settings = menu + struct.unpack_from('<I', info, menu + 0x10)[0]
                        if menu < settings and settings + 951 + 259 < len(info):
                            menu_af_area = info[settings + 552]
                            sd = info[settings + 598]
                            vr = info[settings + 554]
                            custom = settings + 951
                            a1 = info[custom + 3]
                            a3_occ = info[custom + 7]
                            a6 = info[custom + 9]
                            a3_mot = info[custom + 259]
                            row['subject_detect'] = SUBJECT_DETECT_NAMES.get(sd, f'0x{sd:02X}')
                            row['menu_vr'] = VR_NAMES.get(vr, f'0x{vr:02X}')
                            row['a1'] = A1_NAMES.get(a1, f'0x{a1:02X}')
                            row['a3_occlusion'] = a3_occ
                            row['a6_af_activation'] = ('AF-ON_Only' if a6 else 'Shutter+AF-ON')
                            row['a3_motion'] = A3_MOTION_NAMES.get(a3_mot, f'0x{a3_mot:02X}')

        # Decode AFInfo2 (0x00B7) + E7AT v1 / v2 48-byte telemetry payload at AFInfo2[12..59]
        af_box = {}
        if 0x00B7 in mn:
            af = read_entry_bytes(fp, mn[0x00B7])
            if len(af) >= 0x4C and af[:4] in (b'0400', b'0300', b'0401'):
                row['af_mode_byte'] = af[4]
                area = af[5]
                row['af_area_code'] = f'0x{area:02X}'
                area_name = AF_AREA_NAMES.get(area, f'0x{area:02X}')
                if area == 0xD0 and menu_af_area == 13:
                    area_name = 'Wide-C2'
                elif area == 0xC5 and menu_af_area == 6:
                    area_name = 'Auto-Area'
                row['af_area_name'] = area_name
                row['focus_result'] = af[0x4A]
                if af[7] == 1:
                    af_w, af_h, af_x, af_y, box_w, box_h = struct.unpack_from('<6H', af, 0x3E)
                    row.update(af_w=af_w, af_h=af_h, af_x=af_x, af_y=af_y, box_w=box_w, box_h=box_h)
                    af_box = dict(af_w=af_w, af_h=af_h, af_x=af_x, af_y=af_y,
                                  box_w=box_w, box_h=box_h, vis_w=vis_w, vis_h=vis_h)

                if len(af) >= 60:
                    magic, ver = struct.unpack_from('<HB', af, 12)
                    if magic == E7AT_MAGIC and (ver & 0x7F) == 1:
                        (
                            _, _, slot_mount, af_seq,
                            pos0, pos_prev, live_pos,
                            pdaf_def, pdaf_tgt, servo_step, pdaf_corr,
                            rel_span, hold_f,
                            lock_f, lock_ch, unlock_r, s_flags,
                            latched_tgt,
                        ) = struct.unpack_from(E7AT_V1_FMT, af, 12)
                        slot = slot_mount & 0x0F
                        mount = (slot_mount >> 4) & 0x0F
                        row.update(
                            has_e7at=1,
                            e7at_ver=f'0x{ver:02X}',
                            ring_slot=slot,
                            mount=MOUNT_NAMES.get(mount, f'0x{mount:X}'),
                            af_seq=af_seq,
                            hw_lens_enc=live_pos,
                            lens_pos_0=pos0,
                            lens_pos_prev=pos_prev,
                            delta_pos=pos0 - pos_prev,
                            live_pos_lag_01=(pos0 - live_pos * 10) if live_pos else '',
                            pdaf_defocus=pdaf_def,
                            pdaf_target=pdaf_tgt,
                            servo_cmd_step=servo_step,
                            pdaf_corr=pdaf_corr,
                            pdaf_rel_span=rel_span,
                            hold_frames=hold_f,
                            lock_flag=lock_f,
                            locked_channel=lock_ch,
                            channel_name=AF_CHANNEL_NAMES.get(lock_ch, f'CH_{lock_ch}'),
                            unlock_reason_hex=f'0x{unlock_r:02X}',
                            unlock_reason=UNLOCK_REASONS.get(unlock_r, f'0x{unlock_r:02X}'),
                            servo_dir=s_flags & 1,
                            pred_mode=(s_flags >> 1) & 3,
                            same_sign_cnt=(s_flags >> 3) & 3,
                            drive_state=(s_flags >> 5) & 7,
                            latched_target=latched_tgt,
                        )
                    elif magic == E7AT_MAGIC and (ver & 0x7F) == 2:
                        (
                            _, _, slot_mount, af_seq,
                            pos0, pos_prev, hw_enc,
                            pdaf_def, pdaf_tgt, servo_step,
                            master_seq,
                            rel_span, hold_f,
                            lock_f, lock_ch, unlock_r, s_flags,
                            eng2_def, pkt_seq, hyb_disp,
                        ) = struct.unpack_from(E7AT_V2_FMT, af, 12)
                        slot = slot_mount & 0x0F
                        mount = (slot_mount >> 4) & 0x0F
                        row.update(
                            has_e7at=2,
                            e7at_ver=f'0x{ver:02X}',
                            ring_slot=slot,
                            mount=MOUNT_NAMES.get(mount, f'0x{mount:X}'),
                            af_seq=af_seq,
                            master_af_seq=master_seq,
                            lens_pkt_seq=pkt_seq,
                            hw_lens_enc=hw_enc,
                            lens_pos_0=pos0,
                            lens_pos_prev=pos_prev,
                            delta_pos=pos0 - pos_prev,
                            live_pos_lag_01=(pos0 - hw_enc * 10) if (hw_enc and pos0) else 0,
                            pdaf_defocus=pdaf_def,
                            pdaf_target=pdaf_tgt,
                            servo_cmd_step=servo_step,
                            pdaf_rel_span=rel_span,
                            eng2_defocus=eng2_def,
                            hold_frames=hold_f,
                            lock_flag=lock_f,
                            locked_channel=lock_ch,
                            channel_name=AF_CHANNEL_NAMES.get(lock_ch, f'CH_{lock_ch}'),
                            unlock_reason_hex=f'0x{unlock_r:02X}',
                            unlock_reason=UNLOCK_REASONS.get(unlock_r, f'0x{unlock_r:02X}'),
                            servo_dir=s_flags & 1,
                            pred_mode=(s_flags >> 1) & 3,
                            same_sign_cnt=(s_flags >> 3) & 3,
                            drive_state=(s_flags >> 5) & 7,
                            hybrid_mode=hyb_disp & 0x0F,
                            eng1_active_bit=(hyb_disp >> 4) & 1,
                            eng2_active_bit=(hyb_disp >> 5) & 1,
                            master_status=(hyb_disp >> 6) & 3,
                        )
                    elif magic == E7AT_MAGIC and (ver & 0x7F) == 3:
                        (
                            _, _, slot_mount,
                            photo_seq, drive_age,
                            hw_enc, pos_at_drive, drv_target, drv_step,
                            pdaf_def_q8, pdaf_def_01, target_vel,
                            pdaf_final, pdaf_rel,
                            focus_st_byte, sel_ch, drv_op, db_flags,
                            pdaf_cspan, pkt_seq, hyb_disp,
                        ) = struct.unpack_from(E7AT_V3_FMT, af, 12)
                        slot = slot_mount & 0x07
                        drv_slot = (slot_mount >> 3) & 0x03
                        mount = (slot_mount >> 5) & 0x07
                        focus_st = focus_st_byte & 0x0F
                        hold_bit = (focus_st_byte >> 4) & 1
                        range_lim = (focus_st_byte >> 5) & 0x07
                        db_sub = db_flags & 0x0F
                        drv_dec = (db_flags >> 4) & 0x07
                        pred_lck = (db_flags >> 7) & 1
                        # Filter hold/stop sentinels stored in 0xA037DBC08 (+0x0C/+0x10) when not actively driving,
                        # and blank 0x7FFF (32767) invalid PDAF frames.
                        is_hold = (drv_dec == 7) or (drv_op == 10) or (db_sub in (0, 7, 15))
                        clean_target = '' if is_hold else drv_target
                        clean_vel = 0 if is_hold else target_vel
                        if is_hold:
                            clean_step = 0
                        elif drv_op in (3, 4, 6) and clean_target != '' and pos_at_drive != 0 and abs(drv_step) > 2000:
                            clean_step = clean_target - pos_at_drive
                        else:
                            clean_step = drv_step
                        valid_fdef = '' if pdaf_final == 32767 else pdaf_final
                        row.update(
                            has_e7at=3,
                            e7at_ver=f'0x{ver:02X}',
                            ring_slot=slot,
                            mount=MOUNT_NAMES.get(mount, f'0x{mount:X}'),
                            af_seq=photo_seq,
                            lens_pkt_seq=pkt_seq,
                            hw_lens_enc=hw_enc,
                            drive_age_ms=drive_age,
                            drive_ring_slot=drv_slot,
                            lens_pos_at_drive=pos_at_drive,
                            travel_since_drive=(hw_enc - pos_at_drive) if pos_at_drive != 0 else 0,
                            drive_target_pos=clean_target,
                            servo_cmd_step=clean_step,
                            drive_opcode=drv_op,
                            drive_opcode_name=DRIVE_OPCODES.get(drv_op, f'OP_0x{drv_op:02X}'),
                            pdaf_defocus=(valid_fdef if valid_fdef != '' else 0),
                            pdaf_defocus_q8=pdaf_def_q8,
                            pdaf_final_def=valid_fdef,
                            pdaf_rel_span=pdaf_rel,
                            pdaf_contrast_span=pdaf_cspan,
                            target_velocity=clean_vel,
                            lock_flag=(1 if focus_st == 2 else 0),
                            af_focus_status=focus_st,
                            af_focus_status_name=PHOTO_FOCUS_STATUS.get(focus_st, f'ST_{focus_st}'),
                            lock_hold_bit=hold_bit,
                            range_limit_state=range_lim,
                            locked_channel=sel_ch,
                            channel_name=AF_CHANNEL_NAMES.get(sel_ch, f'CH_{sel_ch}'),
                            deadband_substate=db_sub,
                            deadband_substate_name=DEADBAND_SUBSTATES.get(db_sub, f'DB_{db_sub}'),
                            drive_decision_mode=drv_dec,
                            pred_mode=pred_lck,
                            hybrid_mode=hyb_disp & 0x0F,
                            eng1_active_bit=(hyb_disp >> 4) & 1,
                            eng2_active_bit=(hyb_disp >> 5) & 1,
                            pdaf_detect_status=(hyb_disp >> 6) & 3,
                        )
                    elif magic == E7AT_MAGIC and (ver & 0x7F) == 4:
                        (
                            _, _, slot_mount,
                            photo_seq, solver_seq,
                            hw_enc, h0_solver, t_raw, t_avg, drv_target, q_scaled_val,
                            shadow_delta, f_q8,
                            cand_b_q12, dedup_sh_cnt,
                            grid_box_f, grid_win_f,
                            win_cap_b, avg_cnt_b, sel_ch, db_flags, op_focus_b, pkt_seq,
                        ) = struct.unpack_from(E7AT_V4_FMT, af, 12)
                        slot = slot_mount & 0x07
                        drv_slot = (slot_mount >> 3) & 0x03
                        mount = (slot_mount >> 5) & 0x07

                        db_sub = db_flags & 0x0F
                        drv_dec = (db_flags >> 4) & 0x07
                        pred_lck = (db_flags >> 7) & 1

                        drv_op = op_focus_b & 0x0F
                        focus_st = (op_focus_b >> 4) & 0x03
                        hold_bit = (op_focus_b >> 6) & 1
                        dedup_last = (op_focus_b >> 7) & 1

                        box_c = grid_box_f & 0x1F
                        box_r = (grid_box_f >> 5) & 0x1F
                        sp_sel = (grid_box_f >> 10) & 0x07
                        c_path = (grid_box_f >> 13) & 0x07

                        win_c = grid_win_f & 0x1F
                        win_r = (grid_win_f >> 5) & 0x1F
                        p_mode = (grid_win_f >> 10) & 0x0F
                        b_latch = (grid_win_f >> 14) & 1
                        st_idx = (grid_win_f >> 15) & 1

                        win_cap_val = win_cap_b & 0x7F
                        jmp_byp = (win_cap_b >> 7) & 1
                        avg_cnt_val = avg_cnt_b & 0x7F
                        s2_held = (avg_cnt_b >> 7) & 1

                        dedup_m16 = dedup_sh_cnt & 0x0F
                        sh_hold_m16 = (dedup_sh_cnt >> 4) & 0x0F

                        has_solv = (solver_seq > 0)
                        valid_traw = has_solv and (t_raw != 0x7FFFFFFF)
                        valid_tavg = has_solv and (t_avg != 0x7FFFFFFF)
                        valid_drv = has_solv and (drv_target != 0x7FFFFFFF)
                        is_hold = (not valid_drv) or (drv_dec == 7) or (drv_op == 10) or (db_sub in (0, 7, 15))
                        clean_target = '' if is_hold else drv_target
                        clean_step = 0 if is_hold else (drv_target - h0_solver)
                        t_shadow_val = (h0_solver + shadow_delta) if has_solv else ''
                        valid_grid = has_solv and (box_c != 31) and (box_r != 31) and (win_c != 31) and (win_r != 31)
                        grid_over = (1 if (box_c != win_c or box_r != win_r) else 0) if valid_grid else ''

                        row.update(
                            has_e7at=4,
                            e7at_ver=f'0x{ver:02X}',
                            ring_slot=slot,
                            mount=MOUNT_NAMES.get(mount, f'0x{mount:X}'),
                            af_seq=photo_seq,
                            solver_seq=solver_seq,
                            lens_pkt_seq=pkt_seq,
                            hw_lens_enc=hw_enc,
                            drive_ring_slot=drv_slot,
                            lens_pos_at_drive=h0_solver,
                            travel_since_drive=(hw_enc - h0_solver) if h0_solver != 0 else 0,
                            h0_at_solver=h0_solver,
                            t_raw_spatial=(t_raw if valid_traw else ''),
                            t_avg_temporal=(t_avg if valid_tavg else ''),
                            raw_drive_target_pos=('' if drv_target == 0x7FFFFFFF else drv_target),
                            drive_target_pos=clean_target,
                            servo_cmd_step=clean_step,
                            t_shadow_s2=t_shadow_val,
                            shadow_delta_steps=(shadow_delta if has_solv else ''),
                            spatial_pull_steps=((t_raw - h0_solver) if valid_traw else ''),
                            temporal_shift_steps=((t_avg - t_raw) if (valid_traw and valid_tavg) else ''),
                            q_scaled=(q_scaled_val if has_solv else ''),
                            f_q8_gate=(f_q8 if f_q8 else ''),
                            drive_opcode=drv_op,
                            drive_opcode_name=DRIVE_OPCODES.get(drv_op, f'OP_0x{drv_op:02X}'),
                            lock_flag=(1 if focus_st == 2 else 0),
                            af_focus_status=focus_st,
                            af_focus_status_name=PHOTO_FOCUS_STATUS.get(focus_st, f'ST_{focus_st}'),
                            lock_hold_bit=hold_bit,
                            locked_channel=sel_ch,
                            channel_name=AF_CHANNEL_NAMES.get(sel_ch, f'CH_{sel_ch}'),
                            deadband_substate=db_sub,
                            deadband_substate_name=DEADBAND_SUBSTATES.get(db_sub, f'DB_{db_sub}'),
                            drive_decision_mode=drv_dec,
                            pred_mode=pred_lck,
                            win_cap=(win_cap_val if valid_traw else ''),
                            avg_cnt=(avg_cnt_val if valid_traw else ''),
                            jump_bypass=(jmp_byp if valid_traw else ''),
                            tap1_state_idx=(st_idx if valid_traw else ''),
                            box_col=('' if box_c == 31 else box_c),
                            box_row=('' if box_r == 31 else box_r),
                            win_col=('' if win_c == 31 else win_c),
                            win_row=('' if win_r == 31 else win_r),
                            actual_win_col=('' if box_c == 31 else box_c),
                            actual_win_row=('' if box_r == 31 else box_r),
                            area_seed_col=('' if win_c == 31 else win_c),
                            area_seed_row=('' if win_r == 31 else win_r),
                            grid_cell_overridden=grid_over,
                            spatial_sel_branch=('' if sp_sel == 7 else sp_sel),
                            spatial_sel_name=SPATIAL_BRANCH_NAMES.get(sp_sel, f'BR_{sp_sel}'),
                            bird_latch_bit=(b_latch if has_solv else ''),
                            cand_path=(c_path if has_solv else ''),
                            cand_path_name=(CAND_PATH_NAMES.get(c_path, f'PATH_{c_path}') if has_solv else ''),
                            cand_b_q_div4096=('' if cand_b_q12 == 127 else cand_b_q12),
                            post_mode=(p_mode if has_solv else ''),
                            dedup_hit_last=dedup_last,
                            dedup_cnt_mod16=dedup_m16,
                            shadow_s2_held=(s2_held if has_solv else ''),
                            shadow_hold_cnt_mod16=sh_hold_m16,
                        )
                    elif magic == E7AT_MAGIC and (ver & 0x7F) == 5:
                        (
                            _, _, slot_mount,
                            photo_seq, solver_seq,
                            hw_enc, h0_solver,
                            d_traw, d_tavg, d_tdrv, q_div16,
                            d_ceye, d_cwin, d_cabove, d_cbelow, shadow_s1_d,
                            conf_gate, grid_eye_info, grid_win_act, grid_seed_flg,
                            win_cap_b, f_q8_div16, sel_ch, db_flags, op_focus_b, pkt_seq,
                        ) = struct.unpack_from(E7AT_V5_FMT, af, 12)
                        slot = slot_mount & 0x07
                        drv_slot = (slot_mount >> 3) & 0x03
                        mount = (slot_mount >> 5) & 0x07

                        db_sub = db_flags & 0x0F
                        drv_dec = (db_flags >> 4) & 0x07
                        pred_lck = (db_flags >> 7) & 1

                        drv_op = op_focus_b & 0x0F
                        focus_st = (op_focus_b >> 4) & 0x03
                        hold_bit = (op_focus_b >> 6) & 1
                        dedup_last = (op_focus_b >> 7) & 1

                        eye_c = grid_eye_info & 0x1F
                        eye_r = (grid_eye_info >> 5) & 0x1F
                        pre_mode = (grid_eye_info >> 10) & 0x07
                        f_lt_2d4 = (grid_eye_info >> 13) & 1
                        dedup_m4 = (grid_eye_info >> 14) & 0x03

                        act_win_c = grid_win_act & 0x1F
                        act_win_r = (grid_win_act >> 5) & 0x1F
                        sp_sel = (grid_win_act >> 10) & 0x07
                        c_path = (grid_win_act >> 13) & 0x07

                        seed_c = grid_seed_flg & 0x1F
                        seed_r = (grid_seed_flg >> 5) & 0x1F
                        p_mode = (grid_seed_flg >> 10) & 0x0F
                        b_latch = (grid_seed_flg >> 14) & 1
                        st_idx = (grid_seed_flg >> 15) & 1

                        st_eye = conf_gate & 0x03
                        st_win = (conf_gate >> 2) & 0x03
                        st_above = (conf_gate >> 4) & 0x03
                        st_below = (conf_gate >> 6) & 0x03
                        strip_ov = (conf_gate >> 8) & 1
                        lt_0xc0 = (conf_gate >> 9) & 1
                        subbox_src = (conf_gate >> 10) & 0x03
                        s1_rsn = (conf_gate >> 12) & 0x07
                        dilate_act = (conf_gate >> 15) & 1

                        win_cap_val = win_cap_b & 0x7F
                        jmp_byp = (win_cap_b >> 7) & 1

                        has_solv = (solver_seq > 0)
                        valid_traw = has_solv and (d_traw != 0x7FFF)
                        valid_tavg = has_solv and (d_tavg != 0x7FFF)
                        valid_drv = has_solv and (d_tdrv != 0x7FFF)
                        t_raw = (h0_solver + d_traw) if valid_traw else ''
                        t_avg = (h0_solver + d_tavg) if valid_tavg else ''
                        drv_target = (h0_solver + d_tdrv) if valid_drv else ''
                        is_hold = (not valid_drv) or (drv_dec == 7) or (drv_op == 10) or (db_sub in (0, 7, 15))
                        clean_target = '' if is_hold else drv_target
                        clean_step = 0 if is_hold else d_tdrv

                        valid_ceye = has_solv and (d_ceye != 0x7FFF)
                        valid_cwin = has_solv and (d_cwin != 0x7FFF)
                        valid_cabove = has_solv and (d_cabove != 0x7FFF)
                        valid_cbelow = has_solv and (d_cbelow != 0x7FFF)
                        valid_s1 = has_solv and (shadow_s1_d != 0x7FFF)

                        t_ceye = (h0_solver + d_ceye) if valid_ceye else ''
                        t_cwin = (h0_solver + d_cwin) if valid_cwin else ''
                        t_cabove = (h0_solver + d_cabove) if valid_cabove else ''
                        t_cbelow = (h0_solver + d_cbelow) if valid_cbelow else ''
                        t_s1 = (h0_solver + shadow_s1_d) if valid_s1 else ''

                        valid_act_seed = has_solv and (act_win_c != 31) and (act_win_r != 31) and (seed_c != 31) and (seed_r != 31)
                        grid_over = (1 if (act_win_c != seed_c or act_win_r != seed_r) else 0) if valid_act_seed else ''
                        valid_eye_win = has_solv and (eye_c != 31) and (eye_r != 31) and (act_win_c != 31) and (act_win_r != 31)
                        eye_over = (1 if (eye_c != act_win_c or eye_r != act_win_r) else 0) if valid_eye_win else ''
                        d_row_ew = (act_win_r - eye_r) if valid_eye_win else ''
                        d_steps_ew = (d_cwin - d_ceye) if (valid_eye_win and valid_ceye and valid_cwin) else ''

                        row.update(
                            has_e7at=5,
                            e7at_ver=f'0x{ver:02X}',
                            ring_slot=slot,
                            mount=MOUNT_NAMES.get(mount, f'0x{mount:X}'),
                            af_seq=photo_seq,
                            solver_seq=solver_seq,
                            lens_pkt_seq=pkt_seq,
                            hw_lens_enc=hw_enc,
                            drive_ring_slot=drv_slot,
                            lens_pos_at_drive=h0_solver,
                            travel_since_drive=(hw_enc - h0_solver) if h0_solver != 0 else 0,
                            h0_at_solver=h0_solver,
                            t_raw_spatial=t_raw,
                            t_avg_temporal=t_avg,
                            raw_drive_target_pos=drv_target,
                            drive_target_pos=clean_target,
                            servo_cmd_step=clean_step,
                            spatial_pull_steps=(d_traw if valid_traw else ''),
                            temporal_shift_steps=((d_tavg - d_traw) if (valid_traw and valid_tavg) else ''),
                            q_scaled=((q_div16 * 16) if has_solv else ''),
                            f_q8_gate=((f_q8_div16 * 16) if f_q8_div16 else ''),
                            f_lt_2d4=(f_lt_2d4 if has_solv else ''),
                            drive_opcode=drv_op,
                            drive_opcode_name=DRIVE_OPCODES.get(drv_op, f'OP_0x{drv_op:02X}'),
                            lock_flag=(1 if focus_st == 2 else 0),
                            af_focus_status=focus_st,
                            af_focus_status_name=PHOTO_FOCUS_STATUS.get(focus_st, f'ST_{focus_st}'),
                            lock_hold_bit=hold_bit,
                            locked_channel=sel_ch,
                            channel_name=AF_CHANNEL_NAMES.get(sel_ch, f'CH_{sel_ch}'),
                            deadband_substate=db_sub,
                            deadband_substate_name=DEADBAND_SUBSTATES.get(db_sub, f'DB_{db_sub}'),
                            drive_decision_mode=drv_dec,
                            pred_mode=pred_lck,
                            win_cap=(win_cap_val if valid_traw else ''),
                            jump_bypass=(jmp_byp if valid_traw else ''),
                            tap1_state_idx=(st_idx if valid_traw else ''),
                            box_col=('' if act_win_c == 31 else act_win_c),
                            box_row=('' if act_win_r == 31 else act_win_r),
                            win_col=('' if seed_c == 31 else seed_c),
                            win_row=('' if seed_r == 31 else seed_r),
                            actual_win_col=('' if act_win_c == 31 else act_win_c),
                            actual_win_row=('' if act_win_r == 31 else act_win_r),
                            area_seed_col=('' if seed_c == 31 else seed_c),
                            area_seed_row=('' if seed_r == 31 else seed_r),
                            eye_col=('' if eye_c == 31 else eye_c),
                            eye_row=('' if eye_r == 31 else eye_r),
                            eye_vs_win_overridden=eye_over,
                            win_minus_eye_row=d_row_ew,
                            grid_cell_overridden=grid_over,
                            spatial_sel_branch=('' if sp_sel == 7 else sp_sel),
                            spatial_sel_name=SPATIAL_BRANCH_NAMES.get(sp_sel, f'BR_{sp_sel}'),
                            bird_latch_bit=(b_latch if has_solv else ''),
                            cand_path=(c_path if has_solv else ''),
                            cand_path_name=(CAND_PATH_NAMES.get(c_path, f'PATH_{c_path}') if has_solv else ''),
                            post_mode=(p_mode if has_solv else ''),
                            dedup_hit_last=dedup_last,
                            dedup_cnt_mod4=dedup_m4,
                            d_cell_eye=(d_ceye if valid_ceye else ''),
                            d_cell_win=(d_cwin if valid_cwin else ''),
                            d_cell_above=(d_cabove if valid_cabove else ''),
                            d_cell_below=(d_cbelow if valid_cbelow else ''),
                            t_cell_eye=t_ceye,
                            t_cell_win=t_cwin,
                            t_cell_above=t_cabove,
                            t_cell_below=t_cbelow,
                            st_cell_eye=(st_eye if has_solv else ''),
                            st_cell_win=(st_win if has_solv else ''),
                            st_cell_above=(st_above if has_solv else ''),
                            st_cell_below=(st_below if has_solv else ''),
                            win_minus_eye_steps=d_steps_ew,
                            t_shadow_s1=t_s1,
                            shadow_s1_delta_steps=(shadow_s1_d if valid_s1 else ''),
                            s1_reason=(s1_rsn if has_solv else ''),
                            s1_reason_name=(S1_REASON_NAMES.get(s1_rsn, f'S1_{s1_rsn}') if has_solv else ''),
                            ipu_subbox_src=(subbox_src if has_solv else ''),
                            ipu_subbox_src_name=(IPU_SUBBOX_NAMES.get(subbox_src, f'SRC_{subbox_src}') if has_solv else ''),
                            eye_lt_0xc0=(lt_0xc0 if (has_solv and subbox_src == 1) else ''),
                            eye_strip_overlap=(strip_ov if (has_solv and subbox_src != 0) else ''),
                            dilate_gate_active=(dilate_act if (has_solv and subbox_src != 0) else ''),
                            pre_smooth_mode=(pre_mode if has_solv else ''),
                        )
                    elif magic == E7AT_MAGIC and (ver & 0x7F) == 6:
                        (
                            _, _, slot_mount,
                            photo_seq, solver_seq,
                            hw_enc, h0_solver,
                            d_traw, d_tavg, d_tdrv,
                            d_ceye, d_cwin, d_ctwin,
                            d_s1_twin_v, d_s1_gsafe_v, d_s1_smooth_v,
                            conf_gate, grid_eye_info, grid_win_act, grid_seed_flg,
                            win_cap_b, v51_gsafe_b, sel_ch, db_flags, op_focus_b, pkt_seq,
                        ) = struct.unpack_from(E7AT_V51_FMT, af, 12)
                        slot = slot_mount & 0x07
                        drv_slot = (slot_mount >> 3) & 0x03
                        mount = (slot_mount >> 5) & 0x07

                        db_sub = db_flags & 0x0F
                        drv_dec = (db_flags >> 4) & 0x07
                        pred_lck = (db_flags >> 7) & 1

                        drv_op = op_focus_b & 0x0F
                        focus_st = (op_focus_b >> 4) & 0x03
                        hold_bit = (op_focus_b >> 6) & 1
                        dedup_last = (op_focus_b >> 7) & 1

                        eye_c = grid_eye_info & 0x1F
                        eye_r = (grid_eye_info >> 5) & 0x1F
                        pre_mode = (grid_eye_info >> 10) & 0x07
                        f_lt_2d4 = (grid_eye_info >> 13) & 1
                        dedup_m4 = (grid_eye_info >> 14) & 0x03

                        act_win_c = grid_win_act & 0x1F
                        act_win_r = (grid_win_act >> 5) & 0x1F
                        sp_sel = (grid_win_act >> 10) & 0x07
                        c_path = (grid_win_act >> 13) & 0x07

                        seed_c = grid_seed_flg & 0x1F
                        seed_r = (grid_seed_flg >> 5) & 0x1F
                        p_mode = (grid_seed_flg >> 10) & 0x0F
                        b_latch = (grid_seed_flg >> 14) & 1
                        st_idx = (grid_seed_flg >> 15) & 1

                        st_eye = conf_gate & 0x03
                        st_win = (conf_gate >> 2) & 0x03
                        st_twin = (conf_gate >> 4) & 0x03
                        twin_mode = (conf_gate >> 6) & 0x03
                        strip_ov = (conf_gate >> 8) & 1
                        lt_0xc0 = (conf_gate >> 9) & 1
                        subbox_src = (conf_gate >> 10) & 0x03
                        s1_rsn = (conf_gate >> 12) & 0x07
                        dilate_act = (conf_gate >> 15) & 1

                        win_cap_val = win_cap_b & 0x7F
                        jmp_byp = (win_cap_b >> 7) & 1

                        gs_hold_cnt = v51_gsafe_b & 0x0F
                        is_fine2x = (v51_gsafe_b >> 4) & 1
                        eye_lsb = (v51_gsafe_b >> 5) & 1
                        twin_dir = (v51_gsafe_b >> 6) & 1
                        gs_anc_ok = (v51_gsafe_b >> 7) & 1

                        has_solv = (solver_seq > 0)
                        valid_traw = has_solv and (d_traw != 0x7FFF)
                        valid_tavg = has_solv and (d_tavg != 0x7FFF)
                        valid_drv = has_solv and (d_tdrv != 0x7FFF)
                        t_raw = (h0_solver + d_traw) if valid_traw else ''
                        t_avg = (h0_solver + d_tavg) if valid_tavg else ''
                        drv_target = (h0_solver + d_tdrv) if valid_drv else ''
                        is_hold = (not valid_drv) or (drv_dec == 7) or (drv_op == 10) or (db_sub in (0, 7, 15))
                        clean_target = '' if is_hold else drv_target
                        clean_step = 0 if is_hold else d_tdrv

                        valid_ceye = has_solv and (d_ceye != 0x7FFF)
                        valid_cwin = has_solv and (d_cwin != 0x7FFF)
                        valid_ctwin = has_solv and (d_ctwin != 0x7FFF)
                        t_ceye = (h0_solver + d_ceye) if valid_ceye else ''
                        t_cwin = (h0_solver + d_cwin) if valid_cwin else ''
                        t_ctwin = (h0_solver + d_ctwin) if valid_ctwin else ''

                        # Slot 1 is losslessly determined by (s1_rsn == 0 ? d_ceye : d_traw)
                        if has_solv:
                            if s1_rsn == 0 and valid_ceye:
                                d_s1_single_v = d_ceye
                            elif valid_traw:
                                d_s1_single_v = d_traw
                            else:
                                d_s1_single_v = 0x7FFF
                        else:
                            d_s1_single_v = 0x7FFF

                        valid_s1_single = has_solv and (d_s1_single_v != 0x7FFF)
                        valid_s1_twin = has_solv and (d_s1_twin_v != 0x7FFF)
                        valid_s1_gsafe = has_solv and (d_s1_gsafe_v != 0x7FFF)
                        valid_s1_smooth = has_solv and (d_s1_smooth_v != 0x7FFF)

                        t_s1_single_val = (h0_solver + d_s1_single_v) if valid_s1_single else ''
                        t_s1_twin_val = (h0_solver + d_s1_twin_v) if valid_s1_twin else ''
                        t_s1_gsafe_val = (h0_solver + d_s1_gsafe_v) if valid_s1_gsafe else ''
                        t_s1_smooth_val = (h0_solver + d_s1_smooth_v) if valid_s1_smooth else ''

                        valid_act_seed = has_solv and (act_win_c != 31) and (act_win_r != 31) and (seed_c != 31) and (seed_r != 31)
                        grid_over = (1 if (act_win_c != seed_c or act_win_r != seed_r) else 0) if valid_act_seed else ''
                        valid_eye_win = has_solv and (eye_c != 31) and (eye_r != 31) and (act_win_c != 31) and (act_win_r != 31)
                        eye_over = (1 if (eye_c != act_win_c or eye_r != act_win_r) else 0) if valid_eye_win else ''
                        d_row_ew = (act_win_r - eye_r) if valid_eye_win else ''
                        d_steps_ew = (d_cwin - d_ceye) if (valid_eye_win and valid_ceye and valid_cwin) else ''

                        if has_solv and eye_c != 31:
                            eye_b_fine = round(float(eye_c) + (0.5 * eye_lsb if is_fine2x else 0.0), 1)
                            if is_fine2x:
                                twin_b_fine = round(max(0.0, min(28.0, eye_b_fine + (0.5 if twin_dir else -0.5))), 1)
                            else:
                                twin_b_fine = ''
                        else:
                            eye_b_fine = ''
                            twin_b_fine = ''

                        row.update(
                            has_e7at=6,
                            e7at_ver=f'0x{ver:02X}',
                            ring_slot=slot,
                            mount=MOUNT_NAMES.get(mount, f'0x{mount:X}'),
                            af_seq=photo_seq,
                            solver_seq=solver_seq,
                            lens_pkt_seq=pkt_seq,
                            hw_lens_enc=hw_enc,
                            drive_ring_slot=drv_slot,
                            lens_pos_at_drive=h0_solver,
                            travel_since_drive=(hw_enc - h0_solver) if h0_solver != 0 else 0,
                            h0_at_solver=h0_solver,
                            t_raw_spatial=t_raw,
                            t_avg_temporal=t_avg,
                            raw_drive_target_pos=drv_target,
                            drive_target_pos=clean_target,
                            servo_cmd_step=clean_step,
                            spatial_pull_steps=(d_traw if valid_traw else ''),
                            temporal_shift_steps=((d_tavg - d_traw) if (valid_traw and valid_tavg) else ''),
                            f_lt_2d4=(f_lt_2d4 if has_solv else ''),
                            drive_opcode=drv_op,
                            drive_opcode_name=DRIVE_OPCODES.get(drv_op, f'OP_0x{drv_op:02X}'),
                            lock_flag=(1 if focus_st == 2 else 0),
                            af_focus_status=focus_st,
                            af_focus_status_name=PHOTO_FOCUS_STATUS.get(focus_st, f'ST_{focus_st}'),
                            lock_hold_bit=hold_bit,
                            locked_channel=sel_ch,
                            channel_name=AF_CHANNEL_NAMES.get(sel_ch, f'CH_{sel_ch}'),
                            deadband_substate=db_sub,
                            deadband_substate_name=DEADBAND_SUBSTATES.get(db_sub, f'DB_{db_sub}'),
                            drive_decision_mode=drv_dec,
                            pred_mode=pred_lck,
                            win_cap=(win_cap_val if valid_traw else ''),
                            jump_bypass=(jmp_byp if valid_traw else ''),
                            tap1_state_idx=(st_idx if valid_traw else ''),
                            box_col=('' if act_win_c == 31 else act_win_c),
                            box_row=('' if act_win_r == 31 else act_win_r),
                            win_col=('' if seed_c == 31 else seed_c),
                            win_row=('' if seed_r == 31 else seed_r),
                            actual_win_col=('' if act_win_c == 31 else act_win_c),
                            actual_win_row=('' if act_win_r == 31 else act_win_r),
                            area_seed_col=('' if seed_c == 31 else seed_c),
                            area_seed_row=('' if seed_r == 31 else seed_r),
                            eye_col=('' if eye_c == 31 else eye_c),
                            eye_row=('' if eye_r == 31 else eye_r),
                            eye_vs_win_overridden=eye_over,
                            win_minus_eye_row=d_row_ew,
                            grid_cell_overridden=grid_over,
                            spatial_sel_branch=('' if sp_sel == 7 else sp_sel),
                            spatial_sel_name=SPATIAL_BRANCH_NAMES.get(sp_sel, f'BR_{sp_sel}'),
                            bird_latch_bit=(b_latch if has_solv else ''),
                            cand_path=(c_path if has_solv else ''),
                            cand_path_name=(CAND_PATH_NAMES.get(c_path, f'PATH_{c_path}') if has_solv else ''),
                            post_mode=(p_mode if has_solv else ''),
                            dedup_hit_last=dedup_last,
                            dedup_cnt_mod4=dedup_m4,
                            d_cell_eye=(d_ceye if valid_ceye else ''),
                            d_cell_win=(d_cwin if valid_cwin else ''),
                            d_cell_twin=(d_ctwin if valid_ctwin else ''),
                            t_cell_eye=t_ceye,
                            t_cell_win=t_cwin,
                            t_cell_twin=t_ctwin,
                            st_cell_eye=(st_eye if has_solv else ''),
                            st_cell_win=(st_win if has_solv else ''),
                            st_cell_twin=(st_twin if has_solv else ''),
                            twin_mode=(twin_mode if has_solv else ''),
                            twin_mode_name=(TWIN_MODE_NAMES.get(twin_mode, f'TM_{twin_mode}') if has_solv else ''),
                            is_fine2x=(is_fine2x if has_solv else ''),
                            eye_col_a_lsb=(eye_lsb if (has_solv and eye_c != 31) else ''),
                            twin_dir_pos=(twin_dir if (has_solv and is_fine2x and eye_c != 31) else ''),
                            eye_col_b_fine=eye_b_fine,
                            twin_col_b_fine=twin_b_fine,
                            win_minus_eye_steps=d_steps_ew,
                            t_shadow_s1=t_s1_single_val,
                            shadow_s1_delta_steps=(d_s1_single_v if valid_s1_single else ''),
                            d_s1_single=(d_s1_single_v if valid_s1_single else ''),
                            d_s1_twin=(d_s1_twin_v if valid_s1_twin else ''),
                            d_s1_gsafe=(d_s1_gsafe_v if valid_s1_gsafe else ''),
                            d_s1_smooth=(d_s1_smooth_v if valid_s1_smooth else ''),
                            t_s1_single=t_s1_single_val,
                            t_s1_twin=t_s1_twin_val,
                            t_s1_twin_gsafe=t_s1_gsafe_val,
                            t_s1_sim_smooth=t_s1_smooth_val,
                            gsafe_hold_cnt=(gs_hold_cnt if has_solv else ''),
                            gsafe_held=((1 if gs_hold_cnt > 0 else 0) if has_solv else ''),
                            gsafe_anc_ok=(gs_anc_ok if has_solv else ''),
                            s1_reason=(s1_rsn if has_solv else ''),
                            s1_reason_name=(S1_V51_REASON_NAMES.get(s1_rsn, f'S1_{s1_rsn}') if has_solv else ''),
                            ipu_subbox_src=(subbox_src if has_solv else ''),
                            ipu_subbox_src_name=(IPU_SUBBOX_NAMES.get(subbox_src, f'SRC_{subbox_src}') if has_solv else ''),
                            eye_lt_0xc0=(lt_0xc0 if (has_solv and subbox_src == 1) else ''),
                            eye_strip_overlap=(strip_ov if (has_solv and subbox_src != 0) else ''),
                            dilate_gate_active=(dilate_act if (has_solv and subbox_src != 0) else ''),
                            pre_smooth_mode=(pre_mode if has_solv else ''),
                        )
                    elif magic == E7AT_MAGIC and (ver & 0x7F) == 7:
                        (
                            _, _, slot_mount,
                            photo_seq, solver_seq,
                            hw_enc, h0_solver,
                            d_traw, d_tavg, d_tdrv,
                            d_ceye, d_cwin,
                            d_box_near, d_box_p25, d_box_med, d_v52_adapt,
                            conf_gate, grid_eye_info, grid_win_act, grid_seed_flg,
                            win_cap_b, v52_box_b, sel_ch, db_flags, op_focus_b, pkt_seq,
                        ) = struct.unpack_from(E7AT_V52_FMT, af, 12)
                        slot = slot_mount & 0x07
                        drv_slot = (slot_mount >> 3) & 0x03
                        mount = (slot_mount >> 5) & 0x07

                        db_sub = db_flags & 0x0F
                        drv_dec = (db_flags >> 4) & 0x07
                        pred_lck = (db_flags >> 7) & 1

                        drv_op = op_focus_b & 0x0F
                        focus_st = (op_focus_b >> 4) & 0x03
                        hold_bit = (op_focus_b >> 6) & 1
                        dedup_last = (op_focus_b >> 7) & 1

                        eye_c = grid_eye_info & 0x1F
                        eye_r = (grid_eye_info >> 5) & 0x1F
                        pre_mode = (grid_eye_info >> 10) & 0x07
                        f_lt_2d4 = (grid_eye_info >> 13) & 1
                        dedup_m4 = (grid_eye_info >> 14) & 0x03

                        act_win_c = grid_win_act & 0x1F
                        act_win_r = (grid_win_act >> 5) & 0x1F
                        sp_sel = (grid_win_act >> 10) & 0x07
                        c_path = (grid_win_act >> 13) & 0x07

                        seed_c = grid_seed_flg & 0x1F
                        seed_r = (grid_seed_flg >> 5) & 0x1F
                        p_mode = (grid_seed_flg >> 10) & 0x0F
                        b_latch = (grid_seed_flg >> 14) & 1
                        st_idx = (grid_seed_flg >> 15) & 1

                        st_eye = conf_gate & 0x03
                        st_win = (conf_gate >> 2) & 0x03
                        orient_140 = (conf_gate >> 4) & 0x03
                        spread_tier = (conf_gate >> 6) & 0x03
                        strip_ov = (conf_gate >> 8) & 1
                        lt_0xc0 = (conf_gate >> 9) & 1
                        subbox_src = (conf_gate >> 10) & 0x03
                        s1_rsn = (conf_gate >> 12) & 0x07
                        win_out_box = (conf_gate >> 15) & 1

                        win_cap_val = win_cap_b & 0x7F
                        jmp_byp = (win_cap_b >> 7) & 1

                        k_st0 = v52_box_b & 0x0F
                        is_fine2x = (v52_box_b >> 4) & 1
                        ipu_fresh = (v52_box_b >> 5) & 1
                        ipu_f_mod4 = (v52_box_b >> 6) & 0x03

                        has_solv = (solver_seq > 0)
                        valid_traw = has_solv and (d_traw != 0x7FFF)
                        valid_tavg = has_solv and (d_tavg != 0x7FFF)
                        valid_drv = has_solv and (d_tdrv != 0x7FFF)
                        t_raw = (h0_solver + d_traw) if valid_traw else ''
                        t_avg = (h0_solver + d_tavg) if valid_tavg else ''
                        drv_target = (h0_solver + d_tdrv) if valid_drv else ''
                        is_hold = (not valid_drv) or (drv_dec == 7) or (drv_op == 10) or (db_sub in (0, 7, 15))
                        clean_target = '' if is_hold else drv_target
                        clean_step = 0 if is_hold else d_tdrv

                        valid_ceye = has_solv and (d_ceye != 0x7FFF)
                        valid_cwin = has_solv and (d_cwin != 0x7FFF)
                        valid_near = has_solv and (d_box_near != 0x7FFF)
                        valid_p25 = has_solv and (d_box_p25 != 0x7FFF)
                        valid_med = has_solv and (d_box_med != 0x7FFF)
                        valid_adapt = has_solv and (d_v52_adapt != 0x7FFF)

                        t_ceye = (h0_solver + d_ceye) if valid_ceye else ''
                        t_cwin = (h0_solver + d_cwin) if valid_cwin else ''
                        t_near = (h0_solver + d_box_near) if valid_near else ''
                        t_p25 = (h0_solver + d_box_p25) if valid_p25 else ''
                        t_med = (h0_solver + d_box_med) if valid_med else ''
                        t_adapt = (h0_solver + d_v52_adapt) if valid_adapt else ''

                        valid_act_seed = has_solv and (act_win_c != 31) and (act_win_r != 31) and (seed_c != 31) and (seed_r != 31)
                        grid_over = (1 if (act_win_c != seed_c or act_win_r != seed_r) else 0) if valid_act_seed else ''
                        valid_eye_win = has_solv and (eye_c != 31) and (eye_r != 31) and (act_win_c != 31) and (act_win_r != 31)
                        eye_over = (1 if (eye_c != act_win_c or eye_r != act_win_r) else 0) if valid_eye_win else ''
                        d_row_ew = (act_win_r - eye_r) if valid_eye_win else ''
                        d_steps_ew = (d_cwin - d_ceye) if (valid_eye_win and valid_ceye and valid_cwin) else ''
                        dilate_act = 1 if (orient_140 in (1, 2) and subbox_src in (1, 2)) else 0

                        row.update(
                            has_e7at=7,
                            e7at_ver=f'0x{ver:02X}',
                            ring_slot=slot,
                            mount=MOUNT_NAMES.get(mount, f'0x{mount:X}'),
                            af_seq=photo_seq,
                            solver_seq=solver_seq,
                            lens_pkt_seq=pkt_seq,
                            hw_lens_enc=hw_enc,
                            drive_ring_slot=drv_slot,
                            lens_pos_at_drive=h0_solver,
                            travel_since_drive=(hw_enc - h0_solver) if h0_solver != 0 else 0,
                            h0_at_solver=h0_solver,
                            t_raw_spatial=t_raw,
                            t_avg_temporal=t_avg,
                            raw_drive_target_pos=drv_target,
                            drive_target_pos=clean_target,
                            servo_cmd_step=clean_step,
                            spatial_pull_steps=(d_traw if valid_traw else ''),
                            temporal_shift_steps=((d_tavg - d_traw) if (valid_traw and valid_tavg) else ''),
                            f_lt_2d4=(f_lt_2d4 if has_solv else ''),
                            drive_opcode=drv_op,
                            drive_opcode_name=DRIVE_OPCODES.get(drv_op, f'OP_0x{drv_op:02X}'),
                            lock_flag=(1 if focus_st == 2 else 0),
                            af_focus_status=focus_st,
                            af_focus_status_name=PHOTO_FOCUS_STATUS.get(focus_st, f'ST_{focus_st}'),
                            lock_hold_bit=hold_bit,
                            locked_channel=sel_ch,
                            channel_name=AF_CHANNEL_NAMES.get(sel_ch, f'CH_{sel_ch}'),
                            deadband_substate=db_sub,
                            deadband_substate_name=DEADBAND_SUBSTATES.get(db_sub, f'DB_{db_sub}'),
                            drive_decision_mode=drv_dec,
                            pred_mode=pred_lck,
                            win_cap=(win_cap_val if valid_traw else ''),
                            jump_bypass=(jmp_byp if valid_traw else ''),
                            tap1_state_idx=(st_idx if valid_traw else ''),
                            box_col=('' if act_win_c == 31 else act_win_c),
                            box_row=('' if act_win_r == 31 else act_win_r),
                            win_col=('' if seed_c == 31 else seed_c),
                            win_row=('' if seed_r == 31 else seed_r),
                            actual_win_col=('' if act_win_c == 31 else act_win_c),
                            actual_win_row=('' if act_win_r == 31 else act_win_r),
                            area_seed_col=('' if seed_c == 31 else seed_c),
                            area_seed_row=('' if seed_r == 31 else seed_r),
                            eye_col=('' if eye_c == 31 else eye_c),
                            eye_row=('' if eye_r == 31 else eye_r),
                            eye_vs_win_overridden=eye_over,
                            win_minus_eye_row=d_row_ew,
                            grid_cell_overridden=grid_over,
                            spatial_sel_branch=('' if sp_sel == 7 else sp_sel),
                            spatial_sel_name=SPATIAL_BRANCH_NAMES.get(sp_sel, f'BR_{sp_sel}'),
                            bird_latch_bit=(b_latch if has_solv else ''),
                            cand_path=(c_path if has_solv else ''),
                            cand_path_name=(CAND_PATH_NAMES.get(c_path, f'PATH_{c_path}') if has_solv else ''),
                            post_mode=(p_mode if has_solv else ''),
                            dedup_hit_last=dedup_last,
                            dedup_cnt_mod4=dedup_m4,
                            d_cell_eye=(d_ceye if valid_ceye else ''),
                            d_cell_win=(d_cwin if valid_cwin else ''),
                            t_cell_eye=t_ceye,
                            t_cell_win=t_cwin,
                            st_cell_eye=(st_eye if has_solv else ''),
                            st_cell_win=(st_win if has_solv else ''),
                            is_fine2x=(is_fine2x if has_solv else ''),
                            win_minus_eye_steps=d_steps_ew,
                            t_shadow_s1=t_adapt,
                            shadow_s1_delta_steps=(d_v52_adapt if valid_adapt else ''),
                            d_box_near_st0=(d_box_near if valid_near else ''),
                            d_box_p25_st0=(d_box_p25 if valid_p25 else ''),
                            d_box_med_st0=(d_box_med if valid_med else ''),
                            d_v52_adaptive=(d_v52_adapt if valid_adapt else ''),
                            t_box_near_st0=t_near,
                            t_box_p25_st0=t_p25,
                            t_box_med_st0=t_med,
                            t_v52_adaptive=t_adapt,
                            k_st0=(k_st0 if has_solv else ''),
                            spread_tier=(spread_tier if has_solv else ''),
                            spread_tier_name=(SPREAD_TIER_NAMES.get(spread_tier, f'SP_{spread_tier}') if has_solv else ''),
                            orient_140=(orient_140 if has_solv else ''),
                            orient_140_name=(ORIENT_140_NAMES.get(orient_140, f'OR_{orient_140}') if has_solv else ''),
                            win_outside_box=(win_out_box if (has_solv and subbox_src in (1, 2)) else ''),
                            ipu_fresh=(ipu_fresh if has_solv else ''),
                            ipu_frame_mod4=(ipu_f_mod4 if has_solv else ''),
                            s1_reason=(s1_rsn if has_solv else ''),
                            s1_reason_name=(S1_V52_REASON_NAMES.get(s1_rsn, f'S1_{s1_rsn}') if has_solv else ''),
                            ipu_subbox_src=(subbox_src if has_solv else ''),
                            ipu_subbox_src_name=(IPU_SUBBOX_NAMES.get(subbox_src, f'SRC_{subbox_src}') if has_solv else ''),
                            eye_lt_0xc0=(lt_0xc0 if (has_solv and subbox_src == 1) else ''),
                            eye_strip_overlap=(strip_ov if (has_solv and subbox_src != 0) else ''),
                            dilate_gate_active=(dilate_act if (has_solv and subbox_src != 0) else ''),
                            pre_smooth_mode=(pre_mode if has_solv else ''),
                        )
                    elif magic == E7AT_MAGIC and (ver & 0x7F) == 8:
                        (
                            _, _, slot_mount,
                            photo_seq, solver_seq,
                            hw_enc, h0_solver,
                            d_traw, d_tavg, d_tdrv,
                            d_ceye, d_cwin,
                            d_v53_clu, d_v53_med, d_v53_bim, d_v53_adapt,
                            conf_gate, grid_eye_info, grid_win_act, grid_seed_flg,
                            win_cap_b, v53_box_b, sel_ch, db_flags, op_focus_b, pkt_seq,
                        ) = struct.unpack_from(E7AT_V53_FMT, af, 12)
                        slot = slot_mount & 0x07
                        drv_slot = (slot_mount >> 3) & 0x03
                        mount = (slot_mount >> 5) & 0x07

                        db_sub = db_flags & 0x0F
                        drv_dec = (db_flags >> 4) & 0x07
                        pred_lck = (db_flags >> 7) & 1

                        drv_op = op_focus_b & 0x0F
                        focus_st = (op_focus_b >> 4) & 0x03
                        hold_bit = (op_focus_b >> 6) & 1
                        dedup_last = (op_focus_b >> 7) & 1

                        eye_c = grid_eye_info & 0x1F
                        eye_r = (grid_eye_info >> 5) & 0x1F
                        pre_mode = (grid_eye_info >> 10) & 0x07
                        f_lt_2d4 = (grid_eye_info >> 13) & 1
                        dedup_m4 = (grid_eye_info >> 14) & 0x03

                        act_win_c = grid_win_act & 0x1F
                        act_win_r = (grid_win_act >> 5) & 0x1F
                        sp_sel = (grid_win_act >> 10) & 0x07
                        c_path = (grid_win_act >> 13) & 0x07

                        seed_c = grid_seed_flg & 0x1F
                        seed_r = (grid_seed_flg >> 5) & 0x1F
                        p_mode = (grid_seed_flg >> 10) & 0x0F
                        b_latch = (grid_seed_flg >> 14) & 1
                        st_idx = (grid_seed_flg >> 15) & 1

                        st_eye = conf_gate & 0x03
                        st_win = (conf_gate >> 2) & 0x03
                        orient_140 = (conf_gate >> 4) & 0x03
                        spread_tier = (conf_gate >> 6) & 0x03
                        strip_ov = (conf_gate >> 8) & 1
                        lt_0xc0 = (conf_gate >> 9) & 1
                        subbox_src = (conf_gate >> 10) & 0x03
                        s1_rsn = (conf_gate >> 12) & 0x07
                        win_out_box = (conf_gate >> 15) & 1

                        win_cap_val = win_cap_b & 0x7F
                        jmp_byp = (win_cap_b >> 7) & 1

                        k_valid_st01 = v53_box_b & 0x0F
                        is_fine2x = (v53_box_b >> 4) & 1
                        col_span_tier = (v53_box_b >> 5) & 0x03
                        clu_rej_near1 = (v53_box_b >> 7) & 1

                        has_solv = (solver_seq > 0)
                        valid_traw = has_solv and (d_traw != 0x7FFF)
                        valid_tavg = has_solv and (d_tavg != 0x7FFF)
                        valid_drv = has_solv and (d_tdrv != 0x7FFF)
                        t_raw = (h0_solver + d_traw) if valid_traw else ''
                        t_avg = (h0_solver + d_tavg) if valid_tavg else ''
                        drv_target = (h0_solver + d_tdrv) if valid_drv else ''
                        is_hold = (not valid_drv) or (drv_dec == 7) or (drv_op == 10) or (db_sub in (0, 7, 15))
                        clean_target = '' if is_hold else drv_target
                        clean_step = 0 if is_hold else d_tdrv

                        valid_ceye = has_solv and (d_ceye != 0x7FFF)
                        valid_cwin = has_solv and (d_cwin != 0x7FFF)
                        valid_clu = has_solv and (d_v53_clu != 0x7FFF)
                        valid_med = has_solv and (d_v53_med != 0x7FFF)
                        valid_bim = has_solv and (d_v53_bim != 0x7FFF)
                        valid_adapt = has_solv and (d_v53_adapt != 0x7FFF)

                        t_ceye = (h0_solver + d_ceye) if valid_ceye else ''
                        t_cwin = (h0_solver + d_cwin) if valid_cwin else ''
                        t_clu = (h0_solver + d_v53_clu) if valid_clu else ''
                        t_med = (h0_solver + d_v53_med) if valid_med else ''
                        t_bim = (h0_solver + d_v53_bim) if valid_bim else ''
                        t_adapt = (h0_solver + d_v53_adapt) if valid_adapt else ''

                        valid_act_seed = has_solv and (act_win_c != 31) and (act_win_r != 31) and (seed_c != 31) and (seed_r != 31)
                        grid_over = (1 if (act_win_c != seed_c or act_win_r != seed_r) else 0) if valid_act_seed else ''
                        valid_eye_win = has_solv and (eye_c != 31) and (eye_r != 31) and (act_win_c != 31) and (act_win_r != 31)
                        eye_over = (1 if (eye_c != act_win_c or eye_r != act_win_r) else 0) if valid_eye_win else ''
                        d_row_ew = (act_win_r - eye_r) if valid_eye_win else ''
                        d_steps_ew = (d_cwin - d_ceye) if (valid_eye_win and valid_ceye and valid_cwin) else ''
                        dilate_act = 1 if (orient_140 in (1, 2) and subbox_src in (1, 2)) else 0

                        row.update(
                            has_e7at=8,
                            e7at_ver=f'0x{ver:02X}',
                            ring_slot=slot,
                            mount=MOUNT_NAMES.get(mount, f'0x{mount:X}'),
                            af_seq=photo_seq,
                            solver_seq=solver_seq,
                            lens_pkt_seq=pkt_seq,
                            hw_lens_enc=hw_enc,
                            drive_ring_slot=drv_slot,
                            lens_pos_at_drive=h0_solver,
                            travel_since_drive=(hw_enc - h0_solver) if h0_solver != 0 else 0,
                            h0_at_solver=h0_solver,
                            t_raw_spatial=t_raw,
                            t_avg_temporal=t_avg,
                            raw_drive_target_pos=drv_target,
                            drive_target_pos=clean_target,
                            servo_cmd_step=clean_step,
                            spatial_pull_steps=(d_traw if valid_traw else ''),
                            temporal_shift_steps=((d_tavg - d_traw) if (valid_traw and valid_tavg) else ''),
                            f_lt_2d4=(f_lt_2d4 if has_solv else ''),
                            drive_opcode=drv_op,
                            drive_opcode_name=DRIVE_OPCODES.get(drv_op, f'OP_0x{drv_op:02X}'),
                            lock_flag=(1 if focus_st == 2 else 0),
                            af_focus_status=focus_st,
                            af_focus_status_name=PHOTO_FOCUS_STATUS.get(focus_st, f'ST_{focus_st}'),
                            lock_hold_bit=hold_bit,
                            locked_channel=sel_ch,
                            channel_name=AF_CHANNEL_NAMES.get(sel_ch, f'CH_{sel_ch}'),
                            deadband_substate=db_sub,
                            deadband_substate_name=DEADBAND_SUBSTATES.get(db_sub, f'DB_{db_sub}'),
                            drive_decision_mode=drv_dec,
                            pred_mode=pred_lck,
                            win_cap=(win_cap_val if valid_traw else ''),
                            jump_bypass=(jmp_byp if valid_traw else ''),
                            tap1_state_idx=(st_idx if valid_traw else ''),
                            box_col=('' if act_win_c == 31 else act_win_c),
                            box_row=('' if act_win_r == 31 else act_win_r),
                            win_col=('' if seed_c == 31 else seed_c),
                            win_row=('' if seed_r == 31 else seed_r),
                            actual_win_col=('' if act_win_c == 31 else act_win_c),
                            actual_win_row=('' if act_win_r == 31 else act_win_r),
                            area_seed_col=('' if seed_c == 31 else seed_c),
                            area_seed_row=('' if seed_r == 31 else seed_r),
                            eye_col=('' if eye_c == 31 else eye_c),
                            eye_row=('' if eye_r == 31 else eye_r),
                            eye_vs_win_overridden=eye_over,
                            win_minus_eye_row=d_row_ew,
                            grid_cell_overridden=grid_over,
                            spatial_sel_branch=('' if sp_sel == 7 else sp_sel),
                            spatial_sel_name=SPATIAL_BRANCH_NAMES.get(sp_sel, f'BR_{sp_sel}'),
                            bird_latch_bit=(b_latch if has_solv else ''),
                            cand_path=(c_path if has_solv else ''),
                            cand_path_name=(CAND_PATH_NAMES.get(c_path, f'PATH_{c_path}') if has_solv else ''),
                            post_mode=(p_mode if has_solv else ''),
                            dedup_hit_last=dedup_last,
                            dedup_cnt_mod4=dedup_m4,
                            d_cell_eye=(d_ceye if valid_ceye else ''),
                            d_cell_win=(d_cwin if valid_cwin else ''),
                            t_cell_eye=t_ceye,
                            t_cell_win=t_cwin,
                            st_cell_eye=(st_eye if has_solv else ''),
                            st_cell_win=(st_win if has_solv else ''),
                            is_fine2x=(is_fine2x if has_solv else ''),
                            win_minus_eye_steps=d_steps_ew,
                            t_shadow_s1=t_adapt,
                            shadow_s1_delta_steps=(d_v53_adapt if valid_adapt else ''),
                            d_v53_nikon_clu=(d_v53_clu if valid_clu else ''),
                            d_v53_core_med=(d_v53_med if valid_med else ''),
                            d_v53_bimodal_guard=(d_v53_bim if valid_bim else ''),
                            d_v53_adaptive=(d_v53_adapt if valid_adapt else ''),
                            t_v53_nikon_clu=t_clu,
                            t_v53_core_med=t_med,
                            t_v53_bimodal_guard=t_bim,
                            t_v53_adaptive=t_adapt,
                            k_valid_st01=(k_valid_st01 if has_solv else ''),
                            col_span_tier=(col_span_tier if has_solv else ''),
                            col_span_tier_name=(COL_SPAN_TIER_NAMES.get(col_span_tier, f'CS_{col_span_tier}') if has_solv else ''),
                            clu_rejected_near1=(clu_rej_near1 if has_solv else ''),
                            spread_tier=(spread_tier if has_solv else ''),
                            spread_tier_name=(SPREAD_TIER_NAMES.get(spread_tier, f'SP_{spread_tier}') if has_solv else ''),
                            orient_140=(orient_140 if has_solv else ''),
                            orient_140_name=(ORIENT_140_NAMES.get(orient_140, f'OR_{orient_140}') if has_solv else ''),
                            win_outside_box=(win_out_box if (has_solv and subbox_src in (1, 2)) else ''),
                            s1_reason=(s1_rsn if has_solv else ''),
                            s1_reason_name=(S1_V53_REASON_NAMES.get(s1_rsn, f'S1_{s1_rsn}') if has_solv else ''),
                            ipu_subbox_src=(subbox_src if has_solv else ''),
                            ipu_subbox_src_name=(IPU_SUBBOX_NAMES.get(subbox_src, f'SRC_{subbox_src}') if has_solv else ''),
                            eye_lt_0xc0=(lt_0xc0 if (has_solv and subbox_src == 1) else ''),
                            eye_strip_overlap=(strip_ov if (has_solv and subbox_src != 0) else ''),
                            dilate_gate_active=(dilate_act if (has_solv and subbox_src != 0) else ''),
                            pre_smooth_mode=(pre_mode if has_solv else ''),
                        )

        if compute_sharpness and af_box:
            row['box_tenengrad'] = measure_box_tenengrad(path, fp, tiff_base, endian, ifd0, af_box)

    return row


def group_into_bursts(rows: list, gap_seconds: float = 1.2) -> list:
    bursts = []
    cur = []
    for r in rows:
        if not cur:
            cur = [r]
            continue
        prev = cur[-1]
        if r['burst_tag'] and prev['burst_tag']:
            same_burst = (r['burst_tag'] == prev['burst_tag']) and (r['burst_shot'] > prev['burst_shot'])
        else:
            dt = r['epoch_s'] - prev['epoch_s'] if (r['epoch_s'] and prev['epoch_s']) else 0.0
            dc = r['shutter_count'] - prev['shutter_count'] if (r['shutter_count'] and prev['shutter_count']) else 1
            same_burst = (0 <= dt <= gap_seconds) and (0 <= dc <= 3)
        if same_burst:
            cur.append(r)
        else:
            bursts.append(cur)
            cur = [r]
    if cur:
        bursts.append(cur)
    return bursts


def count_sign_reversals(values: list, deadband: int = 1) -> int:
    signs = []
    for i in range(1, len(values)):
        d = values[i] - values[i - 1]
        if abs(d) >= deadband:
            signs.append(1 if d > 0 else -1)
    return sum(1 for i in range(1, len(signs)) if signs[i] != signs[i - 1])


def summarize_burst(idx: int, frames: list) -> dict:
    r0 = frames[0]
    e7_frames = [f for f in frames if f['has_e7at']]
    summary = {
        'burst_id': f'B{idx:02d}',
        'first_file': r0['file'],
        'last_file': frames[-1]['file'],
        'frames': len(frames),
        'e7at_ver': e7_frames[0]['e7at_ver'] if e7_frames else '',
        'af_area': r0['af_area_name'],
        'subject_detect': r0['subject_detect'],
        'a1': r0['a1'],
        'a3_occ': r0['a3_occlusion'],
        'a3_mot': r0['a3_motion'],
        'vr': r0['vr_actual'] or r0['menu_vr'],
        'mount': e7_frames[0]['mount'] if e7_frames else '',
        'hw_enc_p2p': '',
        'hw_enc_std': '',
        'hw_enc_reversals': '',
        'pos_p2p': '',
        'pos_reversals': '',
        'def_rms': '',
        'lock_duty_pct': '',
        'drive_cmd_events': '',
        'min_drive_age_ms': '',
        'max_hold_frames': '',
        'dominant_channel': '',
        'drive_opcodes': '',
        'deadband_modes': '',
        'unlock_events': '',
        'hybrid_modes': '',
        'eng1_active_pct': '',
        'pred_active_pct': '',
        't_raw_p2p': '',
        't_avg_p2p': '',
        't_shadow_p2p': '',
        'grid_override_frames': '',
        'jump_bypass_frames': '',
        'dedup_hits': '',
        'shadow_s2_holds': '',
        's1_active_frames': '',
        'twin_override_frames': '',
        'gsafe_hold_frames': '',
        't_s1_smooth_p2p': '',
        'eye_lt_0xc0_frames': '',
        'eye_win_override_frames': '',
        'diagnosis': 'NO_TELEMETRY',
    }
    if not e7_frames:
        return summary

    ver_num = e7_frames[0]['has_e7at']
    hw_list = [int(f['hw_lens_enc']) for f in e7_frames if f['hw_lens_enc'] != '']
    seq_list = [int(f['af_seq']) for f in e7_frames if f['af_seq'] != '']
    lock_list = [int(f['lock_flag']) for f in e7_frames if f['lock_flag'] != '']

    if ver_num in (3, 4, 5, 6, 7, 8):
        pos_list = [int(f['lens_pos_at_drive']) for f in e7_frames if f['lens_pos_at_drive'] != '']
        pos_deadband = 1
        if ver_num == 3:
            def_vals = [
                float(f['pdaf_final_def'])
                for f in e7_frames
                if f['pdaf_final_def'] not in ('', 32767, '32767')
            ]
        else:
            def_vals = [
                float(f['spatial_pull_steps'])
                for f in e7_frames
                if f['spatial_pull_steps'] != ''
            ]
        pred_flags = [
            1 if (int(f['pred_mode'] or 0) != 0 or f['deadband_substate'] == 2 or int(f['target_velocity'] or 0) != 0) else 0
            for f in e7_frames
        ]
    else:
        pos_list = [int(f['lens_pos_0']) for f in e7_frames if f['lens_pos_0'] != '']
        pos_deadband = 2
        def_vals = [float(f['pdaf_defocus'] or 0) for f in e7_frames]
        pred_flags = [1 if int(f['pred_mode'] or 0) != 0 else 0 for f in e7_frames]

    hw_p2p = (max(hw_list) - min(hw_list)) if hw_list else 0
    hw_std = round(statistics.pstdev(hw_list), 2) if len(hw_list) > 1 else 0.0
    hw_rev = count_sign_reversals(hw_list, deadband=1) if len(hw_list) > 1 else 0

    pos_p2p = (max(pos_list) - min(pos_list)) if pos_list else 0
    pos_rev = count_sign_reversals(pos_list, deadband=pos_deadband) if len(pos_list) > 1 else 0
    def_rms = round(math.sqrt(sum(x * x for x in def_vals) / len(def_vals)), 2) if def_vals else 0.0
    lock_pct = round(100.0 * sum(1 for x in lock_list if x == 1) / len(lock_list), 1) if lock_list else 0.0
    pred_pct = round(100.0 * sum(pred_flags) / len(pred_flags), 1) if pred_flags else 0.0

    seq_span = ((max(seq_list) - min(seq_list)) > 0) if seq_list else False
    eng1_bits = [int(f['eng1_active_bit']) for f in e7_frames if f['eng1_active_bit'] != '']
    eng1_pct = round(100.0 * sum(eng1_bits) / len(eng1_bits), 1) if eng1_bits else (100.0 if seq_span else 0.0)

    hyb_set = sorted({str(f['hybrid_mode']) for f in e7_frames if f['hybrid_mode'] != ''})
    ch_counts = {}
    unlock_counts = {}
    op_counts = {}
    db_counts = {}
    for f in e7_frames:
        ch = f['channel_name']
        if ch:
            ch_counts[ch] = ch_counts.get(ch, 0) + 1
        ur = f['unlock_reason']
        if ur and ur != 'NONE':
            unlock_counts[ur] = unlock_counts.get(ur, 0) + 1
        opn = f['drive_opcode_name']
        if opn and opn != 'NONE':
            op_counts[opn] = op_counts.get(opn, 0) + 1
        dbn = f['deadband_substate_name']
        if dbn:
            db_counts[dbn] = db_counts.get(dbn, 0) + 1

    dom_ch = max(ch_counts.items(), key=lambda kv: kv[1])[0] if ch_counts else ''
    unlock_str = ';'.join(f'{k}:{v}' for k, v in sorted(unlock_counts.items())) or ('NONE' if ver_num < 3 else '')
    op_str = ';'.join(f'{k}:{v}' for k, v in sorted(op_counts.items())) if ver_num in (3, 4, 5, 6, 7, 8) else ''
    db_str = ';'.join(f'{k}:{v}' for k, v in sorted(db_counts.items())) if ver_num in (3, 4, 5, 6, 7, 8) else ''

    hold_list = [int(f['hold_frames']) for f in e7_frames if f['hold_frames'] != '']
    max_hold = max(hold_list) if hold_list else ''

    drive_cmd_events = ''
    min_age = ''
    t_raw_p2p = ''
    t_avg_p2p = ''
    t_shadow_p2p = ''
    grid_ov_cnt = ''
    jmp_byp_cnt = ''
    dedup_hits = ''
    shadow_holds = ''
    s1_act_cnt = ''
    twin_ov_cnt = ''
    gsafe_hold_cnt = ''
    t_s1_sm_p2p = ''
    lt_0xc0_cnt = ''
    eye_ov_cnt = ''

    if ver_num == 3:
        ages = [int(f['drive_age_ms']) for f in e7_frames if f['drive_age_ms'] != '']
        min_age = min(ages) if ages else ''
        cmd_ev = 0
        for i in range(1, len(e7_frames)):
            prev_f, cur_f = e7_frames[i - 1], e7_frames[i]
            slot_chg = (cur_f['drive_ring_slot'] != prev_f['drive_ring_slot'])
            age_rst = (
                cur_f['drive_age_ms'] != '' and prev_f['drive_age_ms'] != ''
                and int(cur_f['drive_age_ms']) < 65535
                and int(cur_f['drive_age_ms']) < int(prev_f['drive_age_ms'])
            )
            if slot_chg or age_rst:
                cmd_ev += 1
        drive_cmd_events = cmd_ev
    elif ver_num == 4:
        tr_list = [int(f['t_raw_spatial']) for f in e7_frames if f['t_raw_spatial'] != '']
        ta_list = [int(f['t_avg_temporal']) for f in e7_frames if f['t_avg_temporal'] != '']
        ts_list = [int(f['t_shadow_s2']) for f in e7_frames if f['t_shadow_s2'] != '']
        t_raw_p2p = (max(tr_list) - min(tr_list)) if tr_list else 0
        t_avg_p2p = (max(ta_list) - min(ta_list)) if ta_list else 0
        t_shadow_p2p = (max(ts_list) - min(ts_list)) if ts_list else 0
        grid_ov_cnt = sum(1 for f in e7_frames if f['grid_cell_overridden'] == 1)
        jmp_byp_cnt = sum(1 for f in e7_frames if f['jump_bypass'] == 1)
        cmd_ev = 0
        d_hits = int(e7_frames[0]['dedup_hit_last'] or 0)
        s_holds = int(e7_frames[0]['shadow_s2_held'] or 0)
        for i in range(1, len(e7_frames)):
            prev_f, cur_f = e7_frames[i - 1], e7_frames[i]
            if cur_f['drive_ring_slot'] != prev_f['drive_ring_slot']:
                cmd_ev += 1
            d_hits += (int(cur_f['dedup_cnt_mod16']) - int(prev_f['dedup_cnt_mod16'])) & 0x0F
            s_holds += (int(cur_f['shadow_hold_cnt_mod16']) - int(prev_f['shadow_hold_cnt_mod16'])) & 0x0F
        drive_cmd_events = cmd_ev
        dedup_hits = d_hits
        shadow_holds = s_holds
    elif ver_num in (5, 6, 7, 8):
        tr_list = [int(f['t_raw_spatial']) for f in e7_frames if f['t_raw_spatial'] != '']
        ta_list = [int(f['t_avg_temporal']) for f in e7_frames if f['t_avg_temporal'] != '']
        ts_list = [int(f['t_shadow_s1']) for f in e7_frames if f['t_shadow_s1'] != '']
        t_raw_p2p = (max(tr_list) - min(tr_list)) if tr_list else 0
        t_avg_p2p = (max(ta_list) - min(ta_list)) if ta_list else 0
        t_shadow_p2p = (max(ts_list) - min(ts_list)) if ts_list else 0
        grid_ov_cnt = sum(1 for f in e7_frames if f['grid_cell_overridden'] == 1)
        eye_ov_cnt = sum(1 for f in e7_frames if f['eye_vs_win_overridden'] == 1)
        if ver_num in (7, 8):
            s1_act_cnt = sum(1 for f in e7_frames if f['s1_reason'] in (0, 7))
        else:
            s1_act_cnt = sum(1 for f in e7_frames if f['s1_reason'] == 0)
        lt_0xc0_cnt = sum(1 for f in e7_frames if f['eye_lt_0xc0'] == 1)
        jmp_byp_cnt = sum(1 for f in e7_frames if f['jump_bypass'] == 1)
        if ver_num == 6:
            sm_list = [int(f['t_s1_sim_smooth']) for f in e7_frames if f['t_s1_sim_smooth'] != '']
            t_s1_sm_p2p = (max(sm_list) - min(sm_list)) if sm_list else 0
            twin_ov_cnt = sum(1 for f in e7_frames if f['twin_mode'] in (2, 3))
            gsafe_hold_cnt = sum(1 for f in e7_frames if f['gsafe_held'] == 1)
        cmd_ev = 0
        d_hits = int(e7_frames[0]['dedup_hit_last'] or 0)
        for i in range(1, len(e7_frames)):
            prev_f, cur_f = e7_frames[i - 1], e7_frames[i]
            if cur_f['drive_ring_slot'] != prev_f['drive_ring_slot']:
                cmd_ev += 1
            d_hits += (int(cur_f['dedup_cnt_mod4']) - int(prev_f['dedup_cnt_mod4'])) & 0x03
        drive_cmd_events = cmd_ev
        dedup_hits = d_hits

    active_rev = max(hw_rev, pos_rev)
    reasons = []
    if ver_num in (3, 4, 5, 6, 7, 8):
        if not seq_span and len(e7_frames) > 1:
            if '8' in hyb_set:
                reasons.append('CONTRAST_SCAN_PATH(hyb=8)')
            elif hw_p2p >= 2:
                reasons.append('H5_NO_PHOTO_AF_EVAL_MECH_OR_MF')
            else:
                reasons.append('AF_IDLE_LOCKED_BASELINE')
        else:
            if drive_cmd_events == 0 and hw_p2p >= 2:
                reasons.append('H5_NO_AF_DRIVE_MECH_OR_VR')
            else:
                ch_seq = [f['channel_name'] for f in e7_frames if f['channel_name'] and f['channel_name'] != 'UNLOCKED']
                ch_switches = sum(1 for i in range(1, len(ch_seq)) if ch_seq[i] != ch_seq[i - 1])
                if (0.0 < lock_pct < 100.0 or db_counts.get('STATIC_ERR_DRIVE', 0) > 0) and active_rev >= 2:
                    reasons.append('H1_DEADBAND_OR_LOCK_RETRIGGER')
                if ch_switches >= 2 and active_rev >= 2:
                    reasons.append('H2_CHANNEL_SWITCH')
                if op_counts.get('SCAN_DRIVE', 0) > 0 or op_counts.get('WOBBLE_SCAN', 0) > 0:
                    reasons.append('H2B_CONTRAST_WOBBLE_SCAN')
                if active_rev >= 3 and (drive_cmd_events or 0) >= 2 and hw_p2p >= 2:
                    reasons.append('MULTI_REVERSAL_DRIFT')
                if pred_pct > 0.0 and active_rev >= 2:
                    reasons.append('H4_FALSE_PRED_TRIGGER')
    else:
        if not seq_span and len(e7_frames) > 1:
            if '8' in hyb_set:
                reasons.append('CONTRAST_SCAN_PATH(hyb=8)')
            elif hw_p2p > 0:
                reasons.append('ENG2_OR_MANUAL_DRIVE(eng1_idle)')
            else:
                reasons.append('AF_IDLE_LOCKED_BASELINE')
        else:
            if unlock_counts.get('HOLD_TIMER_EXPIRED', 0) > 0 and active_rev >= 2:
                reasons.append('H1_HOLD_TIMER_EXPIRE(0xE9)')
            if len([c for c in ch_counts if c != 'UNLOCKED']) >= 2 and active_rev >= 2:
                reasons.append('H2_CHANNEL_SWITCH')
            if unlock_counts.get('CONTRAST_3PT_STEP', 0) > 0:
                reasons.append('H2B_CONTRAST_3PT_PROBE(0xBE)')
            if active_rev >= 3 and (hw_p2p >= 2 or pos_p2p >= 10):
                reasons.append('MULTI_REVERSAL_DRIFT')
            if pred_pct > 0.0 and active_rev >= 2:
                reasons.append('H4_FALSE_PRED_TRIGGER')

    verdict = '+'.join(reasons) if reasons else ('STABLE' if active_rev <= 1 else 'MICRO_JITTER')

    summary.update(
        hw_enc_p2p=hw_p2p,
        hw_enc_std=hw_std,
        hw_enc_reversals=hw_rev,
        pos_p2p=pos_p2p,
        pos_reversals=pos_rev,
        def_rms=def_rms,
        lock_duty_pct=lock_pct,
        drive_cmd_events=drive_cmd_events,
        min_drive_age_ms=min_age,
        max_hold_frames=max_hold,
        dominant_channel=dom_ch,
        drive_opcodes=op_str,
        deadband_modes=db_str,
        unlock_events=unlock_str,
        hybrid_modes=','.join(hyb_set),
        eng1_active_pct=eng1_pct,
        pred_active_pct=pred_pct,
        t_raw_p2p=t_raw_p2p,
        t_avg_p2p=t_avg_p2p,
        t_shadow_p2p=t_shadow_p2p,
        grid_override_frames=grid_ov_cnt,
        jump_bypass_frames=jmp_byp_cnt,
        dedup_hits=dedup_hits,
        shadow_s2_holds=shadow_holds,
        s1_active_frames=s1_act_cnt,
        twin_override_frames=twin_ov_cnt,
        gsafe_hold_frames=gsafe_hold_cnt,
        t_s1_smooth_p2p=t_s1_sm_p2p,
        eye_lt_0xc0_frames=lt_0xc0_cnt,
        eye_win_override_frames=eye_ov_cnt,
        diagnosis=verdict,
    )
    return summary


def collect_inputs(paths: list) -> list:
    files = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            for child in sorted(path.rglob('*')):
                if child.is_file() and child.suffix.lower() in ('.nef', '.jpg', '.jpeg'):
                    files.append(child)
        elif path.is_file():
            files.append(path)
    return files


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('inputs', nargs='+', help='One or more .NEF / .JPG files or directories')
    ap.add_argument('--csv', type=Path, default=None, help='Write per-frame telemetry CSV to this path')
    ap.add_argument('--summary', type=Path, default=None, help='Write per-burst summary CSV to this path')
    ap.add_argument('--gap', type=float, default=1.2, help='Max inter-frame gap (seconds) within one burst')
    ap.add_argument('--sharpness', action='store_true', help='Compute optical Tenengrad sharpness inside AF box (requires cv2/numpy)')
    args = ap.parse_args()

    files = collect_inputs(args.inputs)
    if not files:
        raise SystemExit('No .NEF or .JPG files found in the specified inputs.')

    rows = [parse_photo(f, compute_sharpness=args.sharpness) for f in files]
    rows.sort(key=lambda r: (r['shutter_count'] or 0, r['epoch_s'] or 0.0, r['file']))

    bursts = group_into_bursts(rows, gap_seconds=args.gap)
    burst_summaries = []
    for idx, b_frames in enumerate(bursts, start=1):
        bid = f'B{idx:02d}'
        for seq_i, f in enumerate(b_frames):
            f['burst_id'] = bid
            f['frame_in_burst'] = seq_i
        burst_summaries.append(summarize_burst(idx, b_frames))

    if args.csv:
        args.csv.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = ['burst_id', 'frame_in_burst'] + [k for k in rows[0].keys() if k not in ('burst_id', 'frame_in_burst')]
        with args.csv.open('w', newline='', encoding='utf-8-sig') as fp:
            writer = csv.DictWriter(fp, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

    if args.summary:
        args.summary.parent.mkdir(parents=True, exist_ok=True)
        with args.summary.open('w', newline='', encoding='utf-8-sig') as fp:
            writer = csv.DictWriter(fp, fieldnames=list(burst_summaries[0].keys()))
            writer.writeheader()
            writer.writerows(burst_summaries)

    e7_total = sum(1 for r in rows if r['has_e7at'])
    print(f'Parsed {len(rows)} photos across {len(bursts)} burst(s) | E7AT telemetry present: {e7_total}/{len(rows)}')
    for s in burst_summaries:
        extra = f" drv_ev={s['drive_cmd_events']} op={s['drive_opcodes'] or '-'}" if s['drive_cmd_events'] != '' else ''
        v4_extra = (
            f" | Traw_p2p={s['t_raw_p2p']} Tavg_p2p={s['t_avg_p2p']} Tsh_p2p={s['t_shadow_p2p']}"
            f" grid_ov={s['grid_override_frames']} jmp={s['jump_bypass_frames']}"
            f" dedup={s['dedup_hits']}"
            + (f" s1_act={s['s1_active_frames']} lt0xC0={s['eye_lt_0xc0_frames']} eye_ov={s['eye_win_override_frames']}"
               + (f" twin_ov={s['twin_override_frames']} gsafe={s['gsafe_hold_frames']} Tsm_p2p={s['t_s1_smooth_p2p']}"
                  if s['twin_override_frames'] != '' else '')
               if s['s1_active_frames'] != '' else f" s2_hold={s['shadow_s2_holds']}")
        ) if s['t_raw_p2p'] != '' else ''
        print(
            f"  [{s['burst_id']}] {s['first_file']}..{s['last_file']} (n={s['frames']}, ver={s['e7at_ver'] or '-'}) "
            f"area={s['af_area']} sd={s['subject_detect']} a1={s['a1']} a3={s['a3_occ']}/{s['a3_mot']} "
            f"| HW_p2p={s['hw_enc_p2p']} HW_rev={s['hw_enc_reversals']} POS_p2p={s['pos_p2p']} "
            f"DEF_rms={s['def_rms']} lock%={s['lock_duty_pct']} ch={s['dominant_channel'] or '-'}{extra}{v4_extra} "
            f"hyb={s['hybrid_modes'] or '-'} eng1%={s['eng1_active_pct']} => {s['diagnosis']}"
        )


if __name__ == '__main__':
    main()
