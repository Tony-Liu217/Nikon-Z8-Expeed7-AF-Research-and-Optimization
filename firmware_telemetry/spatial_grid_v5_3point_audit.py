#!/usr/bin/env python3
"""Track 1 Reproducible 3-Point Firmware RE & Dataset III Empirical Cross-Check (Z8 C 3.11).

Strictly enforces Nikon/AGENTS.md Red Lines 1-4:
  - Deterministically verifies every instruction address, machine word, .data jump/kernel
    table, and 3-point dataflow chain (Upstream Writer -> Site Gate/Table -> Downstream
    Consumer) against official Nikon Z8 firmware V3.11 (Z_8_0311.bin).
  - Cross-checks the verified spatial cell selection addresses (0xA037D9440 actual winning
    cell vs 0xA037D9454 user area-zone seed cell) against Dataset III hardware telemetry
    (research/06_second_review_byAGY/data/phase3_v4_frames_cleaned.csv).
  - Exports machine-verifiable JSON digest and raw disassembly evidence text for
    clean-context adversarial review (AGENTS.md Section 7).
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import statistics
import struct
import sys

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FW = REPO_ROOT / "Z_8_0311.bin"
DEFAULT_TOOLKIT = REPO_ROOT / "NikonFirmwarePatch-v0.5.1"
DEFAULT_CSV = REPO_ROOT / "data" / "phase3_e7at_v4_pipeline_and_ab" / "phase3_v4_frames_cleaned.csv"
OUT_DIR = REPO_ROOT / "data" / "phase4_e7at_v5_spatial_and_occlusion"

EG_BASE_VA = 0x40160000
EG_BYTES = 81807711

DATA_SRC_EG_OFF = 0x04B13000
DATA_DST_VA = 0x0000000A02808000
DATA_SIZE = 0x002AD000


def va_to_eg_off(va: int) -> int:
    if EG_BASE_VA <= va < EG_BASE_VA + DATA_SRC_EG_OFF:
        return va - EG_BASE_VA
    if DATA_DST_VA <= va < DATA_DST_VA + DATA_SIZE:
        return DATA_SRC_EG_OFF + (va - DATA_DST_VA)
    raise ValueError(f"VA {va:#x} outside mapped .text/.rodata and initialized .data")


def read_u32(eg: bytes, va: int) -> int:
    return struct.unpack_from("<I", eg, va_to_eg_off(va))[0]


def read_u64(eg: bytes, va: int) -> int:
    return struct.unpack_from("<Q", eg, va_to_eg_off(va))[0]


def disasm_window(md, eg: bytes, start_va: int, end_va: int, title: str) -> str:
    lines = [f"=== {title} (0x{start_va:08X}..0x{end_va:08X}) ==="]
    off0 = va_to_eg_off(start_va)
    off1 = va_to_eg_off(end_va)
    for ins in md.disasm(eg[off0:off1], start_va):
        w = struct.unpack_from("<I", eg, ins.address - EG_BASE_VA)[0]
        lines.append(f"  0x{ins.address:08X}: {w:08x}  {ins.mnemonic:8s} {ins.op_str}")
    return "\n".join(lines)


def verify_insn(md, eg: bytes, va: int, expected_mnem: str, expected_substr: str = "") -> dict:
    off = va_to_eg_off(va)
    word = struct.unpack_from("<I", eg, off)[0]
    insns = list(md.disasm(eg[off : off + 4], va))
    assert len(insns) == 1, f"Failed to disassemble instruction @ {va:#x}"
    ins = insns[0]
    assert ins.mnemonic == expected_mnem, (
        f"Mnemonic mismatch @ {va:#x}: got '{ins.mnemonic} {ins.op_str}', expected '{expected_mnem}'"
    )
    if expected_substr:
        assert expected_substr in ins.op_str, (
            f"Operand mismatch @ {va:#x}: got '{ins.mnemonic} {ins.op_str}', expected substring '{expected_substr}'"
        )
    return {
        "va": f"0x{va:08X}",
        "word": f"0x{word:08X}",
        "asm": f"{ins.mnemonic} {ins.op_str}".strip(),
    }


def analyze_dataset_iii(csv_path: Path) -> dict:
    rows = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for r in reader:
            rows.append(r)

    burst_summary = {}
    by_burst = defaultdict(list)
    for r in rows:
        if r.get("is_dark_sep") == "1":
            continue
        by_burst[r["burst_id"]].append(r)

    def parse_opt_int(val: str):
        if val is None or val == "":
            return None
        return int(round(float(val)))

    for bid in sorted(by_burst.keys()):
        b_rows = by_burst[bid]
        d9440_cells = Counter()
        d9454_cells = Counter()
        differ_cnt = 0
        valid_e7at = 0
        traw_vals = []
        tavg_vals = []
        h0_vals = []
        hw_vals = []
        box_w_vals = []
        af_xy = []
        traw_by_d9440 = defaultdict(list)

        for r in b_rows:
            hw = parse_opt_int(r.get("hw_lens_enc", ""))
            if hw is not None:
                hw_vals.append(hw)
            bw = parse_opt_int(r.get("box_w", ""))
            if bw is not None:
                box_w_vals.append(bw)
            ax = parse_opt_int(r.get("af_x", ""))
            ay = parse_opt_int(r.get("af_y", ""))
            if ax is not None and ay is not None:
                af_xy.append((ax, ay))

            c440 = parse_opt_int(r.get("box_col", ""))
            r440 = parse_opt_int(r.get("box_row", ""))
            c454 = parse_opt_int(r.get("win_col", ""))
            r454 = parse_opt_int(r.get("win_row", ""))
            traw = parse_opt_int(r.get("t_raw_spatial", ""))
            tavg = parse_opt_int(r.get("t_avg_temporal", ""))
            h0 = parse_opt_int(r.get("h0_at_solver", ""))

            if c440 is not None and r440 is not None and c454 is not None and r454 is not None:
                valid_e7at += 1
                cell440 = f"({c440},{r440})"
                cell454 = f"({c454},{r454})"
                d9440_cells[cell440] += 1
                d9454_cells[cell454] += 1
                if cell440 != cell454:
                    differ_cnt += 1
                if traw is not None and abs(traw) < 1000000:
                    traw_vals.append(traw)
                    traw_by_d9440[cell440].append(traw)
                if tavg is not None and abs(tavg) < 1000000:
                    tavg_vals.append(tavg)
                if h0 is not None:
                    h0_vals.append(h0)

        per_cell_traw = {}
        for cell_k, vals in sorted(traw_by_d9440.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            per_cell_traw[cell_k] = {
                "n": len(vals),
                "median": float(statistics.median(vals)),
                "min": int(min(vals)),
                "max": int(max(vals)),
            }

        r0 = b_rows[0]
        burst_summary[bid] = {
            "n_frames": len(b_rows),
            "valid_e7at": valid_e7at,
            "condition_id": r0.get("condition_id", ""),
            "af_area_name": r0.get("af_area_name", ""),
            "subject_detect": r0.get("subject_detect", ""),
            "focus_mode": r0.get("focus_mode", ""),
            "d9440_actual_winning_cell_counts": dict(d9440_cells.most_common()),
            "d9454_area_seed_cell_counts": dict(d9454_cells.most_common()),
            "d9440_ne_d9454_count": differ_cnt,
            "d9440_ne_d9454_pct": round(100.0 * differ_cnt / valid_e7at, 2) if valid_e7at else 0.0,
            "d9440_is_14_8_count": d9440_cells.get("(14,8)", 0),
            "t_raw_median": float(statistics.median(traw_vals)) if traw_vals else None,
            "t_avg_median": float(statistics.median(tavg_vals)) if tavg_vals else None,
            "hw_enc_median": float(statistics.median(hw_vals)) if hw_vals else None,
            "box_w_median": float(statistics.median(box_w_vals)) if box_w_vals else None,
            "af_x_median": float(statistics.median([p[0] for p in af_xy])) if af_xy else None,
            "af_y_median": float(statistics.median([p[1] for p in af_xy])) if af_xy else None,
            "t_raw_by_actual_winning_cell_d9440": per_cell_traw,
        }

    # Aggregate Tripod 1 static 3D bird bursts P07-P09 vs P10-P11
    wide_birds_440 = Counter()
    wide_birds_traw_by_cell = defaultdict(list)
    for bid in ("P07", "P08", "P09"):
        for r in by_burst[bid]:
            c440 = parse_opt_int(r.get("box_col", ""))
            r440 = parse_opt_int(r.get("box_row", ""))
            traw = parse_opt_int(r.get("t_raw_spatial", ""))
            if c440 is not None and r440 is not None:
                ck = f"({c440},{r440})"
                wide_birds_440[ck] += 1
                if traw is not None and abs(traw) < 1000000:
                    wide_birds_traw_by_cell[ck].append(traw)

    sp_440 = Counter()
    for bid in ("P10", "P11"):
        for r in by_burst[bid]:
            c440 = parse_opt_int(r.get("box_col", ""))
            r440 = parse_opt_int(r.get("box_row", ""))
            if c440 is not None and r440 is not None:
                sp_440[f"({c440},{r440})"] += 1

    # Open-loop MF sweep (P01, P02) where Wide-L + Birds solver ran read-only in background
    # Filter frames where lens was near the bird focus band (-10860 <= H0 <= -10730) so PDAF is linear
    mf_near_band_by_cell = defaultdict(list)
    for bid in ("P01", "P02"):
        for r in by_burst[bid]:
            h0 = parse_opt_int(r.get("h0_at_solver", ""))
            traw = parse_opt_int(r.get("t_raw_spatial", ""))
            c440 = parse_opt_int(r.get("box_col", ""))
            r440 = parse_opt_int(r.get("box_row", ""))
            if (
                h0 is not None
                and -10860 <= h0 <= -10730
                and traw is not None
                and abs(traw) < 1000000
                and c440 is not None
                and r440 is not None
            ):
                mf_near_band_by_cell[f"({c440},{r440})"].append(traw)

    # Telemetry hygiene audit on Dataset III (AGENTS.md Section 3: Cardinality, Staleness, Lag r(k))
    hygiene_cols = [
        "h0_at_solver",
        "t_raw_spatial",
        "t_avg_temporal",
        "q_scaled",
        "f_q8_gate",
        "box_col",
        "box_row",
        "win_col",
        "win_row",
        "win_cap",
        "avg_cnt",
        "post_mode",
    ]
    col_hygiene = {}
    clean_rows = [r for r in rows if r.get("is_dark_sep") != "1"]
    for col in hygiene_cols:
        vals = [r.get(col, "") for r in clean_rows if r.get(col, "") != ""]
        cnt = Counter(vals)
        dom_val, dom_cnt = cnt.most_common(1)[0] if cnt else ("", 0)
        col_hygiene[col] = {
            "n_non_empty": len(vals),
            "n_total": len(clean_rows),
            "n_unique": len(cnt),
            "is_discrete_le5": len(cnt) <= 5,
            "dominant_value": dom_val,
            "dominant_share": round(dom_cnt / len(vals), 4) if vals else 0.0,
        }

    return {
        "total_clean_frames": sum(len(v) for v in by_burst.values()),
        "telemetry_hygiene_g1": col_hygiene,
        "p07_p09_wide_birds_total_frames": sum(wide_birds_440.values()),
        "p07_p09_d9440_cell_distribution": dict(wide_birds_440.most_common()),
        "p07_p09_d9440_at_14_8_count": wide_birds_440.get("(14,8)", 0),
        "p07_p09_traw_by_d9440_cell": {
            k: {
                "n": len(v),
                "median": float(statistics.median(v)),
                "p25": float(sorted(v)[len(v) // 4]),
                "p75": float(sorted(v)[(3 * len(v)) // 4]),
            }
            for k, v in sorted(wide_birds_traw_by_cell.items(), key=lambda kv: -len(kv[1]))
        },
        "p10_p11_single_point_total_frames": sum(sp_440.values()),
        "p10_p11_d9440_cell_distribution": dict(sp_440.most_common()),
        "p10_p11_d9440_at_14_8_count": sp_440.get("(14,8)", 0),
        "p01_p02_openloop_inband_traw_by_d9440_cell": {
            k: {"n": len(v), "median": float(statistics.median(v)), "min": min(v), "max": max(v)}
            for k, v in sorted(mf_near_band_by_cell.items(), key=lambda kv: -len(kv[1]))
        },
        "bursts": burst_summary,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--firmware", type=Path, default=DEFAULT_FW)
    ap.add_argument("--toolkit", type=Path, default=DEFAULT_TOOLKIT)
    ap.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR)
    args = ap.parse_args()

    sys.path.insert(0, str(args.toolkit.resolve()))
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from z8prores.package import Package, require_official_input

    raw_fw = args.firmware.resolve().read_bytes()
    fw_sha256 = hashlib.sha256(raw_fw).hexdigest()
    require_official_input(raw_fw)
    eg = Package(raw_fw).eg
    assert len(eg) == EG_BYTES, f"Unexpected EG size {len(eg)}"
    eg_sha256 = hashlib.sha256(eg).hexdigest()
    fw_identity = eg[0x14EAA90:0x14EAA98].decode("ascii")
    assert fw_identity == "03.11.b0", f"Unexpected EG identity {fw_identity}"

    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

    # -------------------------------------------------------------------------
    # 0. Boot Segment Mapping (.data & .bss)
    # -------------------------------------------------------------------------
    data_ram_off, data_sz, data_va = struct.unpack_from("<QQQ", eg, 0x401680C8 - EG_BASE_VA)
    data_eg_src = struct.unpack_from("<Q", eg, 0x40168148 - EG_BASE_VA)[0]
    assert (data_ram_off, data_sz, data_va, data_eg_src) == (
        0x8000,
        DATA_SIZE,
        DATA_DST_VA,
        DATA_SRC_EG_OFF,
    )
    bss_ram_off, bss_sz, bss_va = struct.unpack_from("<QQQ", eg, 0x401680E0 - EG_BASE_VA)
    assert (bss_ram_off, bss_sz, bss_va) == (0x2FB000, 0x0208E000, 0xA02AFB000)

    # -------------------------------------------------------------------------
    # 1. Chain 1A: Dual 29x17 (493-cell) Grids & Pre-Pooling Median Kernel
    # -------------------------------------------------------------------------
    # Decode .data pre-pooling kernel bounds @ 0xA029EB6DC (inclusive start) & 0xA029EB6FA (exclusive end)
    # 6 modes x 5 row slots [unused0, row-1, row, row+1, unused4] of signed int8
    off_s = va_to_eg_off(0xA029EB6DC)
    off_e = va_to_eg_off(0xA029EB6FA)
    kernel_modes = {}
    for m in range(6):
        s_row = [struct.unpack_from("<b", eg, off_s + m * 5 + k)[0] for k in range(5)]
        e_row = [struct.unpack_from("<b", eg, off_e + m * 5 + k)[0] for k in range(5)]
        active_cells = []
        for dr, slot_idx in ((-1, 1), (0, 2), (1, 3)):
            for dc in range(s_row[slot_idx], e_row[slot_idx]):
                active_cells.append((dc, dr))
        kernel_modes[f"mode_{m}"] = {
            "start_i8_5": s_row,
            "end_i8_5": e_row,
            "active_col_row_offsets": active_cells,
            "cell_count": len(active_cells),
        }

    assert kernel_modes["mode_1"]["cell_count"] == 1   # 1x1 single cell
    assert kernel_modes["mode_0"]["cell_count"] == 3   # 3x1 horizontal
    assert kernel_modes["mode_2"]["cell_count"] == 3   # 3x1 horizontal (clamped fallback)
    assert kernel_modes["mode_3"]["cell_count"] == 5   # 5x1 horizontal
    assert kernel_modes["mode_4"]["cell_count"] == 9   # 3x3 9-cell box
    assert kernel_modes["mode_5"]["cell_count"] == 15  # 5x3 15-cell box

    chain_1a_checks = [
        # Master runner sequence in 0x40E2CCC0 / 0x40E2BE80
        verify_insn(md, eg, 0x40E2CADC, "bl", "#0x40e1e340"),   # Unpack Grid A + pre-filter Grid B
        verify_insn(md, eg, 0x40E2CD94, "bl", "#0x40dff928"),   # Spatial pooling
        verify_insn(md, eg, 0x40E2D408, "bl", "#0x40e105f0"),   # Candidate conversion + temporal + commit
        # Grid A unpacker (unpooled raw 29x17 inside [x19 + 0x8B178])
        verify_insn(md, eg, 0x40E1ED3C, "madd", "x2, x4, x14, x2"), # 29-col row-major indexing
        verify_insn(md, eg, 0x40E1EEC0, "mov", "w8, #3"),       # Out-of-range clamp sets status = 3
        # Grid B 20-slot ring helper 0x40E20E70 (base 0xA037F4034, stride 0x2ECC)
        verify_insn(md, eg, 0x40E20EB8, "mov", "w10, #0x2ecc"), # 11,980-byte per-slot stride
        verify_insn(md, eg, 0x40DFFA6C, "bl", "#0x40e20e70"),   # 0x40DFF928 fetches active ring slot
        # Workspace 0xA037D9650 pointer table wiring both Grid B (+0xC0..+0xE0) and Grid A (+0xE8..+0xF8)
        verify_insn(md, eg, 0x40DFFA90, "stp", "[x26, #0xc0]"), # [+0xC0]=slot+0x004, [+0xC8]=slot+0x7B8
        verify_insn(md, eg, 0x40DFFA94, "stp", "[x26, #0xd0]"), # [+0xD0]=slot+0x9A5, [+0xD8]=slot+0xD80
        verify_insn(md, eg, 0x40DFFA98, "str", "[x26, #0xe0]"), # [+0xE0]=slot+0x115A
        verify_insn(md, eg, 0x40DFFAE8, "stp", "[x26, #0xe8]"), # [+0xE8]=GridA+0x73930, [+0xF0]=GridA+0x74C72
        verify_insn(md, eg, 0x40DFFAF0, "str", "[x26, #0xf8]"), # [+0xF8]=GridA+0x74898
        # Pre-pooling median + thresholded sdiv in 0x40E1E340 -> Grid B
        verify_insn(md, eg, 0x40E1F230, "cmp", "w10, #5"),      # subject_detect == 5 (Birds) per-cell map +0xB92
        verify_insn(md, eg, 0x40E1F854, "bl", "#0x40e0dbe8"),   # Exact selection-sort median of kernel neighbors
        verify_insn(md, eg, 0x40E1FC7C, "sdiv", "x11, x13, x11"), # Mean of neighbors within |v - med| <= thr
        verify_insn(md, eg, 0x40E1FC84, "madd", "x12, x26, x12, x9"), # Row*0x74 address in Grid B slot+0x004
    ]

    # -------------------------------------------------------------------------
    # 2. Chain 1B: Area-Mode Jump Tables, 0xA037D9440 vs 0xA037D9454, & 3-Layer Near-Priority MIN
    # -------------------------------------------------------------------------
    # Decode area_enum jump table @ 0xA029EA880 (9 entries for area_enum 1..9)
    jt_area_enum = [read_u64(eg, 0xA029EA880 + 8 * i) for i in range(9)]
    # Decode spatial family w23 jump table @ 0xA029EA8C8 (8 entries for w23 = 0..7)
    jt_w23_family = [read_u64(eg, 0xA029EA8C8 + 8 * i) for i in range(8)]

    assert jt_w23_family[0] == 0x40E0044C  # w23 == 0 -> 0x40E0045C: bl 0x40E02028 (Single-Point)
    assert jt_w23_family[1] == 0x40E0030C  # w23 == 1 -> Zone/Wide -> 0x40E00D14: bl 0x40E06A58 -> 0x40E09058
    assert jt_w23_family[2] == 0x40E0030C  # w23 == 2 -> Zone/Wide -> 0x40E00D14: bl 0x40E06A58 -> 0x40E09058

    chain_1b_checks = [
        # Role proof of 0xA037D9440 (actual winning cell) vs 0xA037D9454 (user area-zone seed cell)
        verify_insn(md, eg, 0x40DFF9E4, "str", "[x29]"),        # Init 0xA037D9440 = 0x7FFF7FFF
        verify_insn(md, eg, 0x40E00380, "str", "[x12]"),        # Pre-seed 0xA037D9454 from [x20 + 0x44..0x46]
        verify_insn(md, eg, 0x40E0182C, "ldrb", "[x29]"),       # Export 0xA037D9440 col -> summary +0x5EC
        verify_insn(md, eg, 0x40E01838, "strb", "[x21, #0x5ed]"), # Export 0xA037D9440 row -> summary +0x5ED
        # Single-Point handler 0x40E02028
        verify_insn(md, eg, 0x40E0045C, "bl", "#0x40e02028"),   # w23 == 0 calls Single-Point handler
        verify_insn(md, eg, 0x40E020F8, "cmp", "w8, #2"),       # Mode check before direct single-cell path
        verify_insn(md, eg, 0x40E021F4, "ldr", "w13, [x13, x9, lsl #2]"), # Direct read of single cell (col,row)
        verify_insn(md, eg, 0x40E023B0, "strh", "w10, [x17]"),  # Single-Point sets 0xA037D9440 == 0xA037D9454
        verify_insn(md, eg, 0x40E023CC, "str", "w13, [x19, #4]"), # Single-Point outputs single-cell defocus
        # Wide / Subject-Box handler 0x40E06A58 -> 0x40E09058 -> 0x40E0A2C0 / 0x40E0B8C0
        verify_insn(md, eg, 0x40E00D14, "bl", "#0x40e06a58"),
        verify_insn(md, eg, 0x40E06C3C, "bl", "#0x40e09058"),
        verify_insn(md, eg, 0x40E06C70, "bl", "#0x40e0a058"),       # Non-subject fallback -> 0x40E07288 overwrites D9454
        verify_insn(md, eg, 0x40E08DD0, "mov", "x23, #0x9454"),     # 0x40E07288 zone-wide MIN writes 0xA037D9454
        verify_insn(md, eg, 0x40E090DC, "str", "x9, [x10, #0xa0]"), # Live IPU subject-box ptr -> [0xA037D9650+0xA0]
        verify_insn(md, eg, 0x40E09184, "ldrsh", "w18, [x1, #0x28]"), # Head sub-box (+0x24, Slot 0) width check (+0x28)
        verify_insn(md, eg, 0x40E09270, "ldrh", "w8, [x23, #0x8c]"),  # +0x8C!=0 runs +0x88 (w4=0) skipping +0x24..+0x74
        verify_insn(md, eg, 0x40E092AC, "add", "x0, x23, #0x88"),  # Whole override sub-box (+0x88) passed to 0x40E0A2C0
        verify_insn(md, eg, 0x40E094A8, "cmp", "w20, #2"),          # ([[+0x88]+0x140] - 1) < 2 => in {1,2}
        verify_insn(md, eg, 0x40E094B4, "cset", "w4, lo"),          # Sets w4=1 dilation flag on Head (+0x24) iff [[+0x88]+0x140] in {1,2}
        verify_insn(md, eg, 0x40E094F4, "ldrsh", "w8, [x23, #0x66]"), # Eye #1 (+0x60, Slot 1) height h_eye1
        verify_insn(md, eg, 0x40E094F8, "cmp", "w8, #0xc0"),        # #0xC0 (192) minimum Eye #1 height gate when [+0x140] not in {0,3}
        verify_insn(md, eg, 0x40E09528, "add", "x0, x23, #0x60"),   # Eye #1 (+0x60, w4=0) passed to 0x40E0A2C0 only if h >= 0xC0
        verify_insn(md, eg, 0x40E09568, "ldrsh", "w8, [x23, #0x7a]"), # Eye #2 (+0x74, Slot 2) height h_eye2
        verify_insn(md, eg, 0x40E0956C, "cmp", "w8, #0xc0"),        # #0xC0 (192) minimum Eye #2 height gate
        verify_insn(md, eg, 0x40E0959C, "add", "x0, x23, #0x74"),   # Eye #2 (+0x74, w4=0) passed to 0x40E0A2C0 only if h >= 0xC0
        verify_insn(md, eg, 0x40E09638, "cmp", "w2, w10"),          # Head (+0x24) == 0x7FFFFFFF skips eye check @ 0x40E09804
        verify_insn(md, eg, 0x40E097C4, "cmp", "w9, #0xc0"),        # #0xC0 Eye #1 height gate in alternate <0x780 path
        verify_insn(md, eg, 0x40E09828, "subs", "w10, w8, w2"),     # defocus_eye - defocus_head
        verify_insn(md, eg, 0x40E0983C, "b.gt", "#0x40e09a8c"),     # |def_eye - def_head| > 0x15DFF discards Eye -> Head (+0x24)
        # Layer 1: Sensor 29x17 physical strip geometry in 0x40E0A2C0 (row pitch 0x120, active strip 0x60)
        verify_insn(md, eg, 0x40E0A320, "ldr", "w15, [x24, #0x40]"), # Column pitch [0xA037D9650+0x40]
        verify_insn(md, eg, 0x40E0A338, "ldp", "w16, w13, [x24, #0x44]"), # Column width (+0x44) & x0 (+0x48)
        verify_insn(md, eg, 0x40E0A3BC, "ldr", "w15, [x13, #0x64]"), # Row shift multiplier [[+0x88]+0x64] (* 0x60)
        verify_insn(md, eg, 0x40E0A3E0, "add", "w1, w15, #0x60"),  # Row 0 active PDAF strip height = 0x60 (96)
        verify_insn(md, eg, 0x40E0A3F0, "add", "w2, w15, #0x120"), # Row 1 start offset = 0x120 (288 pitch; 1/3 duty)
        # Layer 2: Explicit +-1 row vertical dilation for 1-row Eye/Head boxes (w4 bit 0 == 1) in 0x40E0A2C0
        verify_insn(md, eg, 0x40E0A84C, "tbz", "w4, #0"),       # w4 == 1 passed for Eye (+0x24) & Head (+0x38)
        verify_insn(md, eg, 0x40E0A858, "cmp", "w11, #1"),      # If row_end - row_start == 1:
        verify_insn(md, eg, 0x40E0A860, "sub", "w11, w23, #1"), #   row_start -= 1 (dilate upward)
        verify_insn(md, eg, 0x40E0A868, "add", "w11, w25, #1"), #   row_end   += 1 (dilate downward into chest!)
        # Layer 3A: Strict MIN(raw_defocus) (= nearest-to-camera winner-take-all) on unpooled Grid A (+0xE8/+0xF0)
        verify_insn(md, eg, 0x40E0A8DC, "ldr", "w18, [x13, x17, lsl #2]"), # Load unpooled Grid A cell defocus
        verify_insn(md, eg, 0x40E0A8E0, "cmp", "w27, w18"),     # Compare current w_best (w27) vs cell defocus (w18)
        verify_insn(md, eg, 0x40E0A8E4, "b.le", "#0x40e0a8f4"), # Keep smaller (MORE NEGATIVE = NEARER!) defocus
        # Layer 3B: Identical strict MIN(raw_defocus) in alternate path 0x40E0B8C0 (< 0x780 threshold)
        verify_insn(md, eg, 0x40E0C3DC, "ldp", "[x9, #0xe8]"),  # Also loads unpooled Grid A (+0xE8/+0xF0)
        verify_insn(md, eg, 0x40E0C408, "cmp", "w26, w16"),     # w_best vs cell defocus
        verify_insn(md, eg, 0x40E0C40C, "b.le", "#0x40e0c41c"), # Keep smaller (NEARER) defocus
        # Layer 3C: Ascending comparator 0x40E04EC8 (*a - *b) for wider boxes (col_span >= 5) & secondary near override
        verify_insn(md, eg, 0x40E04ED0, "sub", "w0, w9, w8"),   # Ascending i32 qsort (*a - *b: most negative first)
        verify_insn(md, eg, 0x40E0B024, "subs", "w8, w27, w0"), # Secondary near-override delta check (>= 0x1F401)
        # Winning cell written to 0xA037D9440 in 0x40E09058
        verify_insn(md, eg, 0x40E09C98, "strh", "w8, [x11]"),   # Writes winning col to 0xA037D9440
        verify_insn(md, eg, 0x40E09C9C, "strh", "w1, [x11, #2]"), # Writes winning row to 0xA037D9442
        # Birds (subject_detect == 5) 3-column horizontal latch 0xA037D9638 + countdown 0xA037D9634
        verify_insn(md, eg, 0x40E05758, "mov", "x21, #0x9634"), # 0xA037D9634 countdown timer address
        verify_insn(md, eg, 0x40E05768, "mov", "x22, #0x9638"), # 0xA037D9638 3-col horizontal latch address
    ]

    # -------------------------------------------------------------------------
    # 3. Chain 1C: 0x40E15E58 -> 0x40DB76B0 Sign Law & 0x40E121A8 -> 0x40E16250 Temporal Commit
    # -------------------------------------------------------------------------
    chain_1c_checks = [
        # 0x40E15E58 Candidate defocus -> encoder target step T_raw ([U+0x08])
        verify_insn(md, eg, 0x40E15F68, "smull", "x8, w8, w22"),  # Divide by 1000 (0x10624DD3 >> 38)
        verify_insn(md, eg, 0x40E15F78, "bl", "#0x40db76b0"),     # Optical defocus -> Q8 lens steps converter
        verify_insn(md, eg, 0x40DB7830, "eor", "w10, w1, w0"),    # Sign-preserving product sign check in converter
        verify_insn(md, eg, 0x40E15FB4, "sub", "w8, w9, w8, asr #8"), # T_raw = H_cap - ((steps_q8 + lead_q8) >> 8)
        verify_insn(md, eg, 0x40E15FB8, "stp", "w8, w8, [x10, #4]"),  # Store T_raw -> [U + 0x04] & [U + 0x08]
        # 64-frame temporal ring 0x40E121A8 -> [U + 0x1908]
        verify_insn(md, eg, 0x40E14D50, "sdiv", "w13, w13, w11"), # Multi-frame mean when win_cap>0 & avg_cnt>0
        verify_insn(md, eg, 0x40E14D58, "str", "w13, [x14, #0x1908]"),
        verify_insn(md, eg, 0x40E14D74, "str", "w12, [x13, #0x1908]"), # Direct pass-through [U+0x08] -> [U+0x1908]
        verify_insn(md, eg, 0x40E14F00, "ldrh", "w8, [x8, #0x174]"),   # Q8 micro-damping weight when [P10+0x18]==1
        verify_insn(md, eg, 0x40E14F20, "str", "w8, [x20, #0x1908]"),
        # End-of-cycle commit in 0x40E105F0 -> 0x40E16250 -> servo reader 0x40E0EA54
        verify_insn(md, eg, 0x40E115C4, "bl", "#0x40e16250"),     # Shift 64-slot ring & commit U+0x1900 -> U+0x193C
        verify_insn(md, eg, 0x40E16CF8, "mov", "w9, #0x193c"),    # Destination U + 0x193C
        verify_insn(md, eg, 0x40E16D08, "bl", "#0x4127a900"),     # memcpy(U+0x193C, U+0x1900, 0x3C) => U+0x1944 = T_avg
        verify_insn(md, eg, 0x40E0EA54, "ldr", "w8, [x8, #0x44]"),# Servo reads [P58 + 0x44] == [U + 0x1944] (T_avg)
    ]

    # -------------------------------------------------------------------------
    # 4. Chain 1D: u16[P30 + 2] ([x19 + 0x89E8E]) 3-Point Closure
    # -------------------------------------------------------------------------
    chain_1d_checks = [
        # Upstream writer in MAIN: 0x40E2BF14 -> 0x40E1A3D0 -> 0x40E19F60(x0=[x26+0xB0], x1=P30)
        verify_insn(md, eg, 0x40E2BF14, "bl", "#0x40e1a3d0"),
        verify_insn(md, eg, 0x40E19F9C, "str", "w10, [x1]"),       # Fallback 0x00800080 -> P30+0=0x80, P30+2=0x80
        verify_insn(md, eg, 0x40E1A220, "ldrh", "w9, [x0, #0x6bc]"), # Live/stopped-down Q8 effective F-number
        verify_insn(md, eg, 0x40E1A228, "strh", "w9, [x1, #2]"),   # Write u16[P30 + 2] (Branch A)
        verify_insn(md, eg, 0x40E1A280, "ldrh", "w9, [x0, #0x6ba]"), # Open-aperture Q8 effective F-number
        verify_insn(md, eg, 0x40E1A284, "strh", "w9, [x1, #2]"),   # Write u16[P30 + 2] (Branch B)
        verify_insn(md, eg, 0x40E1A2D4, "strh", "w9, [x1, #2]"),   # Cached 0xA037DF400 fallback (Branch C)
        # Downstream consumers verifying Q8 effective F-number semantics (F_eff * 256)
        verify_insn(md, eg, 0x40E12128, "ldrh", "w11, [x8, #2]"),  # Temporal window cap table reader
        verify_insn(md, eg, 0x40E12130, "cmp", "w11, #0x2d4"),     # f/2.83 * 256 = 724 (0x2D4)
        verify_insn(md, eg, 0x40E12140, "cmp", "w11, #0x400"),     # f/4.00 * 256 = 1024 (0x400)
        verify_insn(md, eg, 0x40E12150, "cmp", "w11, #0x5a9"),     # f/5.66 * 256 = 1449 (0x5A9)
        verify_insn(md, eg, 0x40E12160, "cmp", "w11, #0x800"),     # f/8.00 * 256 = 2048 (0x800)
        verify_insn(md, eg, 0x40E0E80C, "ldrh", "w9, [x9, #2]"),   # Deadband Q8 F-number selector u16[P30 + 2]
        verify_insn(md, eg, 0x40E0E810, "cmp", "w9, #0x2d4"),      # F_eff < f/2.83 -> #0x500 (@0x40E0EA38) else #0xF00
        verify_insn(md, eg, 0x40E0E818, "cmp", "w8, #0xf00"),      # Standard/telephoto deadband |q_scaled| <= 3840
        verify_insn(md, eg, 0x40E0EA38, "cmp", "w8, #0x500"),      # Bright-lens (<f/2.83) deadband |q_scaled| <= 1280
        verify_insn(md, eg, 0x40E1AB34, "subs", "w13, w12, #0x169"), # Piecewise interp breakpoint f/1.41 (0x169)
        verify_insn(md, eg, 0x40E1AB70, "subs", "w14, w12, #0x200"), # Piecewise interp breakpoint f/2.00 (0x200)
        verify_insn(md, eg, 0x40E1B5A4, "subs", "w14, w12, #0x400"), # Piecewise interp breakpoint f/4.00 (0x400)
        verify_insn(md, eg, 0x40E1B5E8, "subs", "w13, w12, #0x5a9"), # Piecewise interp breakpoint f/5.66 (0x5A9)
    ]

    # -------------------------------------------------------------------------
    # 5. Cross-check against Dataset III (phase3_v4_frames_cleaned.csv)
    # -------------------------------------------------------------------------
    dataset_iii = analyze_dataset_iii(args.csv.resolve())
    assert dataset_iii["p07_p09_wide_birds_total_frames"] == 61
    assert dataset_iii["p07_p09_d9440_at_14_8_count"] == 0
    assert dataset_iii["p10_p11_single_point_total_frames"] == 42
    assert dataset_iii["p10_p11_d9440_at_14_8_count"] == 42

    # -------------------------------------------------------------------------
    # 6. Export JSON Digest & Raw Disassembly Evidence Windows
    # -------------------------------------------------------------------------
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    digest = {
        "firmware": {
            "path": str(args.firmware.resolve()),
            "file_sha256": fw_sha256,
            "eg_sha256": eg_sha256,
            "eg_bytes": EG_BYTES,
            "identity": fw_identity,
            "boot_data_segment": {
                "eg_src_offset": f"0x{data_eg_src:08X}",
                "ram_va_start": f"0x{data_va:09X}",
                "ram_va_end": f"0x{data_va + data_sz:09X}",
                "size_bytes": f"0x{data_sz:08X}",
            },
            "boot_bss_segment": {
                "ram_va_start": f"0x{bss_va:09X}",
                "ram_va_end": f"0x{bss_va + bss_sz:09X}",
                "size_bytes": f"0x{bss_sz:08X}",
            },
        },
        "chain_1a_dual_493_grids_and_prefilter": {
            "pre_pooling_kernel_table_0xA029EB6DC_0xA029EB6FA": kernel_modes,
            "verified_instructions": chain_1a_checks,
        },
        "chain_1b_spatial_pooling_and_v4_label_correction": {
            "area_enum_jump_table_0xA029EA880": [f"0x{x:08X}" for x in jt_area_enum],
            "w23_family_jump_table_0xA029EA8C8": [f"0x{x:08X}" for x in jt_w23_family],
            "v4_field_label_self_correction": {
                "0xA037D9440": {
                    "old_v4_csv_column": "box_col, box_row",
                    "verified_firmware_role": "ACTUAL_WINNING_SUBJECT_OR_POINT_CELL (init 0x7FFF7FFF @ 0x40DFF9E4, written by 0x40E09058 @ 0x40E09C98, fallback 0x40E07288, or 0x40E02028 @ 0x40E023B0, exported to Nikon AF summary +0x5EC..0x5ED @ 0x40E0182C)",
                },
                "0xA037D9454": {
                    "old_v4_csv_column": "win_col, win_row",
                    "verified_firmware_role": "AREA_ZONE_SEED_OR_FALLBACK_SCAN_CELL (pre-seeded @ 0x40E00380 & 0x40E045B4 from [input+0x44..0x46] before 0x40E06A58; untouched when 0x40E09058 subject-box evaluator runs, but overwritten by zone-wide MIN scan 0x40E06C70->0x40E0A058->0x40E07288 @ 0x40E08DD0 when subject-box path falls back)",
                },
            },
            "verified_instructions": chain_1b_checks,
        },
        "chain_1c_defocus_conversion_and_temporal_commit": {
            "verified_instructions": chain_1c_checks,
        },
        "chain_1d_p30_plus_2_q8_effective_fnumber": {
            "verified_instructions": chain_1d_checks,
            "external_boundary_note": "MAIN internal writer 0x40E19F60 (@ 0x40E1A228/0x40E1A284/0x40E1A2D4) copies u16[lens_opt_pkt + 0x6BC / +0x6BA] into u16[P30 + 2]; lens-MCU / mount-IPC producer populating lens_opt_pkt before [x26+0xB0] is outside MAIN AF solver and marked unverified across MCU boundary.",
        },
        "dataset_iii_cross_check": dataset_iii,
    }

    json_path = out_dir / "track1_3point_re_digest.json"
    json_path.write_text(json.dumps(digest, indent=2, ensure_ascii=False), encoding="utf-8")

    disasm_blocks = [
        disasm_window(md, eg, 0x40161360, 0x401613B0, "Boot .bss & .data Segment Loader"),
        disasm_window(md, eg, 0x40E2BEF0, 0x40E2BF20, "Master AF Pre-Tick: Optical Struct 0x40E18B60 & P30 Writer 0x40E1A3D0"),
        disasm_window(md, eg, 0x40E2CAB0, 0x40E2CAE0, "Master AF Pre-Tick: 493-Cell Unpacker & Pre-Filter 0x40E1E340"),
        disasm_window(md, eg, 0x40E2CD58, 0x40E2CD98, "Master AF Tick: Spatial Pooling Entry 0x40DFF928"),
        disasm_window(md, eg, 0x40E2D3E8, 0x40E2D414, "Master AF Tick: Candidate Conversion & Temporal Solver 0x40E105F0"),
        disasm_window(md, eg, 0x40E1ED20, 0x40E1EF08, "Chain 1A: Unpooled Grid A (+0x73930/+0x74C72) Unpacker inside 0x40E1E340"),
        disasm_window(md, eg, 0x40E1F228, 0x40E1F2BC, "Chain 1A: Birds (subject_detect==5) Grid B Flag +0xB92"),
        disasm_window(md, eg, 0x40E1F840, 0x40E1F880, "Chain 1A: Exact Median Helper Call 0x40E0DBE8 in Pre-Filter"),
        disasm_window(md, eg, 0x40E1FBFC, 0x40E1FCB0, "Chain 1A: Thresholded sdiv Pre-Filter -> Grid B"),
        disasm_window(md, eg, 0x40DFF9D0, 0x40DFFB00, "Chain 1B: 0x40DFF928 Entry, 0xA037D9440 Init, & Grid B/A Pointer Wiring (+0xC0..+0xF8)"),
        disasm_window(md, eg, 0x40E00368, 0x40E00390, "Chain 1B: 0xA037D9454 Pre-Seeded with Area Zone Center"),
        disasm_window(md, eg, 0x40E00448, 0x40E00470, "Chain 1B: Single-Point Call Site 0x40E0045C -> bl 0x40E02028"),
        disasm_window(md, eg, 0x40E00C28, 0x40E00D34, "Chain 1B: w23 Spatial Family Switch (Single-Point vs Subject-Box 0x40E06A58)"),
        disasm_window(md, eg, 0x40E01820, 0x40E01850, "Chain 1B: 0xA037D9440 Exported as Winning Cell to Nikon AF Summary +0x5EC..0x5ED"),
        disasm_window(md, eg, 0x40E020F0, 0x40E02204, "Chain 1B: Single-Point 0x40E02028 Direct Single-Cell Read"),
        disasm_window(md, eg, 0x40E02370, 0x40E023EC, "Chain 1B: Single-Point 0x40E02028 Output (Sets D9440 == D9454)"),
        disasm_window(md, eg, 0x40E06C20, 0x40E06C84, "Chain 1B: 0x40E06A58 Calling 0x40E09058 vs Fallback 0x40E0A058"),
        disasm_window(md, eg, 0x40E08DC8, 0x40E08E08, "Chain 1B: 0x40E07288 Zone-Wide Fallback Overwriting 0xA037D9454"),
        disasm_window(md, eg, 0x40E090A8, 0x40E091A0, "Chain 1B: 0x40E09058 Live IPU Subject-Box Descriptor Pointer [0xA037D9650+0xA0]"),
        disasm_window(md, eg, 0x40E09270, 0x40E092D8, "Chain 1B: 0x40E09058 +0x8C Gate & Whole Sub-Box (+0x88, w4=0) Call"),
        disasm_window(md, eg, 0x40E0947C, 0x40E095B0, "Chain 1B: 0x40E09058 Head (+0x24, w4=1) & Eye #1/#2 (+0x60/+0x74) #0xC0 Height Gate"),
        disasm_window(md, eg, 0x40E09628, 0x40E09650, "Chain 1B: 0x40E09058 Head Valid Check Before Eye Arbitration"),
        disasm_window(md, eg, 0x40E09790, 0x40E09844, "Chain 1B: 0x40E09058 <0x780 Eye #0xC0 Gate & #0x15DFF Eye-vs-Head Disagreement Fallback"),
        disasm_window(md, eg, 0x40E09A8C, 0x40E09AF0, "Chain 1B: 0x40E09A8C Head Fallback Target & <0x780 Eye #2 #0xC0 Gate"),
        disasm_window(md, eg, 0x40E09C70, 0x40E09CC0, "Chain 1B: 0x40E09058 Writing Final Winning Cell to 0xA037D9440"),
        disasm_window(md, eg, 0x40E0A2FC, 0x40E0A440, "Chain 1B: 0x40E0A2C0 Sub-Box (cx,cy,w,h) -> 29x17 Strip Overlap (pitch 0x120, strip 0x60)"),
        disasm_window(md, eg, 0x40E0A838, 0x40E0A918, "Chain 1B: 0x40E0A2C0 +-1 Row Vertical Dilation & Strict MIN(raw_defocus) on Unpooled Grid A"),
        disasm_window(md, eg, 0x40E0B010, 0x40E0B048, "Chain 1B: 0x40E0A2C0 0x1F401 Secondary Near-Override"),
        disasm_window(md, eg, 0x40E0C3D0, 0x40E0C424, "Chain 1B: 0x40E0B8C0 Strict MIN(raw_defocus) on Unpooled Grid A"),
        disasm_window(md, eg, 0x40E04EC8, 0x40E04EE0, "Chain 1B: 0x40E04EC8 Ascending qsort Comparator (*a - *b)"),
        disasm_window(md, eg, 0x40E05748, 0x40E0579C, "Chain 1B: 0x40E05748 Latch Timer 0xA037D9634 & 3-Col Latch 0xA037D9638"),
        disasm_window(md, eg, 0x40E15EC0, 0x40E15FC4, "Chain 1C: 0x40E15E58 Defocus -> 0x40DB76B0 -> T_raw ([U+0x08])"),
        disasm_window(md, eg, 0x40DB7808, 0x40DB7860, "Chain 1C: 0x40DB7808 Sign-Preserving Optical Converter Core"),
        disasm_window(md, eg, 0x40E14D20, 0x40E14DF0, "Chain 1C: 0x40E121A8 64-Frame Ring Average & Direct Copy -> [U+0x1908]"),
        disasm_window(md, eg, 0x40E14EF0, 0x40E14F30, "Chain 1C: 0x40E121A8 Micro-Damping Q8 Weight [P18+0x174] -> [U+0x1908]"),
        disasm_window(md, eg, 0x40E115B8, 0x40E115DC, "Chain 1C: 0x40E105F0 End-of-Cycle Call to 0x40E16250"),
        disasm_window(md, eg, 0x40E16CF0, 0x40E16D10, "Chain 1C: 0x40E16250 Committing [U+0x1900..0x193B] -> [U+0x193C..0x1977] (T_avg @ U+0x1944)"),
        disasm_window(md, eg, 0x40E0E7E8, 0x40E0E828, "Chain 1D: 0x40E0E530 Deadband Selector u16[P30+2] < 0x2D4 -> #0x500 else #0xF00"),
        disasm_window(md, eg, 0x40E0EA38, 0x40E0EA60, "Chain 1C/1D: 0x40E0EA38 (#0x500 Gate) & 0x40E0EA54 Servo Target Load [P58+0x44] ([U+0x1944])"),
        disasm_window(md, eg, 0x40E19F60, 0x40E19FA8, "Chain 1D: 0x40E19F60 Fallback Writer of P30+0..P30+2 (0x00800080)"),
        disasm_window(md, eg, 0x40E1A1F8, 0x40E1A2E0, "Chain 1D: 0x40E19F60 Primary Writers of u16[P30+2] (+0x6BC / +0x6BA / 0xA037DF400)"),
        disasm_window(md, eg, 0x40E12128, 0x40E121A4, "Chain 1D: 0x40E12128 Q8 F-Number Breakpoint Table (#0x2D4..#0x1000)"),
        disasm_window(md, eg, 0x40E1AB28, 0x40E1ABC8, "Chain 1D: 0x40E1AB28 Q8 F-Number Piecewise Linear Interpolation (#0x169..#0x200)"),
    ]
    disasm_path = out_dir / "track1_disasm_evidence.txt"
    disasm_path.write_text("\n\n".join(disasm_blocks) + "\n", encoding="utf-8")

    print(f"[OK] Firmware verified: {fw_identity} (SHA256={fw_sha256[:16]}..., EG={eg_sha256[:16]}...)")
    print(
        f"[OK] All {len(chain_1a_checks) + len(chain_1b_checks) + len(chain_1c_checks) + len(chain_1d_checks)} "
        f"3-point instruction assertions PASSED."
    )
    print("[OK] Pre-pooling .data kernel modes (0xA029EB6DC..0xA029EB6FA):")
    for mk, mv in kernel_modes.items():
        print(f"     {mk}: {mv['cell_count']:2d} cells -> {mv['active_col_row_offsets']}")
    print(
        f"[OK] Dataset III P07-P09 (Wide-L/Wide-C1 + Birds, N={dataset_iii['p07_p09_wide_birds_total_frames']}): "
        f"0xA037D9440 actual winning cell = {dataset_iii['p07_p09_d9440_cell_distribution']} "
        f"(at (14,8): {dataset_iii['p07_p09_d9440_at_14_8_count']}/61 = 0.0%)"
    )
    print(
        f"[OK] Dataset III P10-P11 (Single-Point, N={dataset_iii['p10_p11_single_point_total_frames']}): "
        f"0xA037D9440 actual winning cell = {dataset_iii['p10_p11_d9440_cell_distribution']} "
        f"(at (14,8): {dataset_iii['p10_p11_d9440_at_14_8_count']}/42 = 100.0%)"
    )
    print("[OK] P01-P02 open-loop MF sweep (-10860 <= H0 <= -10730) T_raw by actual winning cell 0xA037D9440:")
    for ck, cv in dataset_iii["p01_p02_openloop_inband_traw_by_d9440_cell"].items():
        print(f"     cell {ck}: n={cv['n']:2d}, median T_raw={cv['median']:.1f} (min={cv['min']}, max={cv['max']})")
    print(f"[OK] Wrote JSON digest: {json_path}")
    print(f"[OK] Wrote Disasm dump: {disasm_path}")


if __name__ == "__main__":
    main()
