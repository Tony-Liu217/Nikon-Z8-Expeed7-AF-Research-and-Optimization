#!/usr/bin/env python3
"""Reproducible static ARM64 firmware verification script for Nikon Z8 (C 3.11).

Unpacks Z_8_0311.bin (EG image @ VA 0x40160000), asserts selected exact ARM64 machine words
and boot segment descriptors across all 11 AF subsystems, scans two reference patterns for the
top-of-.bss telemetry window, and exports:
  - data/nikon_z8_af_re_digest.json
  - data/nikon_z8_af_disasm_proof.txt

Strictly read-only on Z_8_0311.bin.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
MANUAL_DIR = SCRIPT_DIR.parent
DATA_DIR = MANUAL_DIR / "data"
WORKSPACE = MANUAL_DIR.parents[1] if MANUAL_DIR.parent.name == "research" else MANUAL_DIR.parent

import capstone  # noqa: E402

EG_BASE_VA = 0x40160000
EG_START = 581844
EG_BYTES = 81807711
EXPECTED_SHA256 = "d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96"


# Exact verified ARM64 instruction words (VA, expected_u32, subsystem, annotation_only).
# Every word below was directly read from Z_8_0311.bin EG image via Capstone.
VERIFIED_WORDS: list[tuple[int, int, str, str]] = [
    # --- 01. Boot MMU & Master AF Runner ---
    (0x4016136C, 0x321E07E3, "01_boot_runner", "MMU .bss attr=0xC (RW cached, boot-zeroed)"),
    (0x40E2BEC8, 0xD2819013, "01_boot_runner", "Master AF ctx base lo16 0x0C80 -> x19=0xA03870C80"),
    (0x40E2BECC, 0xF2A070F3, "01_boot_runner", "Master AF ctx base mid16 0x0387 -> x19=0xA03870C80"),
    (0x40E2BEE4, 0x97FFB1C9, "01_boot_runner", "bl 0x40E18608 (pre-config AF helper)"),
    (0x40E2BF0C, 0x97FFB315, "01_boot_runner", "bl 0x40E18B60 (AF config & menu unpacker)"),
    (0x40E2BF14, 0x97FFB92F, "01_boot_runner", "bl 0x40E1A3D0 (post-config AF setup)"),
    (0x40E2CCF0, 0xD2819013, "01_boot_runner", "0x40E2CCC0 runner loads x19=0xA03870C80"),
    (0x40E2CD20, 0x6B09011F, "01_boot_runner", "Compare AF frame seq [x19+0x89FD8] vs [x19+0x8B280]"),
    (0x40E2CD94, 0x97FF4AE5, "01_boot_runner", "bl 0x40DFF928 (grid geometry & IPU double-buffer prep)"),
    # --- 02. AF Config & Menu Unpacker (0x40E18B60) ---
    (0x40E18DD0, 0xF940B2C8, "02_config_xopt", "Load 2x fine Grid A window params [x22+0x160]"),
    (0x40E18DD4, 0xF908B268, "02_config_xopt", "Store offset_1160..1167 -> [x19+0x1160]"),
    (0x40E18DD8, 0xF940B6C8, "02_config_xopt", "Load Bank-0 offset params [x22+0x168]"),
    (0x40E18DDC, 0xF908B668, "02_config_xopt", "Store offset_1168/116A -> [x19+0x1168]"),
    (0x40E191C0, 0xB945CF28, "02_config_xopt", "Load vertical strip phase [x25+0x5CC]"),
    (0x40E191C4, 0x71000D1F, "02_config_xopt", "Clamp row_shift_64 < 3 (0..2)"),
    (0x40E191CC, 0xB911EE68, "02_config_xopt", "Store row_shift_64 -> [x19+0x11EC] (x_opt+0x64)"),
    (0x40E191F8, 0xB941B320, "02_config_xopt", "Load AF area selector [x25+0x1B0]"),
    (0x40E191FC, 0x97FFD2D9, "02_config_xopt", "bl 0x40E0DD60 (area family mapper)"),
    (0x40E19200, 0xB9119E60, "02_config_xopt", "Store area family -> [x19+0x119C] (x_opt+0x14)"),
    (0x40E192D8, 0x97F97C90, "02_config_xopt", "bl 0x40C78518 (live view dimension lookup)"),
    (0x40E192E8, 0x79251A68, "02_config_xopt", "Store live view width -> [x19+0x128C] (x_opt+0x104)"),
    (0x40E19308, 0xB941A328, "02_config_xopt", "Load focus/servo mode [x25+0x1A0]"),
    (0x40E19318, 0xB911B668, "02_config_xopt", "Store servo mode 1..3 -> [x19+0x11B4] (x_opt+0x2C)"),
    (0x40E19320, 0x97FFD27E, "02_config_xopt", "bl 0x40E0DD18 (subject tracking active mapper)"),
    (0x40E19328, 0xB911A260, "02_config_xopt", "Store subject tracking flag -> [x19+0x11A0] (x_opt+0x18)"),
    (0x40E1947C, 0xB9420B2A, "02_config_xopt", "Load a3 Blocked Shot AF Response [x25+0x208]"),
    (0x40E1948C, 0x7100155F, "02_config_xopt", "Check (a3_occ - 1) < 5 (levels 0..4)"),
    (0x40E19494, 0xB911D26A, "02_config_xopt", "Store a3_occ -> [x19+0x11D0] (x_opt+0x48)"),
    (0x40E19498, 0xB9420F2A, "02_config_xopt", "Load a3 Subject Motion [x25+0x20C]"),
    (0x40E194A4, 0xB911D66A, "02_config_xopt", "Store a3_motion (0/1) -> [x19+0x11D4] (x_opt+0x4C)"),
    (0x40E197F4, 0xB943572A, "02_config_xopt", "Load camera orientation [x25+0x354]"),
    (0x40E19808, 0xB912CA6A, "02_config_xopt", "Store orient_140 (0..3) -> [x19+0x12C8] (x_opt+0x140)"),
    (0x40E199D8, 0xF9442328, "02_config_xopt", "Load subject_detect [x25+0x840]"),
    (0x40E199DC, 0xF9096A68, "02_config_xopt", "Store subject_detect -> [x19+0x12D0] (x_opt+0x148)"),
    (0x40E19B40, 0x5298D809, "02_config_xopt", "Hold timer threshold lo16 0xC6C0 (0x2DC6C0 = 3,000,000 raw ticks)"),
    (0x40E19B44, 0x72A005A9, "02_config_xopt", "Hold timer threshold hi16 0x002D (0x2DC6C0 -> 0x40E23648; time unit untraced)"),
    (0x40E19B5C, 0x940026BB, "02_config_xopt", "bl 0x40E23648 (hold timer state check)"),
    # --- 03. Dual-Grid Sensor Architecture (Grid A & Grid B) ---
    (0x40DFF96C, 0xD287AA00, "03_dual_grid", "IPU double-buffer dst lo16 0x3D50 (0xA037D3D50)"),
    (0x40DFF970, 0xD28D1701, "03_dual_grid", "IPU double-buffer src lo16 0x68B8 (0xA037D68B8)"),
    (0x40DFF98C, 0x52856D02, "03_dual_grid", "IPU double-buffer copy length 0x2B68 bytes"),
    (0x40DFF990, 0x9411EBDC, "03_dual_grid", "bl memcpy(0xA037D3D50, 0xA037D68B8, 0x2B68)"),
    (0x40DFFC80, 0x79620909, "03_dual_grid", "Load raw x0_half [x8+0x1104]"),
    (0x40DFFCA4, 0x79418508, "03_dual_grid", "Load sensor frame height [x8+0xC2]"),
    (0x40DFFCB0, 0x0B091129, "03_dual_grid", "Compute 17 * row_pitch (w9 + w9<<4)"),
    (0x40DFFCC4, 0x2909234A, "03_dual_grid", "Store x0 (+0x48) & y0 (+0x4C) in 0xA037D9650"),
    (0x40DFFD18, 0x796211D2, "03_dual_grid", "Load col_pitch_half [x14+0x1108]"),
    (0x40DFFD1C, 0x79620DC0, "03_dual_grid", "Load col_w_half [x14+0x1106]"),
    (0x40DFFD34, 0x531F7A52, "03_dual_grid", "col_pitch = 2 * col_pitch_half"),
    (0x40DFFD38, 0x531F7800, "03_dual_grid", "col_w = 2 * col_w_half (col_pitch!=col_w => 2x overlap)"),
    (0x40DFFD48, 0x29080352, "03_dual_grid", "Store col_pitch (+0x40) & col_w (+0x44) in 0xA037D9650"),
    (0x40E1E364, 0xD288068A, "03_dual_grid", "Grid B 20-slot ring base lo16 0x4034 (0xA037F4034)"),
    (0x40E1E398, 0x71004D7F, "03_dual_grid", "Grid B ring wrap cmp #0x13 (20 slots: 0..19)"),
    (0x40E1E3B0, 0x5285D988, "03_dual_grid", "Grid B slot stride 0x2ECC bytes"),
    (0x40E1E3B4, 0x9BA82960, "03_dual_grid", "Compute ring slot ptr = base + idx * 0x2ECC"),
    # --- 04. IPU Subject Hierarchy & Arbitration (0x40E09058) ---
    (0x40E09074, 0xD2809B08, "04_ipu_arbitration", "Load multi-subject mode flag addr 0xA029204D8"),
    (0x40E09094, 0xD2809B88, "04_ipu_arbitration", "Load tracked subject slot idx addr 0xA029204DC"),
    (0x40E090DC, 0xF9005149, "04_ipu_arbitration", "Store tracked x_ipu -> [0xA037D9650 + 0xA0]"),
    (0x40E0910C, 0xF900512A, "04_ipu_arbitration", "Store primary x_ipu (0xA037D3D60) -> [0xA037D9650 + 0xA0]"),
    (0x40E09124, 0xB9000128, "04_ipu_arbitration", "Store tracked subject gid -> [0xA029204E8]"),
    (0x40E09194, 0x39402028, "04_ipu_arbitration", "Load active-head flag u8[x_ipu + 0x08]"),
    (0x40E09198, 0x340036E8, "04_ipu_arbitration", "cbz w8 -> 0x40E09874 (head full-containment pre-pass)"),
    (0x40E09218, 0x79420B68, "04_ipu_arbitration", "Load live view width u16[x_opt + 0x104]"),
    (0x40E0921C, 0x711E011F, "04_ipu_arbitration", "Compare width vs #0x780 (1920)"),
    (0x40E09220, 0x540005E3, "04_ipu_arbitration", "b.lo 0x40E092DC (< 0x780 uses 0x40E0B8C0; >= uses 0x40E0A2C0)"),
    (0x40E092C8, 0x940003FE, "04_ipu_arbitration", "bl 0x40E0A2C0 (evaluate Whole box +0x88)"),
    (0x40E094A8, 0x71000A9F, "04_ipu_arbitration", "Portrait check (orient_140 - 1) < 2 -> w4=1 row dilation"),
    (0x40E094D0, 0x9400037C, "04_ipu_arbitration", "bl 0x40E0A2C0 (evaluate Head box +0x24, w5=1)"),
    (0x40E094F4, 0x79C0CEE8, "04_ipu_arbitration", "Load Eye #1 height i16[x_ipu + 0x66]"),
    (0x40E094F8, 0x7103011F, "04_ipu_arbitration", "Portrait #0xC0 (192) Eye #1 height gate"),
    (0x40E094FC, 0x5400028B, "04_ipu_arbitration", "b.lt 0x40E0954C (skip Eye #1 in portrait if h < 192)"),
    (0x40E09544, 0x9400035F, "04_ipu_arbitration", "bl 0x40E0A2C0 (evaluate Eye #1 +0x60, w4=0, w5=0)"),
    (0x40E0956C, 0x7103011F, "04_ipu_arbitration", "Portrait #0xC0 (192) Eye #2 height gate"),
    (0x40E095B8, 0x94000342, "04_ipu_arbitration", "bl 0x40E0A2C0 (evaluate Eye #2 +0x74, w4=0, w5=0)"),
    (0x40E095CC, 0xB9401908, "04_ipu_arbitration", "Load [x_opt+0x18] (AF-C tracking skips Torso if Head exists)"),
    (0x40E09628, 0x94000326, "04_ipu_arbitration", "bl 0x40E0A2C0 (evaluate Torso +0x38, w5=1)"),
    (0x40E09828, 0x6B02010A, "04_ipu_arbitration", "Compute res[Eye] - res[Head]"),
    (0x40E0982C, 0x528BBFEB, "04_ipu_arbitration", "Eye-vs-Head gate lo16 0x5DFF (0x15DFF = 89,599)"),
    (0x40E09834, 0x72A0002B, "04_ipu_arbitration", "Eye-vs-Head gate hi16 0x0001 (0x15DFF)"),
    (0x40E09838, 0x6B0B015F, "04_ipu_arbitration", "cmp |res[Eye] - res[Head]| vs 0x15DFF"),
    (0x40E0983C, 0x5400128C, "04_ipu_arbitration", "b.gt 0x40E09A8C (Head overrides Eye when diff > 89,599)"),
    (0x40E0994C, 0x6B01009F, "04_ipu_arbitration", "Head pre-pass: full column containment overlap >= col_w"),
    (0x40E09A30, 0x7157C23F, "04_ipu_arbitration", "Head pre-pass: full vertical strip overlap > 0x5F (>= 96)"),
    (0x40E09A78, 0x17FFFDE8, "04_ipu_arbitration", "Jump back to 0x40E09218 after head bounds pre-pass"),
    (0x40E09D64, 0x7962C129, "04_ipu_arbitration", "Read offset_1160 for Grid A -> Grid B col mapping"),
    (0x40E09D74, 0x53017D6B, "04_ipu_arbitration", "fine_col >> 1 for coarse Grid B column writeback"),
    (0x40E09D90, 0x790001A9, "04_ipu_arbitration", "Store winning coarse col -> u16[0xA037D9440]"),
    # --- 05. Box Evaluators & 3-Tier col_span Solver (0x40E0A2C0 / 0x40E0B8C0) ---
    (0x40E0A360, 0x0B100232, "05_spatial_tiers", "Box column interval right edge x_c + col_w"),
    (0x40E0A3D8, 0x0B8E418F, "05_spatial_tiers", "y0_eff = y0 + row_shift_64 * 0x60"),
    (0x40E0A3E0, 0x110181E1, "05_spatial_tiers", "Vertical strip height #0x60 (96) in #0x120 (288) pitch"),
    (0x40E0A84C, 0x36000184, "05_spatial_tiers", "tbz w4, #0 -> skip 1-row dilation when not portrait"),
    (0x40E0A858, 0x7100057F, "05_spatial_tiers", "Dilate only when vertical span == 1 row"),
    (0x40E0A880, 0x4B0003AB, "05_spatial_tiers", "col_span = w29 - w0 (c1 - c0)"),
    (0x40E0A884, 0x7100117F, "05_spatial_tiers", "Tier 1 gate: cmp col_span, #4 (<=4 => raw MIN)"),
    (0x40E0A8D4, 0x7100065F, "05_spatial_tiers", "Grid A status gate: cmp st, #1 (st <= 1 valid)"),
    (0x40E0A8E0, 0x6B12037F, "05_spatial_tiers", "Tier 1 (col_span <= 4): signed MIN selection"),
    (0x40E0AA18, 0x79C00B88, "05_spatial_tiers", "Secondary cross-check: load box_w i16[box + 4]"),
    (0x40E0AA1C, 0x7108FD1F, "05_spatial_tiers", "Secondary cross-check gate: box_w <= #0x23F (575)"),
    (0x40E0AB34, 0x7100157F, "05_spatial_tiers", "Tier 2/3 gate: cmp col_span, #5 (==5 Pair-Clu, >=6 P33)"),
    (0x40E0AB6C, 0x94000137, "05_spatial_tiers", "bl 0x40E0B048 (col_span == 5 Pair-Consensus Cluster)"),
    (0x40E0AC0C, 0x9400019D, "05_spatial_tiers", "bl 0x40E0B280 (col_span >= 6 P33 Seed Cluster)"),
    (0x40E0AAEC, 0x94000239, "05_spatial_tiers", "bl 0x40E0B3D0 (Bank-1 [p90+0x08] channel pair-consensus check)"),
    (0x40E0AF2C, 0x940001A7, "05_spatial_tiers", "bl 0x40E0B5C8 (Grid B cluster check)"),
    (0x40E0B030, 0x529E8029, "05_spatial_tiers", "Grid B near-override lo16 0xF401 (0x1F401 = 128,001)"),
    (0x40E0B038, 0x72A00029, "05_spatial_tiers", "Grid B near-override hi16 0x0001 (0x1F401)"),
    (0x40E0B0B0, 0x710005FF, "05_spatial_tiers", "0x40E0B048 collects Grid A cells with st <= 1"),
    (0x40E0B120, 0x9411B978, "05_spatial_tiers", "bl qsort(0x41279700) ascending via comparator 0x40E04EC8"),
    (0x40E0B128, 0x5285800C, "05_spatial_tiers", "Cluster tol knee lo16 0x2C00 (0x12C00 = 76,800)"),
    (0x40E0B134, 0x5286400D, "05_spatial_tiers", "Cluster tol floor 0x3200 (12,800 defocus units)"),
    (0x40E0B198, 0x7100063F, "05_spatial_tiers", "Pair-consensus threshold: count > 1 (>= 2 agreeing cells)"),
    (0x40E0B268, 0x9AC90C00, "05_spatial_tiers", "sdiv cluster mean in 0x40E0B048"),
    (0x40E0B368, 0x52955568, "05_spatial_tiers", "0x40E0B280 magic /3 lo16 0xAAAB (0xAAAAAAAB)"),
    (0x40E0B374, 0xD361FD15, "05_spatial_tiers", "0x40E0B280 idx = (N * 0xAAAAAAAB) >> 33 == N // 3 (P33)"),
    (0x40E0B3A4, 0x94000119, "05_spatial_tiers", "bl 0x40E0B808 (sdiv cluster mean around P33 seed)"),
    (0x40E0B44C, 0x7100063F, "05_spatial_tiers", "0x40E0B3D0 Bank-1 [p90+0x08] channel status <= 1 gate"),
    (0x40E0B630, 0x710005FF, "05_spatial_tiers", "0x40E0B5C8 Grid B status <= 1 gate"),
    (0x40E0B8AC, 0x9AC80C00, "05_spatial_tiers", "sdiv cluster mean in 0x40E0B808"),
    (0x40E0B8C0, 0xD10443FF, "05_spatial_tiers", "0x40E0B8C0 (< 0x780 evaluator) prologue"),
    # --- 06. Non-Subject & Area Fallback Modes ---
    (0x40E02028, 0xD10203FF, "06_fallback_modes", "Single-Point spatial solver 0x40E02028 prologue"),
    (0x40E0217C, 0x7100057F, "06_fallback_modes", "Single-Point Grid B st <= 1 gate"),
    (0x40E060AC, 0xB941494B, "06_fallback_modes", "Load subject_detect [x10+0x148] in 3-col latch"),
    (0x40E060B0, 0x7100157F, "06_fallback_modes", "Check subject_detect == 5 (Birds)"),
    (0x40E07288, 0xD101C3FF, "06_fallback_modes", "Zone/Area MIN spatial solver 0x40E07288 prologue"),
    (0x40E0A14C, 0x97FFF44F, "06_fallback_modes", "0x40E0A058 delegates to Zone MIN 0x40E07288"),
    # --- 07. Candidate Arbitration & Optical Defocus Polynomial ---
    (0x40E105F0, 0xD10783FF, "07_cand_poly", "Candidate A/B arbitrator 0x40E105F0 prologue"),
    (0x40E107A4, 0xB9402D0A, "07_cand_poly", "Load servo mode [x_opt+0x2C] in arbitrator"),
    (0x40E1083C, 0xB940190B, "07_cand_poly", "Load subject tracking [x_opt+0x18] in arbitrator"),
    (0x40E15E58, 0xF81C0FF8, "07_cand_poly", "Candidate defocus-to-steps converter 0x40E15E58 prologue"),
    (0x40E15F10, 0xB940714A, "07_cand_poly", "Load calibration offset [x_opt+0x70]"),
    (0x40E15F50, 0x5289BA76, "07_cand_poly", "Fixed-point /1000 magic lo16 0x4DD3 (0x10624DD3)"),
    (0x40E15F54, 0x72A20C56, "07_cand_poly", "Fixed-point /1000 magic hi16 0x1062"),
    (0x40E15F70, 0x9366FD08, "07_cand_poly", "asr #0x26 (signed / 1000 shift)"),
    (0x40E15F78, 0x97FE85CE, "07_cand_poly", "bl 0x40DB76B0 (optical defocus-to-Q8-steps poly)"),
    (0x40E15FB4, 0x4B882128, "07_cand_poly", "[x19+0xc] minus truncated sum of two conversions"),
    (0x40DB76B0, 0xF81D0FF6, "07_cand_poly", "Pure read-only optical poly 0x40DB76B0 prologue"),
    # --- 08. 64-Frame Temporal Ring & Q8 F_eff Breakpoints ---
    (0x40E12128, 0x7940050B, "08_temporal_ring", "Load u16[*(F350+0x20)+2], physical interpretation unverified"),
    (0x40E12130, 0x710B517F, "08_temporal_ring", "F_eff breakpoint 1: cmp #0x2D4 (f/2.83)"),
    (0x40E12140, 0x7110017F, "08_temporal_ring", "F_eff breakpoint 2: cmp #0x400 (f/4.00)"),
    (0x40E12150, 0x7116A57F, "08_temporal_ring", "F_eff breakpoint 3: cmp #0x5A9 (f/5.66)"),
    (0x40E12160, 0x7120017F, "08_temporal_ring", "F_eff breakpoint 4: cmp #0x800 (f/8.00)"),
    (0x40E12170, 0x712D3D7F, "08_temporal_ring", "F_eff breakpoint 5: cmp #0xB4F (f/11.31)"),
    (0x40E12180, 0x7140057F, "08_temporal_ring", "F_eff breakpoint 6: cmp #0x1000 (f/16.00)"),
    (0x40E121A8, 0xD10203FF, "08_temporal_ring", "Temporal ring push 0x40E121A8 prologue"),
    (0x40E12210, 0xD297EA0A, "08_temporal_ring", "Temporal unit array base lo16 0xBF50 (0xA037DBF50)"),
    (0x40E12220, 0x52833E09, "08_temporal_ring", "Temporal unit stride 0x19F0 bytes"),
    (0x40E13DF0, 0xD10343FF, "08_temporal_ring", "64-frame temporal filter 0x40E13DF0 prologue"),
    (0x40E13EFC, 0x94119A81, "08_temporal_ring", "bl memcpy(U+0x1900, U+0x193C, 0x38) history copy"),
    (0x40E14D50, 0x1ACB0DAD, "08_temporal_ring", "sdiv temporal window average -> [U+0x1908]"),
    (0x40E14D58, 0xB91909CD, "08_temporal_ring", "Store filtered target -> [U+0x1908]"),
    (0x40E14E00, 0x7942DD8F, "08_temporal_ring", "Load micro-damping lower thresh [x12+0x16E]"),
    (0x40E14E18, 0x7942E190, "08_temporal_ring", "Load micro-damping upper thresh [x12+0x170]"),
    (0x40E16250, 0xF81D0FF6, "08_temporal_ring", "Temporal commit helper 0x40E16250 prologue"),
    (0x40E1628C, 0x9411919D, "08_temporal_ring", "bl memcpy(U+0xAD4, U+0xAA8, 0x2C) state commit"),
    # --- 09. Static Deadband, Velocity Lead & Servo Commit ---
    (0x40E0E530, 0xD10483FF, "09_deadband_servo", "Deadband & velocity servo 0x40E0E530 prologue"),
    (0x40E0E54C, 0xD2974A19, "09_deadband_servo", "Servo workspace base lo16 0xBA50 (0xA037DBA50)"),
    (0x40E0E748, 0x321F03E8, "09_deadband_servo", "Set substate = 2 (velocity lead path)"),
    (0x40E0E7C0, 0x97FE95F4, "09_deadband_servo", "bl 0x40DB3F90 (read live H0 for deadband eval)"),
    (0x40E0E7E4, 0x97FEA445, "09_deadband_servo", "bl 0x40DB78F8 (steps-to-defocus inverse poly)"),
    (0x40E0E7F4, 0x52807D09, "09_deadband_servo", "Scale residual defocus by *1000"),
    (0x40E0E80C, 0x79400529, "09_deadband_servo", "Load u16[*(F350+0x20)+2], physical interpretation unverified for deadband gate"),
    (0x40E0E810, 0x710B513F, "09_deadband_servo", "Compare F_eff vs #0x2D4 (f/2.83)"),
    (0x40E0E814, 0x54001123, "09_deadband_servo", "b.lo 0x40E0EA38 (< f/2.83 => #0x500 deadband)"),
    (0x40E0E818, 0x713C011F, "09_deadband_servo", "Deadband gate: cmp |q_scaled|, #0xF00 (>= f/2.83)"),
    (0x40E0E81C, 0x5400112C, "09_deadband_servo", "b.gt 0x40E0EA40 (outside deadband => drive)"),
    (0x40E0EA54, 0xB9404508, "09_deadband_servo", "Local pass-through: load committed target [U+0x1944]"),
    (0x40E104AC, 0x97FFF821, "09_deadband_servo", "0x40E104A0 calls bl 0x40E0E530"),
    (0x40E104B0, 0xD2978114, "09_deadband_servo", "Servo commit target lo16 0xBC08 (0xA037DBC08)"),
    (0x40E104DC, 0x29012280, "09_deadband_servo", "Store DB3F5C result and [x21+4] -> [0xA037DBC08 + 8..15]"),
    # --- 10. 1,000-Slot Lens DMA Ring & Motor Dedup ---
    (0x4117A320, 0xF81F0FFE, "10_dma_dedup", "1,000-slot Lens DMA ring reader 0x4117A320 prologue"),
    (0x4117A33C, 0x52948208, "10_dma_dedup", "Ring byte length 0xA410 (1000 slots * 0x2A bytes)"),
    (0x4117A34C, 0xD290580A, "10_dma_dedup", "Lens DMA ring base lo16 0x82C0 (0xA161E82C0)"),
    (0x4117A354, 0xF2A2C3CA, "10_dma_dedup", "Lens DMA ring base mid16 0x161E (0xA161E82C0)"),
    (0x4117A364, 0x5280054B, "10_dma_dedup", "Lens DMA slot stride 0x2A (42 bytes)"),
    (0x40DEDC00, 0xF81D0FF6, "10_dma_dedup", "Motor command dispatcher/dedup 0x40DEDC00 prologue"),
    (0x40DEDC54, 0xD283E108, "10_dma_dedup", "Last-command cache lo16 0x1F08 (0xA037D1F08)"),
    (0x40DEDC64, 0xB9400109, "10_dma_dedup", "Load cached command type [0xA037D1F08]"),
    (0x40DEDC70, 0x6B08013F, "10_dma_dedup", "Compare cached vs incoming motor command type"),
    (0x40DEDFC0, 0x320003E0, "10_dma_dedup", "Dedup hit return path (w0 = 1, skip dispatch)"),
    (0x40DEE028, 0x94000475, "10_dma_dedup", "bl 0x40DEF1FC (lens motor command dispatch)"),
    # --- 11. EVF Display-Box Queue & EXIF AFInfo2 (0x00B7) ---
    (0x40F2CA00, 0xD292B71D, "11_evf_exif", "EVF free-node pool lo16 0x95B8 (0xA03BB95B8)"),
    (0x40F2CA18, 0xD292BA18, "11_evf_exif", "EVF display-box queue lo16 0x95D0 (0xA03BB95D0)"),
    (0x40F2CA3C, 0x321D0BE2, "11_evf_exif", "Display-box node payload size 0x38 bytes"),
    (0x40F2CA48, 0xD28F5A13, "11_evf_exif", "Fallback box cache lo16 0x7AD0 (0xA03BB7AD0)"),
    (0x40F2CA6C, 0xF9002FA8, "11_evf_exif", "Store 64-bit EVF frame timestamp -> [node + 0x58]"),
    (0x40F2E814, 0xF9402EC8, "11_evf_exif", "Shutter capture matches [node + 0x58] timestamp"),
    (0x40F2E828, 0xEB09011F, "11_evf_exif", "Compute |node_ts - capture_ts| for closest EVF box"),
    (0x40C7B5A4, 0x79C00808, "11_evf_exif", "0x40C7B5A4: rect -> center (cx, cy) = ((x0+x1)/2, (y0+y1)/2)"),
    (0x40C7B5E0, 0x79400808, "11_evf_exif", "0x40C7B5E0: rect -> size (w, h) = (x1-x0, y1-y0)"),
    (0x406ED338, 0xF81C0FF8, "11_evf_exif", "EXIF MakerNote AFInfo2 writer 0x406ED338 prologue"),
    (0x406ED34C, 0x52800A14, "11_evf_exif", "AFInfo2 buffer zero-init length 0x50 bytes"),
    (0x406ED370, 0x528016E0, "11_evf_exif", "MakerNote tag ID #0xB7 (AFInfo2)"),
    (0x406ED418, 0x79007EA8, "11_evf_exif", "Write AFInfo2[0x3E] = width field from +0x1A6C"),
    (0x406ED420, 0x790082A8, "11_evf_exif", "Write AFInfo2[0x40] = height field from +0x1A6E"),
    (0x406ED428, 0x790086A8, "11_evf_exif", "Write AFInfo2[0x42] = box cx"),
    (0x406ED430, 0x79008AA8, "11_evf_exif", "Write AFInfo2[0x44] = box cy"),
    (0x406ED43C, 0x79008EA8, "11_evf_exif", "Write AFInfo2[0x46] = box w"),
    (0x406ED44C, 0x1A9F17E9, "11_evf_exif", "cset w9, eq (preceding Site C E7AT Writer hook @ 0x406ED45C)"),
    (0x406ED458, 0x790092AA, "11_evf_exif", "Write AFInfo2[0x48] = box h"),
    (0x406ED45C, 0x39012AA9, "11_evf_exif", "Write AFInfo2[0x4A] = primary/tracking flag (Site C hook @ 0x406ED45C)"),
    # Branches, producers and consumers added by the independent review.
    (0x40161394, 0x8B160100, "01_boot_runner", "add x0, x8, x22"),
    (0x40161398, 0x8B180121, "01_boot_runner", "add x1, x9, x24"),
    (0x401613A8, 0x97FFFDFB, "01_boot_runner", "bl #0x40160b94"),
    (0x40E2CD24, 0x54003940, "01_boot_runner", "b.eq #0x40e2d44c"),
    (0x40E2D408, 0x97FF8C7A, "01_boot_runner", "bl #0x40e105f0"),
    (0x40DFF968, 0x37000168, "03_dual_grid", "tbnz w8, #0, #0x40dff994"),
    (0x40DFFAE8, 0xA90EAB49, "03_dual_grid", "stp x9, x10, [x26, #0xe8]"),
    (0x40E1ED54, 0xB82279F2, "03_dual_grid", "str w18, [x15, x2, lsl #2]"),
    (0x40E1ED58, 0x792684C3, "03_dual_grid", "strh w3, [x6, #0x1342]"),
    (0x40E1EEC4, 0x79000368, "03_dual_grid", "strh w8, [x27]"),
    (0x40E1E39C, 0x1A8B27EB, "03_dual_grid", "csinc w11, wzr, w11, hs"),
    (0x40E2C7BC, 0x97FFC6E1, "03_dual_grid", "bl #0x40e1e340"),
    (0x40E0963C, 0x54000E41, "04_ipu_arbitration", "b.ne #0x40e09804"),
    (0x40E09648, 0x54003C61, "04_ipu_arbitration", "b.ne #0x40e09dd4"),
    (0x40E09E18, 0xB9005B02, "04_ipu_arbitration", "str w2, [x24, #0x58]"),
    (0x40E0B300, 0x13001E54, "05_spatial_tiers", "sxtb w20, w18"),
    (0x40E0B314, 0x37F80094, "05_spatial_tiers", "tbnz w20, #0x1f, #0x40e0b324"),
    (0x40E0B324, 0x91000508, "05_spatial_tiers", "add x8, x8, #1"),
    (0x40E0B85C, 0x8B2DAD8E, "05_spatial_tiers", "add x14, x12, w13, sxth #3"),
    (0x40E0B884, 0x5400006C, "05_spatial_tiers", "b.gt #0x40e0b890"),
    (0x40E0AE38, 0xD61F0120, "05_spatial_tiers", "br x9"),
    (0x40E0AE20, 0x540002C8, "05_spatial_tiers", "b.hi #0x40e0ae78"),
    (0x40E0B580, 0x396D0168, "05_spatial_tiers", "ldrb w8, [x11, #0xb40]"),
    (0x40E0B598, 0xD65F03C0, "05_spatial_tiers", "ret "),
    (0x40E020FC, 0x54000521, "06_fallback_modes", "b.ne #0x40e021a0"),
    (0x40E02198, 0xB869791D, "06_fallback_modes", "ldr w29, [x8, x9, lsl #2]"),
    (0x40E0219C, 0x14000032, "06_fallback_modes", "b #0x40e02264"),
    (0x40E02268, 0x94000B2A, "06_fallback_modes", "bl #0x40e04f10"),
    (0x40E02288, 0x94000B84, "06_fallback_modes", "bl #0x40e05098"),
    (0x40E05154, 0x7100087F, "06_fallback_modes", "cmp w3, #2"),
    (0x40E05350, 0x710008BF, "06_fallback_modes", "cmp w5, #2"),
    (0x40E053A4, 0x9AC90D08, "06_fallback_modes", "sdiv x8, x8, x9"),
    (0x40E0240C, 0x94000B7B, "06_fallback_modes", "bl #0x40e051f8"),
    (0x40E02468, 0x2A0003FD, "06_fallback_modes", "mov w29, w0"),
    (0x40E025A4, 0xB900067D, "06_fallback_modes", "str w29, [x19, #4]"),
    (0x40E15EEC, 0x1B177D17, "07_cand_poly", "mul w23, w8, w23"),
    (0x40E15F48, 0x54000380, "07_cand_poly", "b.eq #0x40e15fb8"),
    (0x40E15F8C, 0x936EFD08, "07_cand_poly", "asr x8, x8, #0x2e"),
    (0x40E15F94, 0x97FE85C7, "07_cand_poly", "bl #0x40db76b0"),
    (0x40E15F9C, 0x0B080128, "07_cand_poly", "add w8, w9, w8"),
    (0x40E15FB8, 0x2900A148, "07_cand_poly", "stp w8, w8, [x10, #4]"),
    (0x40DB77DC, 0x94000022, "07_cand_poly", "bl #0x40db7864"),
    (0x40DB788C, 0x9ACA0D08, "07_cand_poly", "sdiv x8, x8, x10"),
    (0x40E120A4, 0x7940412A, "08_temporal_ring", "ldrh w10, [x9, #0x20]"),
    (0x40E14818, 0x97FFF474, "08_temporal_ring", "bl #0x40e119e8"),
    (0x40E14D74, 0xB91909AC, "08_temporal_ring", "str w12, [x13, #0x1908]"),
    (0x40E14DD4, 0xB919098A, "08_temporal_ring", "str w10, [x12, #0x1908]"),
    (0x40E16D08, 0x94118EFE, "08_temporal_ring", "bl #0x4127a900"),
    (0x40E115C4, 0x94001323, "08_temporal_ring", "bl #0x40e16250"),
    (0x40E115D4, 0x9400131F, "08_temporal_ring", "bl #0x40e16250"),
    (0x40E0F72C, 0xA905A748, "09_deadband_servo", "stp x8, x9, [x26, #0x58]"),
    (0x40E0E7EC, 0x540001A1, "09_deadband_servo", "b.ne #0x40e0e820"),
    (0x40E0E970, 0xB980414A, "09_deadband_servo", "ldrsw x10, [x10, #0x40]"),
    (0x40E0E994, 0x97FEA4EF, "09_deadband_servo", "bl #0x40db7d50"),
    (0x40E104D4, 0x97FE8EA2, "09_deadband_servo", "bl #0x40db3f5c"),
    (0x40DB3F64, 0x97FB2205, "09_deadband_servo", "bl #0x40c7c778"),
    (0x40DB3F94, 0x9400E8C8, "09_deadband_servo", "bl #0x40dee2b4"),
    (0x40DEDC98, 0x54000863, "10_dma_dedup", "b.lo #0x40dedda4"),
    (0x40DEDD60, 0x54000268, "10_dma_dedup", "b.hi #0x40deddac"),
    (0x40DEDD80, 0x54000161, "10_dma_dedup", "b.ne #0x40deddac"),
    (0x40DEDDA0, 0x54000061, "10_dma_dedup", "b.ne #0x40deddac"),
    (0x40DEDFFC, 0xD61F0100, "10_dma_dedup", "br x8"),
    (0x40DEE06C, 0x1400003E, "10_dma_dedup", "b #0x40dee164"),
    (0x40DEE178, 0x940003C2, "10_dma_dedup", "bl #0x40def080"),
    (0x40DEF08C, 0xB9402409, "10_dma_dedup", "ldr w9, [x0, #0x24]"),
    (0x40DEF0FC, 0x9409E2AD, "10_dma_dedup", "bl #0x41067bb0"),
    (0x40F2E9D8, 0x940D2FCA, "11_evf_exif", "bl #0x4127a900"),
    (0x40F2EA48, 0x3900034C, "11_evf_exif", "strb w12, [x26]"),
    (0x406ED3A4, 0x54000300, "11_evf_exif", "b.eq #0x406ed404"),
    (0x406ED3E4, 0x942E3547, "11_evf_exif", "bl #0x4127a900"),
    (0x406ED490, 0x942E35AC, "11_evf_exif", "bl #0x4127ab40"),
    (0x406ED4BC, 0x54FFFE20, "11_evf_exif", "b.eq #0x406ed480"),
    # v1.1 independent re-verification additions (annotation only; equality proves presence).
    (0x40E1EE50, 0x7100091F, "03_dual_grid", "cmp w8, #2 (range scan only for st <= 2)"),
    (0x40E1EEC0, 0x320007E8, "03_dual_grid", "mov w8, #3 (status rewritten to 3)"),
    (0x40E0B84C, 0x2A1F03ED, "05_spatial_tiers", "mov w13, wzr (P33 mean scan starts at index 0)"),
    (0x40E020F8, 0x7100091F, "06_fallback_modes", "cmp w8, #2 (single-point branch select)"),
    (0x40E17638, 0x396CE100, "06_fallback_modes", "ldrb w0, [x8, #0xb38] (neighborhood gate)"),
    (0x40E0242C, 0xB9400F0A, "06_fallback_modes", "ldr w10, [x24, #0xc] (reference for center vs cluster)"),
    (0x40E02444, 0x5400084D, "06_fallback_modes", "b.le (keep center when not farther from reference)"),
    (0x40DEF248, 0x9409E225, "10_dma_dedup", "bl #0x41067adc (op 10/12 sender)"),
    (0x40F2E7B0, 0x3900035F, "11_evf_exif", "strb wzr, [x26] (layout flag cleared, mode 2)"),
    (0x40F2E994, 0x5282B008, "11_evf_exif", "mov w8, #0x1580 (mode 4 height)"),
    (0x40F2E998, 0x52840809, "11_evf_exif", "mov w9, #0x2040 (mode 4 width)"),
    # v1.2 Track B targeted deep-dive additions (P0/P1/P2; annotation only, equality proves presence).
    (0x40E0DD30, 0x51000408, "02_config_xopt", "0x40E0DD30 sub w8, w0, #1 (mapper for x_opt+0x10 via 0xA029EBF40)"),
    (0x40E0DD4C, 0xB868D920, "02_config_xopt", "0x40E0DD30 ldr w0, [0xA029EBF40, w8, sxtw #2]"),
    (0x40E190F0, 0x91013261, "02_config_xopt", "add x1, x19, #0x4c (substruct passed to 0x40E19F60)"),
    (0x40E190F4, 0x9400039B, "02_config_xopt", "bl 0x40E19F60 (populate x19_sub+0x4C incl. +2 field)"),
    (0x40E1A228, 0x79000429, "02_config_xopt", "strh w9, [x1, #2] (write u16[x19_sub+0x4E] from [*x20+0x6BC])"),
    (0x40E1A284, 0x79000429, "02_config_xopt", "strh w9, [x1, #2] (write u16[x19_sub+0x4E] from [*x20+0x6BA])"),
    (0x40E1A2D4, 0x79000429, "02_config_xopt", "strh w9, [x1, #2] (write u16[x19_sub+0x4E] fallback 0xA037DF400 / 0x80)"),
    (0x40E2CD68, 0x8B0A0262, "01_boot_runner", "Pass Candidate A ptr master+0x8B18C as x2 to 0x40DFF928"),
    (0x40E2CD84, 0x8B0A0263, "01_boot_runner", "Pass Candidate B ptr master+0x8B1E0 as x3 to 0x40DFF928"),
    (0x40E2D3B0, 0x97FE2BED, "01_boot_runner", "bl 0x40DB8364 (compute second conversion input w0)"),
    (0x40E2D3C4, 0xB8286A60, "01_boot_runner", "str w0, [master, #0x8B188] ([x21+0x10] second input to 0x40E15E58)"),
    (0x40E1FC7C, 0x9ACB0DAB, "03_dual_grid", "Grid B spatial neighbor-pooling sdiv mean in 0x40E1E340"),
    (0x40E1FC94, 0xB900058B, "03_dual_grid", "Store pooled Grid B cell value -> [slot + 4 + 4*(29*r+c)]"),
    (0x40E20B50, 0xD2880688, "03_dual_grid", "0x40E20B50 Grid B 20-slot frame-sequence lookup base 0xA037F4034"),
    (0x40E20B74, 0xB96ECD09, "03_dual_grid", "Compare frame seq at Grid B slot 1 [0xA037F4034 + 0x2ECC]"),
    (0x40DFFE60, 0x5286400B, "05_spatial_tiers", "Bank-1 global scene depth bin width floor 0x3200 (12,800)"),
    (0x40DFFF64, 0xB90109CD, "05_spatial_tiers", "Store scene depth bin threshold -> [0xA037D9650 + 0x108 + 4*k]"),
    (0x40DFFF98, 0x390001A9, "05_spatial_tiers", "Store clamped scene depth bin count N_bins (1..7) -> s8[0xA037D94DC]"),
    (0x40DFFFC8, 0xD61F0120, "06_fallback_modes", "Stage-1 area_14 switch br x9 via 0xA029EA880"),
    (0x40E00308, 0xD61F0120, "06_fallback_modes", "Stage-2 spatial mode switch br x9 via 0xA029EA8C8"),
    (0x40E0045C, 0x940006F3, "06_fallback_modes", "Stage-2 index 0 calls Single-Point 0x40E02028"),
    (0x40E00548, 0x9400085C, "06_fallback_modes", "Stage-2 index 4/5 (or gated index 3) calls 0x40E026B8"),
    (0x40E00D14, 0x94001751, "06_fallback_modes", "Stage-2 index 3 main path (via 0x40E006C0) calls 0x40E06A58"),
    (0x40E06C3C, 0x94000907, "06_fallback_modes", "0x40E06A58 calls subject arbitrator 0x40E09058 when fine2x & gates pass"),
    (0x40E02894, 0x940019F1, "06_fallback_modes", "0x40E026B8 calls subject arbitrator 0x40E09058 when [+0x178]==0 & fine2x pass"),
    (0x40E028C8, 0x94001DE4, "06_fallback_modes", "0x40E026B8 falls back to Zone/Area solver 0x40E0A058 when 0xA037D9440==0x7FFF"),
    (0x40E175A8, 0xF81F0FFE, "06_fallback_modes", "0x40E175A8 prologue: project committed target/vel into ref_0C d_raw"),
    (0x40E1760C, 0x97FE80BB, "06_fallback_modes", "0x40E175A8 calls inverse poly 0x40DB78F8 on predicted step residual"),
    (0x40E17618, 0x1B097D00, "06_fallback_modes", "0x40E175A8 multiplies inverse poly output by -1000 -> [0xA037D9650+0x0C]"),
    (0x40E10688, 0xA904D729, "07_cand_poly", "Store [x25+0x48]=x19_sub+4 and [x25+0x50]=master+0x8B178"),
    (0x40E1068C, 0xA903AB20, "07_cand_poly", "Store [x25+0x40]=x19_sub+0x4C (same struct as P30 and [F350+0x20])"),
    (0x40E107AC, 0x79C00529, "07_cand_poly", "Active load of i16[[0xA037DBCD0+0x40]+2] (i16[x19_sub+0x4E]) in 0x40E105F0"),
    (0x40E10890, 0x710B555F, "07_cand_poly", "Active #0x2D5 threshold check on u16[x19_sub+0x4E] for u8[0xA037DBCD0+3]"),
    (0x40E10AD8, 0xB9000F2C, "07_cand_poly", "Store [0xA037DBCD0+0x0C] (from 0x40DB2A38() table) passed at [sp+0x168] to 0x40E121A8"),
    (0x40E10B38, 0x54001C40, "07_cand_poly", "Skip 0x40E10B44..0x40E10EBC when [x_opt+0x18]==1 (before reading a3_motion)"),
    (0x40E10B3C, 0xB9404D09, "07_cand_poly", "Load a3 Subject Motion [x_opt+0x4C] when [x_opt+0x18]!=1"),
    (0x40E10B40, 0x35001C09, "07_cand_poly", "cbnz a3_motion -> 0x40E10EC0 (Erratic skips 0x40E10B44..0x40E10EBC)"),
    (0x40E10EE8, 0x910052B6, "07_cand_poly", "Select Candidate A struct [x21+0x14] (master+0x8B18C)"),
    (0x40E10EF4, 0xB9401120, "07_cand_poly", "Load w0 = [x21+0x10] (master+0x8B188) for 0x40E15E58"),
    (0x40E112B0, 0x9101A2B8, "07_cand_poly", "Fallback to Candidate B struct [x21+0x68] (master+0x8B1E0)"),
    (0x40DB8364, 0x79400008, "07_cand_poly", "0x40DB8364 prologue: compute off-axis r^2 weighted term for [master+0x8B188]"),
    (0x40E12244, 0xF90012EC, "08_temporal_ring", "Store [0xA037DF350+0x20] = x19_sub+0x4C (proves identity with P30)"),
    (0x40E12638, 0xF90CD3BC, "08_temporal_ring", "Store 64-bit frame validity bitmask x28 -> u64[U+0x19A0]"),
    (0x40E131A4, 0x39412109, "08_temporal_ring", "Load a3 Blocked Shot AF Response u8[x_opt+0x48] (0..4)"),
    (0x40E131EC, 0xD61F0140, "08_temporal_ring", "Switch on area_14 via 0xA029EB478 for a3 hold threshold"),
    (0x40E131F8, 0x7941B535, "08_temporal_ring", "Load a3 hold threshold w21 = u16[cfg + 0xDA + 2*a3]"),
    (0x40E1346C, 0x6B8B22BF, "08_temporal_ring", "Compare a3 hold threshold w21 vs elapsed occlusion timer u16[U+0x1988]"),
    (0x40E134A0, 0x382B6954, "08_temporal_ring", "Store occlusion hold-active flag -> u8[U+0x19BC]"),
    (0x40E13534, 0x39000189, "08_temporal_ring", "Write current-cycle staging byte u8[U+0xB00] (shifted to U+0xB38 on commit)"),
    (0x40E13F68, 0xF94CD157, "08_temporal_ring", "Load 64-bit validity bitmask x23 = u64[U+0x19A0] in 0x40E13DF0"),
    (0x40E14800, 0x4E31B800, "08_temporal_ring", "NEON addv b0, v0.16b -> w28 = popcount64(x23)"),
    (0x40E14BFC, 0x3900031C, "08_temporal_ring", "Write work-block counter byte u8[U+0x1920] = low8(w28) (popcount64(x23))"),
    (0x40E14D18, 0x3900030C, "08_temporal_ring", "Overwrite u8[U+0x1920] = 1 on 0x40E14D10 abort path"),
    (0x40E14D9C, 0x3900030C, "08_temporal_ring", "Write u8[U+0x1920] = 1 on direct fallback ONLY when [x_opt+0x18]==1 and byte>=2"),
    (0x40E0F6D8, 0xF9001B4A, "09_deadband_servo", "Store P30 [0xA037DBA50+0x30] = x19_sub+0x4C (same struct as [DBCD0+0x40])"),
    # v1.3 review_af_v12 independent re-verification additions (annotation only; equality proves presence).
    (0x40DFFD20, 0x32007BEE, "05_spatial_tiers", "Init max w14 = 0x7FFFFFFF before 7-bin Grid B scan"),
    (0x40DFFE58, 0x71001D9F, "05_spatial_tiers", "Unsigned cmp w12, #7 (negative span+1 selects 7 via csel hi)"),
    (0x40DFFE64, 0x1AC9094A, "05_spatial_tiers", "udiv w10, w10, w9 (unsigned bin step width)"),
    (0x40DB76C8, 0x37F80415, "07_cand_poly", "tbnz w21, #0x1f -> 0x40DB7748 (skip [x2] store & return 0 if [x0+8]<0)"),
    (0x40DB77AC, 0xB9000260, "07_cand_poly", "0x40DB76B0 output write site 1: str w0, [x19]"),
    (0x40DB77E4, 0xB9000260, "07_cand_poly", "0x40DB76B0 output write site 2: str w0, [x19]"),
    (0x40E15EF8, 0x29017FFF, "07_cand_poly", "Pre-zero both conversion stack slots stp wzr, wzr, [sp, #8]"),
    (0x40E13EE0, 0x54000301, "08_temporal_ring", "b.ne 0x40E13F40 (else 0x40E13EFC backfills U+0x1900.. from U+0x193C..)"),
    (0x40E1433C, 0x52832409, "08_temporal_ring", "mov w9, #0x1920 (u8[U+0xB00]!=0 branch offset for U+0x1920)"),
    (0x40E143BC, 0x0D000120, "08_temporal_ring", "st1 {v0.b}[0], [x9] (write popcount byte to U+0x1920 on u8[U+0xB00]!=0 branch)"),
    (0x40E14810, 0x36001380, "08_temporal_ring", "tbz w0, #0 -> 0x40E14A80 (skip 0x40E119E8 when u8[0xA037DBED0] bit0==0)"),
    (0x40E14ACC, 0x320003F5, "08_temporal_ring", "mov w21, #1 (window cap = 1 while w28 keeps popcount64)"),
    (0x40E14D80, 0xB940014C, "08_temporal_ring", "Load [x_opt+0x18] before 0x40E14D9C direct-fallback clamp"),
    (0x40E14D88, 0x540000C1, "08_temporal_ring", "b.ne 0x40E14DA0 (skip u8[U+0x1920]=1 clamp when [x_opt+0x18]!=1)"),
]

# Extra deadband #0x500 branch word (0x40E0EA38) verified alongside 0x40E0E814.
EXTRA_CHECKS = [
    (0x40E0EA38, "09_deadband_servo", "Narrow deadband branch (< f/2.83 -> cmp #0x500)"),
    (0x40E0EA3C, "09_deadband_servo", "Narrow deadband branch b.le 0x40E0E820"),
    (0x40E04EC8, "05_spatial_tiers", "qsort ascending comparator for 0x40E0B048/B280/B3D0/B5C8"),
]

DISASM_WINDOWS: list[tuple[str, int, int]] = [
    ("01_Master_AF_Runner_40E2BEC8", 0x40E2BEC8, 0x40E2BF20),
    ("01_Master_AF_Tick_40E2CCC0", 0x40E2CCC0, 0x40E2CDC0),
    ("02_AF_Config_Unpacker_40E18DC0", 0x40E18DC0, 0x40E18DE8),
    ("02_AF_Config_RowShift_Area_40E191B8", 0x40E191B8, 0x40E19204),
    ("02_AF_Config_LVWidth_Mode_40E192C8", 0x40E192C8, 0x40E1932C),
    ("02_AF_Config_a3_Settings_40E19474", 0x40E19474, 0x40E194AC),
    ("02_AF_Config_Orient_SD_BirdTimer", 0x40E197EC, 0x40E19814),
    ("02_AF_Config_SubjectDetect_40E199D0", 0x40E199D0, 0x40E199E8),
    ("02_AF_Config_BirdTimer_40E19B28", 0x40E19B28, 0x40E19B70),
    ("03_IPU_DoubleBuffer_Copy_40DFF94C", 0x40DFF94C, 0x40DFF998),
    ("03_Grid_Geometry_Calc_40DFFC78", 0x40DFFC78, 0x40DFFD58),
    ("03_GridB_20Slot_Ring_40E1E340", 0x40E1E340, 0x40E1E3D0),
    ("04_Subject_Selector_Arbitrator_40E09058", 0x40E09058, 0x40E092DC),
    ("04_WinDef_Store58_40E09420", 0x40E09420, 0x40E09444),
    ("04_SubBox_Dispatch_40E0947C", 0x40E0947C, 0x40E09654),
    ("04_EyeVsHead_0x15DFF_Gate_40E09804", 0x40E09804, 0x40E09A8C),
    ("04_WinCol_Writeback_40E09C60", 0x40E09C60, 0x40E09DF0),
    ("05_P90_DualBank_ChTbl_40E047E8", 0x40E047E8, 0x40E04858),
    ("05_BoxEval_Prologue_40E0A2C0", 0x40E0A2C0, 0x40E0A3E8),
    ("05_BoxEval_ExtBand_Dilate_40E0A79C", 0x40E0A79C, 0x40E0A868),
    ("05_BoxEval_3Tier_Dispatch_40E0A83C", 0x40E0A83C, 0x40E0AC80),
    ("05_BoxEval_PairClu_40E0B048", 0x40E0B048, 0x40E0B280),
    ("05_BoxEval_P33Clu_40E0B280", 0x40E0B280, 0x40E0B3CC),
    ("05_BoxEval_Bank1_PairClu_40E0B3D0", 0x40E0B3D0, 0x40E0B460),
    ("05_BoxEval_GridB_Override_40E0AFA4", 0x40E0AFA4, 0x40E0B048),
    ("05_BoxEval_Mean_40E0B808", 0x40E0B808, 0x40E0B8BC),
    ("05_Qsort_Comparator_40E04EC8", 0x40E04EC8, 0x40E04EF0),
    ("06_SinglePoint_40E02120", 0x40E02120, 0x40E02184),
    ("06_Birds_3Col_Latch_40E060AC", 0x40E060AC, 0x40E06118),
    ("06_Zone_MIN_40E07288", 0x40E07288, 0x40E07360),
    ("07_Cand_Arbitrator_40E10790", 0x40E10790, 0x40E10870),
    ("07_Defocus_To_Q8Steps_40E15E58", 0x40E15E58, 0x40E15FD4),
    ("07_Optical_Poly_40DB76B0", 0x40DB76B0, 0x40DB7708),
    ("08_Feff_WindowCap_40E12128", 0x40E12128, 0x40E121A4),
    ("08_Temporal_Sdiv_40E14D40", 0x40E14D40, 0x40E14E58),
    ("08_Temporal_Commit_40E16250", 0x40E16250, 0x40E16294),
    ("09_Deadband_Lead_40E0E740", 0x40E0E740, 0x40E0E830),
    ("09_Deadband_Narrow_PassThru_40E0EA38", 0x40E0EA38, 0x40E0EA80),
    ("09_Servo_Commit_40E104A0", 0x40E104A0, 0x40E10504),
    ("10_Lens_DMA_Ring_4117A320", 0x4117A320, 0x4117A394),
    ("10_Motor_Dedup_40DEDC00", 0x40DEDC00, 0x40DEDC88),
    ("10_Motor_Dedup_Exit_40DEDFBC", 0x40DEDFBC, 0x40DEE030),
    ("11_EVF_Box_Queue_40F2CA00", 0x40F2CA00, 0x40F2CA78),
    ("11_EVF_Box_Match_40F2E804", 0x40F2E804, 0x40F2E894),
    ("11_EXIF_AFInfo2_406ED338", 0x406ED338, 0x406ED464),
    ("Audit_160B94", 0x40160B94, 0x40160C34),
    ("Audit_16116C", 0x4016116C, 0x401611B8),
    ("Audit_161350", 0x40161350, 0x401613AC),
    ("Audit_DB3F5C", 0x40DB3F5C, 0x40DB3FB8),
    ("Audit_DB7708", 0x40DB7708, 0x40DB78C4),
    ("Audit_DFF998", 0x40DFF998, 0x40DFFB20),
    ("Audit_count_alt", 0x40E14A80, 0x40E14AD4),
    ("Audit_history_copy", 0x40E16294, 0x40E16CF4),
    ("Audit_servo_unit", 0x40E17018, 0x40E17038),
    ("Audit_x25", 0x40E190EC, 0x40E191B8),
    ("Audit_18B60", 0x40E18B60, 0x40E18C40),
    ("Audit_db2a1c", 0x40DB2A1C, 0x40DB2A38),
    ("Audit_opt_writer", 0x40E03B90, 0x40E03BCC),
    ("Audit_a8_writer", 0x40E03670, 0x40E03698),
    ("Audit_Bank1_bins", 0x40DFFF48, 0x40DFFFCC),
    ("Audit_subject_call_a", 0x40E02868, 0x40E028A4),
    ("Audit_subject_call_b", 0x40E06C10, 0x40E06C44),
    ("Audit_self_pointer", 0x40E2B324, 0x40E2B460),
    ("Audit_ctx", 0x40DFF928, 0x40DFF94C),
    ("Audit_grid_setup", 0x40E1E3D0, 0x40E1EC70),
    ("Audit_E1EC70", 0x40E1EC70, 0x40E1EEF0),
    ("Audit_E20E70", 0x40E20E70, 0x40E20E9C),
    ("Audit_E2C798", 0x40E2C798, 0x40E2C7C0),
    ("Audit_E2CA9C", 0x40E2CA9C, 0x40E2CAE0),
    ("Audit_E2CCF0", 0x40E2CCF0, 0x40E2CDA0),
    ("Audit_E2D3C8", 0x40E2D3C8, 0x40E2D450),
    ("Audit_E0DD18", 0x40E0DD18, 0x40E0DD2C),
    ("Audit_E09630", 0x40E09630, 0x40E096B4),
    ("Audit_E09A8C", 0x40E09A8C, 0x40E09AB4),
    ("Audit_E09DD4", 0x40E09DD4, 0x40E09E28),
    ("Audit_E0A3E8", 0x40E0A3E8, 0x40E0A79C),
    ("Audit_E0AC80", 0x40E0AC80, 0x40E0AFA4),
    ("Audit_E0B460", 0x40E0B460, 0x40E0B808),
    ("Audit_E02028", 0x40E02028, 0x40E025C0),
    ("Audit_E04F10", 0x40E04F10, 0x40E053B0),
    ("Audit_E17628", 0x40E17628, 0x40E17640),
    ("Audit_E0A110", 0x40E0A110, 0x40E0A164),
    ("Audit_E10EBC", 0x40E10EBC, 0x40E10F80),
    ("Audit_E11074", 0x40E11074, 0x40E11124),
    ("Audit_E11210", 0x40E11210, 0x40E11334),
    ("Audit_E11580", 0x40E11580, 0x40E115D8),
    ("Audit_E119E8", 0x40E119E8, 0x40E11A50),
    ("Audit_E12090", 0x40E12090, 0x40E12128),
    ("Audit_E13DF0", 0x40E13DF0, 0x40E13F70),
    ("Audit_E147F0", 0x40E147F0, 0x40E14830),
    ("Audit_E14BDC", 0x40E14BDC, 0x40E14D40),
    ("Audit_E16CF4", 0x40E16CF4, 0x40E16D0C),
    ("Audit_E0F660", 0x40E0F660, 0x40E0F738),
    ("Audit_E0E530", 0x40E0E530, 0x40E0E740),
    ("Audit_E0E830", 0x40E0E830, 0x40E0E86C),
    ("Audit_E0E944", 0x40E0E944, 0x40E0E9AC),
    ("Audit_E10498", 0x40E10498, 0x40E10554),
    ("Audit_E2B6C0", 0x40E2B6C0, 0x40E2B844),
    ("Audit_DEDC88", 0x40DEDC88, 0x40DEDFBC),
    ("Audit_DEE030", 0x40DEE030, 0x40DEE240),
    ("Audit_DEF080", 0x40DEF080, 0x40DEF25C),
    ("Audit_F2E6E0", 0x40F2E6E0, 0x40F2E804),
    ("Audit_F2E894", 0x40F2E894, 0x40F2EAA0),
    ("Audit_6ED464", 0x406ED464, 0x406ED4C4),
    ("Audit_6EF578", 0x406EF578, 0x406EF5D0),
    ("TrackB_Bank1_7Bin_AreaDispatch_40DFFCF4", 0x40DFFCF4, 0x40E00604),
    ("TrackB_W23_3_Call6A58_40E00D04", 0x40E00D04, 0x40E00D24),
    ("TrackB_SubjectGate_40E026B8", 0x40E026B8, 0x40E028E0),
    ("TrackB_SubjectGate_6A58_40E06C10", 0x40E06C10, 0x40E06C54),
    ("TrackB_ModeAreaMappers_40E0DD18", 0x40E0DD18, 0x40E0DDD0),
    ("TrackB_CandAB_FGate_a3Motion_40E105F0", 0x40E105F0, 0x40E10B50),
    ("TrackB_TemporalMask_40E121E0", 0x40E121E0, 0x40E12648),
    ("TrackB_a3Occ_B00_40E13198", 0x40E13198, 0x40E13548),
    ("TrackB_Popcount_Entry_40E13F58", 0x40E13F58, 0x40E13FA0),
    ("TrackB_Popcount_AltBranch_40E14330", 0x40E14330, 0x40E143F4),
    ("TrackB_Popcount_WinCap_40E14800", 0x40E14800, 0x40E14BF0),
    ("TrackB_Popcount_1920_40E14BF0", 0x40E14BF0, 0x40E14DB0),
    ("TrackB_WinCap_Alt_40E15D1C", 0x40E15D1C, 0x40E15D44),
    ("TrackB_Reset_1920_40E16F90", 0x40E16F90, 0x40E16FCC),
    ("TrackB_Ref0C_Proj_40E175A8", 0x40E175A8, 0x40E17640),
    ("TrackB_Sub4C_Writer_40E19F60", 0x40E19F60, 0x40E1A310),
    ("TrackB_GridB_SpatialPool_40E1F950", 0x40E1F950, 0x40E1FCA0),
    ("TrackB_GridB_SeqLookup_40E20B50", 0x40E20B50, 0x40E20C00),
    ("TrackB_SecondConv_Call_40E2D270", 0x40E2D270, 0x40E2D430),
    ("TrackB_OffAxis_R2_40DB8364", 0x40DB8364, 0x40DB8534),
]

UNTRACED_BOUNDARIES = [
    {
        "boundary_id": "B1_IPU_CNN_ACCELERATOR",
        "direction": "上游未完全追查 (跨核/NPU硬件边界)",
        "interface": "Conditional copy from 0xA037D68B8 to 0xA037D3D50 at 0x40DFF990, producer untraced.",
        "what_is_unknown": "Neural network weights, internal confidence calibration, bounding-box smoothing/NMS inside the dedicated EXPEED 7 IPU/CNN subsystem.",
    },
    {
        "boundary_id": "B2_PDAF_CORRELATOR_ASIC_DSP",
        "direction": "上游未完全追查 (跨核/硬件PDAF相关器边界)",
        "interface": "Pointer alias required for 40E1ED54/58 (40E2B448). Direct status store at 40E1EEC4. Earlier producers untraced.",
        "what_is_unknown": "Sensor dual-pixel phase correlation kernel, SNR/contrast gating thresholds that assign st=0 vs st=1 vs st>=2, and micro-lens crosstalk compensation.",
    },
    {
        "boundary_id": "B3_EXTERNAL_LENS_MCU_PID",
        "direction": "下游未完全追查 (跨MCU/卡口总线边界)",
        "interface": "Indirect switch: op 3/4 -> 40DEF080, 10/12 -> 40DEF1FC. External transport untraced.",
        "what_is_unknown": "Internal lens MCU motor current PID loop, backlash compensation, STM/VCM/SWM deceleration profile, and FTZ protocol translator timing.",
    },
]


def u32_at(eg: bytes, va: int) -> int:
    return struct.unpack_from("<I", eg, va - EG_BASE_VA)[0]


def u64_at(eg: bytes, va: int) -> int:
    return struct.unpack_from("<Q", eg, va - EG_BASE_VA)[0]


def main() -> None:
    if not __debug__:
        raise RuntimeError("Run without -O to enable checks")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--firmware",
        type=Path,
        default=WORKSPACE / "Z_8_0311.bin",
        help="Official Nikon Z8 C 3.11 firmware .bin (read-only)",
    )
    ap.add_argument(
        "--toolkit",
        type=Path,
        default=WORKSPACE / "NikonFirmwarePatch-v0.5.1",
        help="Path to extracted NikonFirmwarePatch-v0.5.1 toolkit",
    )
    args = ap.parse_args()

    fw_path = args.firmware.resolve()
    toolkit_dir = args.toolkit.resolve()
    assert toolkit_dir.is_dir(), f"Toolkit directory not found: {toolkit_dir}"
    assert fw_path.is_file(), f"Firmware file not found: {fw_path}"
    sys.path.insert(0, str(toolkit_dir))
    import verify  # noqa: E402

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    raw = fw_path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    assert sha256 == EXPECTED_SHA256, f"SHA-256 mismatch: {sha256} != {EXPECTED_SHA256}"

    body = verify.decode(raw)
    eg = body[EG_START : EG_START + EG_BYTES]
    assert len(eg) == EG_BYTES

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    # 1. Segment table & zero-cave checks
    bss_phys_off, bss_sz, bss_va = struct.unpack_from("<QQQ", eg, 0x401680E0 - EG_BASE_VA)
    assert bss_phys_off == 0x2FB000 and bss_sz == 0x0208E000 and bss_va == 0xA02AFB000
    data_off, data_sz, data_va = struct.unpack_from("<QQQ", eg, 0x401680C8 - EG_BASE_VA)
    assert data_off == 0x8000 and data_sz == 0x2AD000 and data_va == 0xA02808000
    cave_slice = eg[0x40BC0000 - EG_BASE_VA : 0x40BC2000 - EG_BASE_VA]
    assert all(b == 0x00 for b in cave_slice), "Code cave 0x40BC0000..0x40BC2000 is not all-zero!"

    # 2. Verify selected exact machine words
    mismatches = []
    verified_records = []
    by_subsys: dict[str, int] = {}
    for va, exp_word, subsys, note in VERIFIED_WORDS:
        actual = u32_at(eg, va)
        insns = list(md.disasm(eg[va - EG_BASE_VA : va - EG_BASE_VA + 4], va))
        dis = f"{insns[0].mnemonic} {insns[0].op_str}".strip() if insns else "???"
        if actual != exp_word:
            mismatches.append((hex(va), hex(exp_word), hex(actual), dis, note))
        by_subsys[subsys] = by_subsys.get(subsys, 0) + 1
        verified_records.append(
            {
                "va": f"0x{va:08X}",
                "word": f"0x{actual:08X}",
                "disasm": dis,
                "subsystem": subsys,
                "note": note,
            }
        )

    assert not mismatches, f"Machine-word mismatches ({len(mismatches)}): {mismatches[:5]}"

    # Verify extra live instructions (0x40E0EA38 #0x500 deadband & 0x40E04EC8 comparator)
    extra_records = []
    for va, subsys, note in EXTRA_CHECKS:
        actual = u32_at(eg, va)
        insns = list(md.disasm(eg[va - EG_BASE_VA : va - EG_BASE_VA + 4], va))
        dis = f"{insns[0].mnemonic} {insns[0].op_str}".strip() if insns else "???"
        extra_records.append(
            {"va": f"0x{va:08X}", "word": f"0x{actual:08X}", "disasm": dis, "subsystem": subsys, "note": note}
        )
    assert [int(r["word"], 16) for r in extra_records] == [0x7114011f, 0x54ffef2d, 0xb9400028]
    # Explicitly assert 0x40E0EA38 compares against #0x500
    assert "#0x500" in extra_records[0]["disasm"], f"Expected #0x500 at 0x40E0EA38, got {extra_records[0]}"

    # 3. Test only MOVZ/MOVK proximity and aligned 64-bit literal patterns in [0xA04B80000..0xA04B89000) across entire EG image
    text_len = 0x1500000
    xref_hits = []
    for off in range(0, text_len, 4):
        w = struct.unpack_from("<I", eg, off)[0]
        if (w & 0xFFFFFFE0) == 0xF2C00140:
            rd = w & 31
            lo16 = hi16 = None
            for o2 in range(max(0, off - 20), min(text_len, off + 24), 4):
                w2 = struct.unpack_from("<I", eg, o2)[0]
                if (w2 & 0xFFE0001F) == (0xD2800000 | rd):
                    lo16 = (w2 >> 5) & 0xFFFF
                elif (w2 & 0xFFE0001F) == (0xF2A00000 | rd):
                    hi16 = (w2 >> 5) & 0xFFFF
            if lo16 is not None and hi16 is not None:
                addr = (0xA << 32) | (hi16 << 16) | lo16
                if 0xA04B80000 <= addr < 0xA04B89000:
                    xref_hits.append((hex(addr), hex(EG_BASE_VA + off), "code"))
    for off in range(0, len(eg) - 7, 4):
        q = struct.unpack_from("<Q", eg, off)[0]
        if 0xA04B80000 <= q < 0xA04B89000:
            xref_hits.append((hex(q), hex(EG_BASE_VA + off), "lit64"))
    assert not xref_hits, f"Unexpected xrefs in reserved BSS window: {xref_hits}"

    # Startup copy 4016138C..13A8: source = image + descriptor[148].
    source = u64_at(eg, 0x40168148)
    assert (source, u64_at(eg, 0x40168128), u64_at(eg, 0x40168150) + data_off) == (
        0x4B13000, EG_BASE_VA, data_va)
    pointer_checks = {
        0x40E2B448: 0xF8286A73, 0x40E1EC78: 0xF8696A6F, 0x40E1ECB8: 0x8B1101EF,
        0x40E03BC0: 0xF9004688, 0x40E0368C: 0xF9005660,
    }
    for address, expected in pointer_checks.items():
        assert u32_at(eg, address) == expected, hex(address)
    tables = {}
    for va, expected in (
        (0xA029EA130, (0x40DEDFC4, 0x40DEDFC4, 0x40DEDFC4, 0x40DEE058, 0x40DEE058,
                       0x40DEE0F8, 0x40DEE128, 0x40DEE180, 0x40DEE070, 0x40DEE1B0,
                       0x40DEE000, 0x40DEE1E0, 0x40DEE000, 0x40DEE210, 0x40DEE0A0)),
        (0xA029EB000, (0x40E0AE3C, 0x40E0AE3C, 0x40E0AE4C, 0x40E0AE5C, 0x40E0AE6C)),
        (0xA029EA880, (0x40DFFFCC, 0x40E00020, 0x40E00020, 0x40E00020, 0x40E00020,
                       0x40E0059C, 0x40E00024, 0x40E005C8, 0x40E005EC)),
        (0xA029EA8C8, (0x40E0044C, 0x40E0030C, 0x40E0030C, 0x40E00508,
                       0x40E0053C, 0x40E0053C, 0x40E00498, 0x40E00498)),
        (0xA029EB478, (0x40E131F0, 0x40E131F0, 0x40E131F0, 0x40E131F0,
                       0x40E132DC, 0x40E132F4, 0x40E131FC, 0x40E1330C)),
    ):
        offset = source + va - data_va
        entries = struct.unpack_from(f"<{len(expected)}Q", eg, offset)
        assert entries == expected
        tables[hex(va)] = dict(eg_offset=hex(offset), targets=list(map(hex, entries)))
    u32_tables = {}
    for va, expected in (
        (0xA029EBF40, (1, 2, 4, 3)),
        (0xA029EB170, (1, 2, 3, 8, 6, 0, 0, 0, 0, 9, 4, 5)),
        (0xA029EB1A0, (7, 0, 1, 2, 3, 8, 6, 0, 0, 0, 0, 9, 4, 5)),
    ):
        offset = source + va - data_va
        entries = struct.unpack_from(f"<{len(expected)}I", eg, offset)
        assert entries == expected
        u32_tables[hex(va)] = dict(eg_offset=hex(offset), values=list(entries))
    # Count direct B / BL encodings only. No inference of runtime reachability.
    refs = {hex(va): [] for va in (0x40E12090, 0x40E12128, 0x40E15E58, 0x40E10498, 0x40DEDC00)}
    for i, (word,) in enumerate(struct.iter_unpack("<I", eg[:0x14E7000])):
        if word >> 26 in (5, 37):
            site = EG_BASE_VA + 4*i
            target = site + 4*((word & 0x1FFFFFF) - (word & 0x2000000))
            if hex(target) in refs:
                refs[hex(target)].append(hex(site))
    assert refs["0x40e15e58"] == ["0x40e10f20", "0x40e110b0", "0x40e1123c", "0x40e112f4"]
    assert refs["0x40e12090"] == [] and refs["0x40e12128"] == []
    # ADR / ADRP+ADD / MOVZ+MOVK constant forms for the window-table function (presence scan only).
    indirect = {"0x40e12090": [], "0x40e12128": []}
    code_words = struct.unpack_from(f"<{0x14E7000 // 4}I", eg, 0)
    for i, w in enumerate(code_words):
        pc = EG_BASE_VA + 4 * i
        if (w & 0x1F000000) == 0x10000000:
            imm = ((w >> 29) & 3) | (((w >> 5) & 0x7FFFF) << 2)
            if imm & (1 << 20):
                imm -= 1 << 21
            if w & 0x80000000:
                rd, page = w & 31, (pc & ~0xFFF) + (imm << 12)
                for j in range(1, 6):
                    if i + j >= len(code_words):
                        break
                    w2 = code_words[i + j]
                    if (w2 & 0xFFC00000) == 0x91000000 and ((w2 >> 5) & 31) == rd:
                        tgt = hex(page + ((w2 >> 10) & 0xFFF))
                        if tgt in indirect:
                            indirect[tgt].append(hex(pc))
                        break
            elif hex(pc + imm) in indirect:
                indirect[hex(pc + imm)].append(hex(pc))
        elif (w & 0x7FE00000) == 0x52800000:
            rd, lo = w & 31, (w >> 5) & 0xFFFF
            for j in range(1, 8):
                if i + j >= len(code_words):
                    break
                w2 = code_words[i + j]
                if (w2 & 0x7FE0001F) == (0x72A00000 | rd):
                    tgt = hex((((w2 >> 5) & 0xFFFF) << 16) | lo)
                    if tgt in indirect:
                        indirect[tgt].append(hex(pc))
                    break
    assert all(not v for v in indirect.values()), indirect
    # Aligned 64-bit literal pointer scan across entire EG image for 0x40E12090 / 0x40E12128.
    lit64_win = {"0x40e12090": [], "0x40e12128": []}
    for off in range(0, len(eg) - 7, 4):
        q = struct.unpack_from("<Q", eg, off)[0]
        if q in (0x40E12090, 0x40E12128):
            lit64_win[hex(q)].append(hex(EG_BASE_VA + off))
    assert all(not v for v in lit64_win.values()), lit64_win

    # 4. Export human-auditable disassembly proof text
    proof_lines = [
        "# Nikon Z8 (C 3.11) ARM64 Disassembly Proof",
        f"# Source: Z_8_0311.bin (SHA-256: {sha256})",
        f"# EG Image: {EG_BYTES:,} bytes @ VA 0x{EG_BASE_VA:08X}",
        f"# Verified Exact Machine Words: {len(VERIFIED_WORDS)} (+ {len(EXTRA_CHECKS)} extra assertions)",
        "",
    ]
    descriptor = {hex(a): hex(u64_at(eg, 0x40168000+a))
                  for a in (0xc8, 0xd0, 0xd8, 0x128, 0x148, 0x150)}
    proof_lines += ["0x40168000: " + json.dumps(descriptor), json.dumps(tables), json.dumps(u32_tables), json.dumps(refs), ""]
    total_proof_insns = 0
    for title, s_va, e_va in DISASM_WINDOWS:
        proof_lines.append(f"=== {title} (0x{s_va:08X}..0x{e_va:08X}) ===")
        for ins in md.disasm(eg[s_va - EG_BASE_VA : e_va - EG_BASE_VA], s_va):
            w = u32_at(eg, ins.address)
            proof_lines.append(f"  0x{ins.address:08X}: {w:08x}  {ins.mnemonic:8s} {ins.op_str}")
            total_proof_insns += 1
        proof_lines.append("")

    proof_path = DATA_DIR / "nikon_z8_af_disasm_proof.txt"
    proof_path.write_text("\n".join(proof_lines), encoding="utf-8")

    # 5. Export structured JSON digest
    digest = {
        "firmware": {
            "file": "Z_8_0311.bin",
            "version": "C 3.11",
            "sha256": sha256,
            "eg_base_va": f"0x{EG_BASE_VA:08X}",
            "eg_bytes": EG_BYTES,
        },
        "pointer_checks": {hex(k): hex(v) for k, v in pointer_checks.items()},
        "boot_descriptor": descriptor,
        "jump_tables": tables,
        "u32_mapper_tables": u32_tables,
        "direct_b_bl_only": refs,
        "adr_adrp_movz_forms": indirect,
        "lit64_window_fn_forms": lit64_win,
        "segments": {
            "data_va_range": f"[0x{data_va:09X}..0x{data_va + data_sz:09X})",
            "bss_va_range": f"[0x{bss_va:09X}..0x{bss_va + bss_sz:09X})",
            "bss_mmu_attr": "0xC (RW cached, boot-zeroed)",
            "reserved_telemetry_bss": "[0xA04B88000..0xA04B883FF] (no hits for two scanned patterns, indirect use unknown)",
            "code_cave_8k": "[0x40BC0000..0x40BC1FFF] (8,192 bytes all 0x00)",
        },
        "verification_summary": {
            "verified_exact_words": len(VERIFIED_WORDS),
            "extra_assertions": len(EXTRA_CHECKS),
            "disasm_proof_windows": len(DISASM_WINDOWS),
            "disasm_proof_instructions": total_proof_insns,
            "subsystem_word_counts": by_subsys,
        },
        "annotation_scope": "Names and interpretations are not verified by word equality.",
        "key_constants": {
            "live_view_eval_threshold_w": "0x780 (1920)",
            "portrait_eye_height_gate": "0xC0 (192)",
            "eye_vs_head_consistency_gate": "0x15DFF (89,599 defocus units)",
            "vertical_pdaf_strip_height": "0x60 (96)",
            "vertical_pdaf_row_pitch": "0x120 (288, 1/3 active duty cycle)",
            "col_span_tier1_max": 4,
            "col_span_tier2_exact": 5,
            "col_span_tier3_min": 6,
            "cluster_tol_floor": "0x3200 (12,800 raw defocus units = ~13 d_cal)",
            "cluster_tol_knee": "0x12C00 (76,800 raw defocus units)",
            "grid_b_near_override_thresh": "0x1F401 (128,001 raw defocus units)",
            "secondary_crosscheck_max_box_w": "0x23F (575)",
            "grid_b_ring_slots": 20,
            "grid_b_slot_stride": "0x2ECC",
            "temporal_unit_stride": "0x19F0",
            "feff_q8_breakpoints": ["0x2D4 (f/2.83)", "0x400 (f/4)", "0x5A9 (f/5.66)", "0x800 (f/8)", "0xB4F (f/11.3)", "0x1000 (f/16)"],
            "deadband_narrow_lt_f283": "0x500",
            "deadband_wide_ge_f283": "0xF00",
            "bird_latch_timer_raw_ticks": "0x2DC6C0 (3,000,000 raw ticks; time unit untraced)",
            "lens_dma_ring_slots": 1000,
            "lens_dma_slot_bytes": "0x2A (42)",
            "exif_afinfo2_tag": "0x00B7 (80-byte zero-init, layout and final clear conditional)",
        },
        "untraced_hardware_boundaries": UNTRACED_BOUNDARIES,
        "extra_checks": extra_records,
        "verified_words": verified_records,
    }

    digest_path = DATA_DIR / "nikon_z8_af_re_digest.json"
    digest_path.write_text(json.dumps(digest, indent=2, ensure_ascii=False), encoding="utf-8")

    print(
        f"[PASS] Verified {len(VERIFIED_WORDS)} exact ARM64 machine words + "
        f"{len(EXTRA_CHECKS)} extra assertions, 5 pointer checks, {len(tables)} jump tables, "
        f"{len(u32_tables)} u32 mapper tables and indirect-form scans across {len(by_subsys)} subsystems."
    )
    print(f"[PASS] Exported {total_proof_insns} Capstone instructions -> {proof_path}")
    print(f"[PASS] Exported structured digest -> {digest_path}")


if __name__ == "__main__":
    main()
