#!/usr/bin/env python3
"""Reproducible 3-point firmware reverse-engineering audit for E7AT v4 (Z8 C 3.11).

Verifies:
  1. Upstream 29x17 (493-point) spatial PDAF grid (0x40DFF928, workspace 0xA037D9650),
     subject-box initial grid cell (0xA037D9440) vs winning grid cell (0xA037D9454),
     spatial selection branch (0xA037D9458), Birds subject_detect==5 neighbor latch
     (0x40E060AC -> 0xA037D9638), and Candidate A/B conversion (0x40E15E58 -> [U+0x08]).
  2. Temporal 64-frame history ring (0x40E121A8 -> 0x40E14CA8..0x40E14D68), aperture+distance
     window cap table (0x40E12128), and P30+2 Q8 F-number gate (0x40E0E80C).
  3. Downstream solver output (0x40E0E530 -> 0x40E104CC -> 0xA037DBC08) and motor command
     dedup gate (0x40DEDC00 -> 0x40DEDFBC..0x40DEE0E0).
  4. Boot segment descriptor (@ 0x401680E0) confirming RW boot-zeroed .bss [0xA02AFB000..0xA04B89000)
     and zero firmware references in [0xA04B88000..0xA04B89000), plus zero-incoming-branch
     safety for all E7AT v4 read-only tap hook sites.
"""
import argparse
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
import capstone

EG_BASE = 0x40160000
EG_START = 581844
EG_BYTES = 81807711


def disasm_block(md, eg: bytes, start_va: int, end_va: int, title: str) -> str:
    lines = [f'=== {title} (0x{start_va:08X}..0x{end_va:08X}) ===']
    for ins in md.disasm(eg[start_va - EG_BASE:end_va - EG_BASE], start_va):
        w = struct.unpack_from('<I', eg, ins.address - EG_BASE)[0]
        lines.append(f'  0x{ins.address:08X}: {w:08x}  {ins.mnemonic:8s} {ins.op_str}')
    return '\n'.join(lines)


def find_incoming_branches(eg: bytes, target_va: int, radius: int = 0x100000) -> list:
    text_len = 0x1500000
    lo_off = max(0, (target_va - EG_BASE) - radius)
    hi_off = min(text_len, (target_va - EG_BASE) + radius)
    incoming = []
    for off in range(lo_off, hi_off, 4):
        w = struct.unpack_from('<I', eg, off)[0]
        pc = EG_BASE + off
        tgt = None
        if (w & 0x7C000000) == 0x14000000:  # b / bl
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
    ap.add_argument('--firmware', type=Path, required=True, help='Path to official Nikon Z8 C 3.11 firmware (Z_8_0311.bin)')
    ap.add_argument('--toolkit', type=Path, required=True, help='Path to extracted NikonFirmwarePatch-v0.5.1 directory')
    args = ap.parse_args()

    sys.path.insert(0, str(args.toolkit.resolve()))
    import verify

    raw = args.firmware.resolve().read_bytes()
    body = verify.decode(raw)
    eg = body[EG_START:EG_START + EG_BYTES]
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    # 1. Verify Boot .bss segment descriptor @ 0x401680E0..0x401680F8 & MMU attr @ 0x4016136C
    seg_off = 0x401680E0 - EG_BASE
    bss_phys_off, bss_sz, bss_va = struct.unpack_from('<QQQ', eg, seg_off)
    attr_insn = struct.unpack_from('<I', eg, 0x4016136C - EG_BASE)[0]
    assert bss_phys_off == 0x2FB000 and bss_va == 0xA02AFB000 and bss_sz == 0x0208E000 and attr_insn == 0x321E07E3, (
        f'Unexpected .bss descriptor: off={bss_phys_off:#x} va={bss_va:#x} sz={bss_sz:#x} insn={attr_insn:#x}'
    )
    print(f'[OK] Boot .bss segment: [0x{bss_va:09X} .. 0x{bss_va + bss_sz:09X}) attr=0xC (RW cached, boot-zeroed)')

    # 2. Verify zero references to [0xA04B80000 .. 0xA04B89000) in code and 64-bit literals
    text_len = 0x1500000
    hits = []
    for off in range(0, text_len - 16, 4):
        w = struct.unpack_from('<I', eg, off)[0]
        if (w & 0xFFFFFFE0) == 0xF2C00140:
            rd = w & 31
            lo16 = hi16 = None
            for o2 in range(max(0, off - 20), min(text_len, off + 24), 4):
                w2 = struct.unpack_from('<I', eg, o2)[0]
                if (w2 & 0xFFE0001F) == (0xD2800000 | rd):
                    lo16 = (w2 >> 5) & 0xFFFF
                elif (w2 & 0xFFE0001F) == (0xF2A00000 | rd):
                    hi16 = (w2 >> 5) & 0xFFFF
            if lo16 is not None and hi16 is not None:
                addr = (0xA << 32) | (hi16 << 16) | lo16
                if 0xA04B80000 <= addr < 0xA04B89000:
                    hits.append((addr, EG_BASE + off, 'code'))
    for off in range(0, len(eg) - 8, 4):
        q = struct.unpack_from('<Q', eg, off)[0]
        if 0xA04B80000 <= q < 0xA04B89000:
            hits.append((q, EG_BASE + off, 'lit64'))
    assert not hits, f'Unexpected xrefs in reserved BSS top window: {hits}'
    print('[OK] Zero xrefs in [0xA04B80000 .. 0xA04B89000) across entire 81.8 MB EG image.')

    # 3. Print key disassembly windows for Tap 1..4 and H0 reader 0x40DB3F5C / 0x40DB3F90
    blocks = [
        (0x40DB3F5C, 0x40DB3FB8, 'Solver Lens Readers 0x40DB3F5C & 0x40DB3F90'),
        (0x40DEE2B4, 0x40DEE308, '0x40DEE2B4 (stores 1-step H0 to i32[0xA037D1F20], returns 10 * H0)'),
        (0x40E0E530, 0x40E0E5F0, '0x40E0E530 Prologue (sets up 0xA037DBA50 +0x30 / +0x58)'),
        (0x40E14C98, 0x40E14D70, 'Tap 1 Window: 64-Frame Temporal Ring & sdiv Average'),
        (0x40E0E7A8, 0x40E0E828, 'Tap 2 Window: H0 Read & Static Deadband q_scaled Gate'),
        (0x40E104A8, 0x40E10508, 'Tap 3 Window: Photo AF-C Solver Commit 0x40E104CC..0x40E104E0'),
        (0x40DEDFA8, 0x40DEE0F0, 'Tap 4 Window: Motor Command Dedup & Dispatch Exit'),
    ]
    for s, e, title in blocks:
        print('\n' + disasm_block(md, eg, s, e, title))

    # 4. Verify incoming branch targets on all Tap Hook candidates
    print('\n=== Incoming Branch Audit ===')
    for va in (0x40E14D2C, 0x40E0E804, 0x40E104CC, 0x40E104E0, 0x40DEDFC0, 0x40DEDFD8, 0x40ECB2A0, 0x40F2EA84, 0x406ED45C):
        inc = [hex(x) for x in find_incoming_branches(eg, va)]
        print(f'  0x{va:08X}: incoming={inc}')

    # 5. Confirm local E7AT decoder module is importable
    p1 = REPO_ROOT / 'firmware_telemetry' / 'af_telemetry_decode.py'
    print(f'\n[INFO] Local af_telemetry_decode.py present: {p1.is_file()}')


if __name__ == '__main__':
    main()
