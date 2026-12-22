"""Local ARM64 regression cases on unmodified C 3.11 instructions. Requires unicorn 2.1.4."""
import argparse
from pathlib import Path
import sys
import hashlib
import json
import struct
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_READ, UC_PROT_EXEC
from unicorn import arm64_const as reg

SCRIPT_DIR = Path(__file__).resolve().parent
MANUAL_DIR = SCRIPT_DIR.parent
ROOT = MANUAL_DIR.parents[1] if MANUAL_DIR.parent.name == 'research' else MANUAL_DIR.parent

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument('--firmware', type=Path, default=ROOT / 'Z_8_0311.bin',
                help='Official Nikon Z8 C 3.11 firmware .bin (read-only)')
ap.add_argument('--toolkit', type=Path, default=ROOT / 'NikonFirmwarePatch-v0.5.1',
                help='Path to extracted NikonFirmwarePatch-v0.5.1 toolkit')
args = ap.parse_args()

fw_path = args.firmware.resolve()
toolkit_dir = args.toolkit.resolve()
if not toolkit_dir.is_dir():
    raise FileNotFoundError(f'Toolkit directory not found: {toolkit_dir}')
if not fw_path.is_file():
    raise FileNotFoundError(f'Firmware file not found: {fw_path}')
sys.path.insert(0, str(toolkit_dir))
import verify

BASE = 0x40160000
CTX = 0xA037D9650
UNIT = 0xA037DBF50
RAM = 0x100000
STOP = RAM + 0x1000
INVALID = 0x7fffffff
raw = fw_path.read_bytes()
digest = hashlib.sha256(raw).hexdigest()
if digest != 'd67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96':
    raise ValueError('Wrong firmware')
eg = verify.decode(raw)[581844:581844 + 81807711]
data_off = struct.unpack_from('<Q', eg, 0x8148)[0]
_, size, data_base = struct.unpack_from('<QQQ', eg, 0x80c8)
uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
uc.mem_map(BASE, 0x14e7000, UC_PROT_READ | UC_PROT_EXEC)
uc.mem_write(BASE, eg[:0x14e7000])
uc.mem_map(data_base, size, UC_PROT_READ)
uc.mem_write(data_base, eg[data_off:data_off + size])
uc.mem_map(0xA03750000, 0xb0000)
uc.mem_map(RAM, 0x100000)
cases = []


def put(addr, fmt, *values):
    uc.mem_write(addr, struct.pack('<' + fmt, *values))


def get(addr, fmt):
    return struct.unpack('<' + fmt, uc.mem_read(addr, struct.calcsize('<' + fmt)))


def run(start, args, stop=STOP):
    uc.reg_write(reg.UC_ARM64_REG_SP, RAM + 0xff000)
    uc.reg_write(reg.UC_ARM64_REG_LR, STOP)
    for i, value in args.items():
        uc.reg_write(getattr(reg, 'UC_ARM64_REG_X' + str(i)), value)
    uc.emu_start(start, stop, count=2000000)
    if uc.reg_read(reg.UC_ARM64_REG_PC) != stop:
        raise RuntimeError('Did not reach expected exit')
    return uc.reg_read(reg.UC_ARM64_REG_W0)


def check(name, inputs, result, expected):
    if result != expected:
        raise AssertionError((name, inputs, result, expected))
    cases.append(dict(case=name, inputs=inputs, observed=result))


# Full evaluator including original sort and comparator. Pitch = width = 64.
def box(name, values, answer, code, states=None, rows=1):
    n = len(values) // rows
    states = states if states is not None else [0] * len(values)
    a, s, opt, rect = [RAM + off for off in (0x2000, 0x3000, 0x4000, 0x5000)]
    put(CTX + 0x40, '4i', 64, 64, 0, 0)
    put(CTX + 0x88, 'Q', opt)
    put(CTX + 0xe8, 'QQ', a, s)
    put(0xA037D94C4, 'B', 0)
    put(0xA037D9490 + 0x1a, 'B', 255)
    for i in range(rows):
        put(a + i*116, f'{n}i', *values[i*n:(i+1)*n])
        put(s + i*58, f'{n}H', *states[i*n:(i+1)*n])
    height = 288 * (rows-1) + 64
    put(rect, '4h', n*32, height//2, n*64, height)
    out = run(0x40e0a2c0, dict(enumerate([rect, opt, rect+16, rect+24, 0, 0, rect+32])))
    c0, c1 = get(0xA037D9492, 'BB')
    check(name, [values, states, rows], [c1-c0, get(0xA037D94aa, 'B')[0], out],
          [n, code, answer & 0xffffffff])


box('min', [100, -500, -700, 400], -500, 1, [0, 1, 2, 0])
box('pair', [40000, 22000, -90000, 20000, 80000], 21000, 3)
box('pair_single', [100]*5, INVALID, 4, [0, 2, 2, 2, 2])
box('p33_inclusive', [5000, 0, 1000, 2000, 3000, 4000], 2500, 5)
box('p33_separate', [0, 1000, 100000, 101000, 102000, 103000], 101500, 5)
box('p33_sparse', [100]*6, 100, 5, [1, 2, 2, 2, 2, 2])
# At count 128 the inner loop exits. Rows 6,7 (1-based) each supply only one more.
box('p33_counter', [0]*128 + [1000]*75, 2000//130, 5, rows=7)

# HEAD/EYE arbitration block up through the store, with synthetic res[0..3].
for eye, head, expected in [(89599, 0, 89599), (89600, 0, 0), (-89600, 0, 0),
                            (100, INVALID, 777)]:
    put(RAM+0x14, 'I', 1)
    put(0xA037D9480, '4i', head, eye, INVALID, 777)
    run(0x40e09630, {21: 0xA037D9490, 22: 0xA037D9480, 23: RAM, 24: CTX}, 0x40e09e1c)
    check('eye_head', [eye, head], get(CTX+0x58, 'i')[0], expected)

# Full conversion, actual descriptor arithmetic. Both descriptors use (0,0,256).
put(0xA03751398, 'Q', RAM+0x8000)
put(RAM+0x8c04+0x20, 'h', 256)
put(RAM+0x6000, '3i', 0, 0, 256)
put(RAM+0x6100, '3i', 0, 0, 256)
for d, second, expected in [(256000, 0, 999), (256000, 256000, 998),
                            (-256000, -256000, 1002), (INVALID, 256000, INVALID)]:
    put(RAM+0x7000, '4i', 0, d, 0, 1000)
    run(0x40e15e58, dict(enumerate([second, RAM+0x7000, RAM+0x6000, RAM+0x6100,
                                    RAM+0x8000, RAM+0x9000, 0, 0])))
    check('two_conversions', [d, second], list(get(UNIT+4, '2i')), [expected]*2)

# Dispatch from the indirect switch only, stopping before any external call.
for op, dst in [(3, 0x40def080), (4, 0x40def080), (10, 0x40def1fc), (12, 0x40def1fc)]:
    put(RAM, 'I', op)
    run(0x40dedfd8, {19: RAM, 20: 0}, dst)
    check('dispatch', op, [hex(get(0xA029EA130+8*op, 'Q')[0]), hex(dst)],
          ['0x40dee058' if op in (3, 4) else '0x40dee000', hex(dst)])

# Same type, different time and payload, stop before logging.
for delta, target, flag in [(19999, 42, 1), (20000, 42, 0), (19999, 43, 0)]:
    put(0xA037D1F08, '4I', 3, 100, 7, 42)
    put(RAM+0x20, '2I', 7, target)
    run(0x40dedd20, {8: 3, 19: RAM, 22: 100+delta}, 0x40dede70)
    check('dedup_dd20', [delta, target], uc.reg_read(reg.UC_ARM64_REG_W21), flag)

# Enter the branch after the preliminary helpers with a valid center.
a, s, result = RAM+0xa000, RAM+0xb000, RAM+0xc000
put(CTX+0xc0, 'QQ', a, s)
put(CTX+0x2c, 'i', INVALID)
put(CTX+0xc, 'i', 1000)
put(result+0x44, 'HH', 8, 8)
uc.mem_write(s, bytes([3])*493)
center = 8*29+8
put(a+4*(center-1), '3i', 1000, 50000, 3000)
for gate, st, expected in [(0, 2, 50000), (1, 2, 2000), (1, 3, 50000)]:
    put(UNIT+0xb38, 'B', gate)
    put(s+center-1, '3B', 0, 0, st)
    run(0x40e02120, {19: result, 20: RAM, 24: CTX}, 0x40e025a8)
    check('grid_b_center', [gate, st], get(result+4, 'i')[0], expected)

# Two layouts and the post-write clear. Synthetic source record and zeroed buffer.
record, out = RAM+0xd000, RAM+0x11000
put(RAM+0x10, 'Q', record)
put(record+0x1a34, 'H', 77)
put(record+0x1a6c, '6H', 8000, 5000, 12, 13, 14, 15)
for mode, mask_index, expected in [(0, 0, [77, 0, 0]), (1, 0, [0, 8000, 14]),
                                    (1, 4, [0, 0, 0])]:
    uc.mem_write(out, bytes(80))
    put(record+0x1a19, 'B', mode)
    run(0x406ed39c, {8: 0x1a19, 19: RAM, 21: out, 22: record+0x1a18,
                     23: mask_index, 24: record}, 0x406ed494)
    check('afinfo2', [mode, mask_index], [get(out+k, 'H')[0] for k in (10, 62, 66)], expected)

print(json.dumps(dict(sha256=digest, passed=len(cases), cases=cases), indent=2))
