# Nikon Z8 / EXPEED 7 Autofocus Research & Read-Only Shadow Telemetry Toolkit

[简体中文门户（默认）](README.md) · **English Portal & Quick-Start** · [Phenomena & Attribution Ledger v1.4 (ZH)](global_conclusions/Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md) · [C 3.11 AF Logic Reference v1.3 (ZH)](global_conclusions/Nikon_Z8_EXPEED7_AF_Logic_Reference.md) · [Adversarial Review v1.0 (ZH)](global_conclusions/Nikon_Z8_AF_Adversarial_Review.md) · [Boundary Review v1.2 (ZH)](global_conclusions/Nikon_Z8_AF_Adversarial_Review_v12.md) · [E7AT v5.3 Build Guide (ZH)](firmware_telemetry/README_v53_Build_Guide.md)

---

## Project Overview

Wildlife and bird photographers using the Nikon Z8 and sibling EXPEED 7 bodies frequently report two puzzling autofocus behaviors:
1. On stationary perched birds with fast shutter speeds and a locked eye-detection box, intermittent frames in a 20 fps `AF-C` burst turn soft at 100% view even while Nikon NX Studio marks every frame "In-Focus".
2. When shooting through thin foreground branches, focus can remain locked onto the foreground twig even while the yellow bird-eye or bird-head prompt box stays drawn over the blurred bird.

Without modifying a single stock autofocus threshold, temporal filter weight, or motor command, this project combines **independently audited ARM64 disassembly & Track B deep-dive of official Nikon Z8 firmware `C 3.11`** (`350` verified exact machine words + `3` extra assertions + `5` pointer checks + `5` `u64` jump tables + `3` `u32` mapper tables + indirect-form scans + `47` Unicorn original-instruction replay cases), **multiple generations of 100% read-only shadow telemetry firmware** (`E7AT v3` through `v5.3`, writing `48` bytes into unused zero-padded `AFInfo2[12..59]` metadata), and **seven empirical indoor/outdoor test phases** (`19,280` raw / `~17,770` cleaned `.NEF / .JPG` captures anchored by bidirectional manual-focus optical ground truth).

> [!IMPORTANT]
> **Zero Proprietary Binaries & Evidence Discipline**
> - **Zero Nikon `.bin` / `.bi` firmware binaries or raw camera photos** are distributed in this repository. Users supply their own official `Z_8_0311.bin` to reproduce disassembly checks or build read-only telemetry images locally.
> - Every telemetry builder enforces **100% read-only observation (`--mode stock`, zero closed-loop AF control mutation)**.
> - All claims are tagged `[Direct Observation]`, `[3-Point Verified Firmware Fact]`, `[Controlled Statistical Inference]`, or `[Uncalibrated Hypothesis / Pending Test]`. All focus offsets are reported in native `hw_lens_enc` encoder steps (`+` nearer, `-` farther) with zero uncalibrated `µm / mm / cm / Hz` or absolute keeper-rate conversions.

![Intro visual: Real wild-bird burst showing focus shifting away from the perched bird's eye between adjacent frames](assets/intro_wild_bird_drift_comparison.png)

---

## Quick-Entry Index to Core Living Documents & Tools

| Entry Point | Audience | What You Will Find |
| :--- | :--- | :--- |
| **[Core Doc 1: AF Phenomena Atlas & Attribution Ledger v1.4 (ZH)](global_conclusions/Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md)** | Photographers, reviewers, maintainers | Photographer-friendly catalog of **9 reproducible AF phenomena (P1-P9)** and **3 debunked myths (M1-M3)**, visual evidence atlas, 6-round hypothesis evolution & review timeline, `v1.4`-updated plain-language explanations, falsification matrix, and field techniques |
| **[Core Doc 2: Z8 / EXPEED 7 (`C 3.11`) AF Logic Reference v1.3 (ZH)](global_conclusions/Nikon_Z8_EXPEED7_AF_Logic_Reference.md)** | Firmware RE engineers & AF algorithm researchers | Instruction-level breakdown of **11 still-photo AF subsystems**, dual `29x17` `Grid A / Grid B` geometry, `col_span` 3-tier spatial selector pseudocode & Unicorn replay table, two-level area jump-table convergence, dual-path target conversion, work-block counter byte `u8[U+0x1920]` & conditional mean, dual-threshold deadband (`#0x500/#0xF00`), opcode dispatch table, untraced hardware boundaries (`B1/B2/B3`), Sections 13-15 ([v1.0 Review](global_conclusions/Nikon_Z8_AF_Adversarial_Review.md), Track B deep-dive, [v1.2 Boundary Review](global_conclusions/Nikon_Z8_AF_Adversarial_Review_v12.md)) disposition logs, and `350`-word verifier + `47`-case Unicorn replay suite |
| **[Latest Tool: `E7AT v5.3` (`Ver.04.35`) Read-Only Shadow Build Guide (ZH)](firmware_telemetry/README_v53_Build_Guide.md)** | Developers & testers building telemetry or decoding photos | Complete guide to `04.35` (`schema_version = 8`, `ver = 0x08/0x88`): core-overlap `st <= 1` scanner, 4-slot pure-spatial zero-lag Shadow Tournament, deterministic build steps, 295-store static audit + 9-scenario AArch64 emulation self-test, `.NEF / .JPG` decoding, and stock rollback |

---

## Key Architecture & Evolution Snapshot

![v1.0 Historical Schematic: C 3.11 3-tier spatial selector diagram and hypothesis timeline](global_conclusions/figures/atlas_fig3_mechanism_diagram_and_hypothesis_timeline.png)

> **Figure Note (`v1.1` Audit Qualification)**: Retained as a `v1.0` historical schematic. Per the [Independent Adversarial Review](global_conclusions/Nikon_Z8_AF_Adversarial_Review.md) and Unicorn instruction replay, Tier 3 (`col_span >= 6`) selects sorted index `N // 3` as seed and averages all collected cells from index `0` within tolerance `tol` (near cells are excluded only when `<= N // 3` and separated by `> tol`, not unconditionally discarded); see Manual `v1.1` §2 and §13.

1. **Three-tier `col_span` spatial selector & tight-box extreme-value rectification `[3-Point Verified Firmware Fact + Controlled Statistical Inference + Direct Observation]`**: Disassembly and Unicorn replay of `0x40E0A2C0` verify three spatial pooling regimes by horizontal column span: `col_span <= 4` takes signed **`MIN`** over `st <= 1` cells (corresponding to nearest-wins on `500PF + FTZ` `[Controlled Statistical Inference]`), `col_span == 5` runs **`0x40E0B048` `>= 2`-cell pair-consensus clustering**, and `col_span >= 6` runs **`0x40E0B280` `P33`-seed tolerance-mean clustering**. Under `is_fine2x == 1`, tight eye boxes (`~216 px`) expand to a `2.74x` horizontal envelope under `50%`-overlapping `Grid A` windows and fall into `col_span <= 4`, producing systematic one-sided near-ward drift even on a **completely flat 2D printed A4 bird chart** (`n = 153`: `P05 / P50 / P95 = [+3.3, +18.3, +41.7]` steps, peak `+104.3` steps, `60.8%` outside `±15` steps and `0.0%` `< -15` steps, vs `+3.3`-step median under `Single-Point`).
2. **Observed contrast & software paths between `Single-Point` and subject-detection area modes `[Direct Observation + 3-Point Verified Firmware Fact + Uncalibrated Hypothesis / Pending Test]`**: `[Direct Observation]` In the controlled five-area test (`197NCZ_8`, `663` frames), `Wide-L`, `Wide-C1`, `Wide-C2`, and `Auto-Area` all exhibited consistent one-sided near-ward drift once the eye box locked, whereas `Single-Point` stayed close to optical truth. `[3-Point Verified Firmware Fact]` Internal area dispatch routes through `u32` mapper table `0xA029EB170` and two-level `u64` jump tables (`0xA029EA880 / 0xA029EA8C8`): `w23 = 3` on the regular path converges via `0x40E006C0 -> 0x40E06A58 -> 0x40E06C3C -> 0x40E09058` (with an alternate bypass via `0x40E026B8`), while `w23 = 0` routes to `Single-Point` (`0x40E02028`), which reads `Grid B` without sub-box multi-cell `MIN` and, in its `u32[x_opt + 0x10] == 2` branch when gate `u8[0xA037DBF50 + 0xB38]` is active, can replace a valid center cell with a `st <= 2` neighborhood cluster mean closer to `[0xA037D9650 + 0x0C]` (written by trajectory-projection helper `0x40E175A8`). `[Uncalibrated Hypothesis / Pending Test]` End-to-end UI menu-to-internal-index mapping upstream of `[*x20 + 0x1AC / +0x1B0]` (unpacked to `x_opt + 0x10 / +0x14`) remains untraced.
3. **Transparent scientific self-correction `[Direct Observation + Controlled Statistical Inference]`**: Five Study 1.0 hypotheses (`5.14 µm/step`, `±2.9-step narrow deadband`, `zero temporal filter`, `5-7 Hz limit cycle`, and `symmetric deadband damping`) were formally retracted in Study 2.0 via automated audit gates (`firmware_telemetry/empirical_audit_gate.py`), and early single-cause "protruding chest" attribution was refined via 2D flat-target tests and full `col_span` disassembly.
4. **Actionable field technique today `[Direct Observation + Controlled Statistical Inference]`**: Keep `AF Fine-Tune = 0`; bind `Fn1 / Fn2 / L-Fn` to **Hold `Single-Point`** on the upper eye for close perched portraits; and pre-twist the focus ring past foreground branches toward the bird's distance side before pressing `AF-ON` to stay out of the foreground twig optical capture basin.

---

## Quick-Start: Build & Verify `E7AT v5.3` (`Ver.04.35`) Locally (Zero Proprietary Binaries Included)

Prepare your own official **Nikon Z8 `C 3.11` (`Z_8_0311.bin`)** (`99,051,117` bytes, SHA-256 `d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96`) and [`NikonFirmwarePatch-v0.5.1-toolkit.zip`](https://github.com/XinmiaoZhao/NikonFirmwarePatch/releases/tag/v0.5.1):

```bash
# 1. Install disassembly dependency (capstone==5.0.7; photo decoding requires Python 3.10+ stdlib only)
python -m pip install -r firmware_telemetry/requirements.txt

# 2. Deterministically build strictly read-only Z_8_0435.bin (E7AT v5.3, --mode stock)
python firmware_telemetry/af_telemetry_v53_build.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1 \
  --mode stock \
  --version 04.35 \
  --tag t8 \
  --output build/0435

# 3. Run 295-store static read-only audit + 9-scenario AArch64 emulation & decoder regression
#    (Works standalone without .bin when --built-firmware is omitted)
python firmware_telemetry/test_v53_firmware_and_decode.py \
  --built-firmware build/0435/Z_8_0435.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1

# 4. Decode .NEF / .JPG captures (supports E7AT v1 through v5.3)
python firmware_telemetry/af_telemetry_decode.py /path/to/DCIM/204NCZ_8 \
  --csv my_v53_frames.csv \
  --summary my_v53_bursts.csv

# 5. Optional: verify all 350 C 3.11 ARM64 words, 5 jump tables, 3 mapper tables & 47 Unicorn replay cases (unicorn==2.1.4)
python global_conclusions/scripts/verify_nikon_z8_af_architecture.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1
python -B global_conclusions/scripts/replay_z8_af311.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1
```

Expected deterministic SHA-256 digest (see [`firmware_telemetry/audit/SHA256SUMS.txt`](firmware_telemetry/audit/SHA256SUMS.txt) for all generations):

```text
d49f07715cd7fadebf9aad56c669e80fc00c12ff3ef14b5807de59db1a094183  Z_8_0435.bin
```

> **Safety & Rollback**: Provided under GPL-3.0 with **NO WARRANTY**. Before flashing any read-only telemetry image or restoring official `Z_8_0311.bin`, reset any non-stock crop mode back to **`FX (36x24)`**; flash official `Z_8_0311.bin` at any time to restore 100% stock `C 3.11`.

---

## Repository Map & Historical Archives

- **`global_conclusions/`**: Living global knowledge base (`Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md` `v1.4`, `Nikon_Z8_EXPEED7_AF_Logic_Reference.md` `v1.3`, `Nikon_Z8_AF_Adversarial_Review.md`, `Nikon_Z8_AF_Adversarial_Review_v12.md`, `figures/atlas_fig1..3.png`, `data/nikon_z8_af_disasm_proof.txt` (`10,311` instructions / `125` windows), `data/nikon_z8_af_re_digest.json`, `data/af311_cases.json` (`47` cases), `data/af311_gate.txt`, `scripts/verify_nikon_z8_af_architecture.py`, `scripts/replay_z8_af311.py`).
- **`firmware_telemetry/`**: `E7AT v5.3` (`04.35`) build guide, builder (`af_telemetry_v53_build.py`), standalone AArch64 emulation test suite (`test_v53_firmware_and_decode.py`), universal decoder (`af_telemetry_decode.py`), legacy `04.32 / 04.28 / 04.24` builders, `empirical_audit_gate.py`, and text-only `audit/` manifests.
- **`reports/` & `data/`**: Phase technical reports ([Study 2.2](reports/Z8_EXPEED7_BirdAF_Study2.2_Technical_Report.md), [Spatial PDAF RE](reports/Z8_EXPEED7_BirdAF_Study2.2_Track1_Spatial_PDAF_RE_Report.md), [Study 2.0](reports/Z8_EXPEED7_BirdAF_Study2_Technical_Report.md)) and open cleaned CSV datasets (`data/`).
- **`archive/`**: Complete historical README snapshots for full traceability:
  - [Study 2.2 Archived README (2026-12-16, 10,172 frames + `E7AT v5`)](archive/study_2.2_20261216/README.en_Study2.2_Archived.md)
  - [Study 2.0 Archived README (2026-12-13, 7,918 frames + `E7AT v4`)](archive/study_2.0_20261213/README.en_Study2.0_Archived.md)
  - [Study 1.0 Historical Snapshot (2026-12-12, with Retraction Notice)](archive/study_1.0_20261212/README.en_Study1.0_Archived.md)
