> [!NOTE]
> **Historical Version Archive (Study 2.2 / 2026-12-16 Snapshot, 10,172-Frame Baseline & `E7AT v5`)**
> This file preserves the Study 2.2 English README (companion reports at [`reports/Z8_EXPEED7_BirdAF_Study2.2_Technical_Report.md`](../../reports/Z8_EXPEED7_BirdAF_Study2.2_Technical_Report.md) and [`reports/Z8_EXPEED7_BirdAF_Study2.2_Track1_Spatial_PDAF_RE_Report.md`](../../reports/Z8_EXPEED7_BirdAF_Study2.2_Track1_Spatial_PDAF_RE_Report.md)).
> The active repository root ([`README.en.md`](../../README.en.md) / [`README.md`](../../README.md)) now serves as a streamlined project portal linking directly to the living core documents in [`global_conclusions/`](../../global_conclusions/) and the latest `04.35` (`E7AT v5.3`) 4-slot pure-spatial shadow telemetry build guide.

# Nikon Z8 / EXPEED 7 Bird AF Micro-Drift Research & Read-Only Telemetry Toolkit (Study 2.2)

[简体中文研究 2.2 首页（默认）](README_Study2.2_Archived.md) · **English Overview & Reproduction Guide** · [Study 2.2 Technical Report (ZH)](../../reports/Z8_EXPEED7_BirdAF_Study2.2_Technical_Report.md) · [Spatial Grid 3-Point Disassembly Report (ZH)](../../reports/Z8_EXPEED7_BirdAF_Study2.2_Track1_Spatial_PDAF_RE_Report.md)  
**Historical Archives (Full Traceability)**: [Study 2.0 Archived README (7,918-Frame Baseline)](../study_2.0_20261213/README.en_Study2.0_Archived.md) ([2.0 Report](../../reports/Z8_EXPEED7_BirdAF_Study2_Technical_Report.md)) · [Study 1.0 Historical Snapshot (with Retraction Notice)](../study_1.0_20261212/README.en_Study1.0_Archived.md)

## Overview

Bird photographers shooting with the Nikon Z8 and sibling EXPEED 7 bodies frequently observe two puzzling behaviors:
1. On stationary perched birds, the viewfinder subject-detection box stays locked on the bird's eye and shutter speed is high, yet intermittent frames in a 20 fps `AF-C` burst turn soft at 100% view while Nikon NX Studio marks every frame "In-Focus".
2. When shooting through thin foreground twigs, focus sometimes locks onto the bird's eye, yet at other times locks stubbornly onto the twig even while the yellow bird-eye or bird-head prompt box remains displayed over the blurred bird.

To observe EXPEED 7's dedicated still-photo autofocus engine (`mode == 3`) without altering a single control threshold, register, NZCV flag, or motor command, we built three generations of strictly read-only observation firmware on top of official Nikon Z8 firmware `C 3.11`:
- **`04.24` (`E7AT v3`, shutter-snapshot telemetry)**: Copies a 48-byte snapshot of the 1000 Hz hardware lens focus encoder (`hw_lens_enc`), phase-defocus summary, deadband state, and motor target into unused zero-padded `AFInfo2[12..59]` bytes.
- **`04.28` / `04.29` (`E7AT v4`, solver-cycle-coherent telemetry + isolated `Shadow-S2` evaluator)**: Captures the exact same AF-C solver tick's lens entry position (`H0`), raw `29x17` spatial PDAF target (`T_raw`), 64-frame temporally filtered target (`T_avg`), signed 32-bit deadband input (`q_scaled`), and zero-interference scalar `Shadow-S2` output.
- **`04.32` (`E7AT v5`, unpooled `2x` `Grid A` 4-cell probes + isolated `Shadow-S1` single-cell evaluator)**: Directly samples unpooled per-cell hardware phase defocus and 2-bit confidence tiers (`0..3`) across four key spatial cells (`C_eye` at geometric eye-box center, `C_win` at stock `MIN` winner `0xA037D9440`, `C_above`, `C_below`), logs internal IPU sub-box gates (`eye_lt_0xc0`, `eye_strip_overlap`, `dilate_gate_active`), and evaluates a read-only geometric eye-center target (`Shadow-S1`) in isolated boot-zeroed `.bss` (`0xA04B88000..0xA04B881FF`).

Across **10,172 formal controlled test captures** (plus 108 smoke-test frames; 10,280 `.NEF / .JPG` files decoded), **Study 2.2** resolves the exact firmware spatial operator behind upstream `T_raw` near-ward drift, refines our physical attribution into a three-layer nonlinear amplification loop, and maps the two-stage bistable trap of thin foreground occlusions. **Zero proprietary Nikon `.bin` or `.bi` firmware binaries are distributed.**

![Intro visual: Real wild-bird burst showing focus shifting away from the perched bird's eye between adjacent frames](../../assets/intro_wild_bird_drift_comparison.png)

![Study 2.2 Hero Figure: Viewfinder yellow bird-eye box vs camera's actual 2.74x internal Grid-A MIN phase footprint](../../assets/study2_2_fig1_eyebox_vs_actual_pdaf_footprint.png)

> **Study 2.2 Lead Mechanism Figure (`8256x5504` 1:1 sensor-pixel reconstruction)**: Viewfinder yellow bird-eye box vs the actual internal `Grid A` phase-correlation windows admitted into `0x40E0A2C0` `MIN(raw_defocus)` (nearest-wins). **Panel A** (`197/_DSC3115.NEF`): yellow box is `238 px` wide, yet the horizontal `Grid A` envelope spans `648 px` (`2.72x`) and its bottom edge grazes `16.5 px` into `Row 6`, where a left-overhanging silhouette/background-boundary window emits a `+37`-step near-side estimate overriding `C_eye` (`+3` steps). **Panel B** (`198/_DSC3809.NEF`): yellow box is `194 px` wide, yet the right `259 px` window overhangs **`+151 px` outside the yellow box** straight across the foreground black wire `[3-Point Verified Firmware Fact + Controlled Statistical Inference + Direct Observation]`.

---

## Five key takeaways for bird photographers

1. **Neither intrinsic lens front-focus nor a 5 to 7 Hz periodic motor oscillation `[Direct Observation + Controlled Statistical Inference]`**  
   Bidirectional manual-focus sweeps on a flat Siemens-star chart (`sup1`) place the optical peak of `AF-S NIKKOR 500mm f/5.6E PF ED VR + FTZ` at **`-710` to `-711` steps**, matching same-tripod `AF-S` relocks (**`-711.3` steps**, `< 2` steps error). Keep `AF Fine-Tune = 0`. Across all four datasets, **zero** stationary bird bursts show `5` to `7 Hz` periodicity exceeding matched `AR(1)` red noise (`0 / 47` in Study 2.0 `min p = 0.107`; `0 / 26` in Dataset IV `min p = 0.093`). Focus uses the eye plane as a far-side floor and drifts one-sidedly near-ward: **far-ward (`-`) moves improve eye sharpness `87.5%` to `98.6%` of the time**, whereas **near-ward (`+`) moves improve it only `0.0%` to `13.0%` of the time**.

2. **All four subject-detection area modes expand a `~216 px` eye box into a `2.74x` wider `Grid A` `MIN` envelope `[3-Point Verified Firmware Fact + Controlled Statistical Inference + Direct Observation]`**  
   Disassembling `0x40DFF928`'s two-level jump tables (`0xA029EA880 -> 0xA029EA8C8`) and testing five AF-area modes (`197NCZ_8`, `663` frames) prove a sharp binary split: only **`Single-Point`** (`0x40E02028`) reads a single cell from `3x1` median-smoothed `Grid B` without multi-cell `MIN`. Once a bird-eye box locks under **`Wide-L`, `Wide-C1` (upper body), `Wide-C2` (whole bird), or `Auto-Area`**, all four converge into `0x40E09058 -> 0x40E0A2C0`. Each unpooled `Grid A` window is `259.0 px` wide stepped every `129.5 px` (`50%` overlap), and any `> 0 px` overlap admits the entire cell. A median `216 px` yellow eye box therefore admits `518` to `648 px` horizontally (**median `2.74x` eye-box width**, matching **`512 / 513 = 99.8%`** hardware winning columns) and up to `583 px` vertically (`99.4%` winning-row match).

3. **A three-layer nonlinear amplification loop explains why drift can exceed true anatomical chest depth `[Direct Observation + Controlled Statistical Inference]`**  
   Projecting active `Grid A` cells onto same-tripod bidirectional MF sweeps (`M0`) shows that neither `#0xC0` small-eye drop (`0 / 513`) nor `w4 = 1` row dilation (`0 / 513`) triggered, and `76.4%` (`42 / 55`) of `>+30`-step spikes occurred on the **same or upper row** relative to the eye (`100%` on left/center silhouette columns, `0 / 55` on the right solid-feather column). Near-ward drift arises from three compounding layers:
   - **Layer 1 (Peripheral silhouette/background phase outliers + `MIN` extreme-value rectifier)**: Windows overhanging `+130` to `+259 px` across the bird's beak/forehead contour against the flat background suffer a `10x` drop in contrast (`PeakDoG` `0.1..15.0` vs `98.7..136.2` on the eye) and include secondary `status = 1` cells (median `+47.0` steps). Unweighted `MIN(raw_defocus)` rectifies single near-side correlation outliers into the winning target even where optical sharpness peaks within `+1` to `+2` steps of the eye.
   - **Layer 2 (State-dependent defocus variance amplification)**: Near eye focus (`|H0 - H_eye| <= 15` steps, `n = 340`), `C_eye` exceeds `+15` steps on **`0 / 340` (`0.0%`)** frames (`std = 5.53` steps; homogeneous Gaussian `K = 12` `MAX` gives `P95 = +12.3` steps and `P(>+30) = 3.3e-8`). Once Layer 1 drags the lens into defocus (`H0 > +15` steps, `n = 173`), optical contrast drops and phase estimation variance balloons, driving stock `T_raw` `P95` to **`+57.8` steps (`+106` max)**.
   - **Layer 3 (Genuine 3D near slope and foreground twigs)**: Fixed lower cell `C_below` (free of `MIN` bias) rises from median `+3.0` steps on the cheek (`dy ~ +139 px`) to `+12.0` steps on the upper-chest slope (`dy ~ +380 px`), while head/body fallbacks (`+28` to `+48` steps) and nearby twigs add real 3D pull.

4. **Thin foreground twigs create a two-stage bistable trap (`I2A`, 631 frames) `[Direct Observation + 3-Point Verified Firmware Fact]`**  
   With a `55 px` near-vertical black wire `+820` steps in front of the bird (`H_wire ~ +245` vs `H_bird ~ -575`):
   - **Stage 1 (Software `MIN / #0x15DFF` hijack)**: Starting near the bird or mid-defocus with the wire touching the eye (`Q22`, `Q24`), center cell `C_eye` genuinely sees the bird (`-489` to `-276` steps), yet multi-cell `MIN` picks the wire neighbor (`+205` to `+235` steps) and drives the lens onto the wire within `0.25 s`.
   - **Stage 2 (Optical `14x` gradient capture + 2D CNN decoupling)**: Once on `+245` steps, the wire's horizontal gradient surges **`14x`** (`SobelX` `175 -> 2,421..2,773`) while the defocused bird melts into a featureless blob (`DoG` `2.6..3.4`). Every phase cell crossing the wire is optically dominated by the wire, while the 2D subject CNN still draws an eye/head box on the blurred bird color silhouette.

5. **Read-only `Shadow-S1` verification & practical field technique today `[Direct Observation + Controlled Statistical Inference]`**  
   - **`Shadow-S1` in-camera shadow results**: Reading only geometric center cell `C_eye` lifts open-loop `±15`-step accuracy across all `513` subject-box frames from **`68.0%` to `96.5%`** (`99.1%` near focus; `97.1%` restorative pull when passively defocused), while maintaining `r = 0.9977` to `0.9996` at `lag = 0` and **zero velocity-dependent lag reversal** up to **`3,200 steps/s`** (`474` dynamic frames).
   - **Field technique today**: Keep `AF Fine-Tune = 0`; bind `Fn1 / Fn2 / L-Fn` to **Hold `Single-Point`** placed on the upper eye/head for close perched portraits (the only stock path bypassing `2.74x` `Grid A` `MIN`); and when shooting through twigs, **pre-twist the focus ring to the bird's distance side** before pressing `AF-ON` to stay out of Stage 2's twig optical basin.

---

## Transparent Scientific Self-Correction Ledger (`1.0 -> 2.0 -> 2.2`)

All historical versions remain archived in [`archive/`](../) for full auditability:
- **Five Study 1.0 claims formally retracted in Study 2.0** (archived at [`archive/study_1.0_20261212/`](../study_1.0_20261212/README.en_Study1.0_Archived.md)): (1) `1 step = 5.14 µm / 18.9-step DoF` coarse distance-bin calibration (`637.8`-step residual, `G3 FAIL`); (2) `±2.9-step narrow deadband` (`#0x0F00` verified `100%` as `±3`-step hold / `>= 4`-step drive); (3) `zero temporal filtering` (`64`-frame ring + smoother shaves `27.6%–40.8%` jitter with `0.0` median bias); (4) `35 ms delay / 5–7 Hz limit cycle` (`0` bursts beat `AR(1)` red noise `G5`, symmetric bell curve was an unsigned `|H - opt|` artifact `G4`); (5) symmetric deadband/gain damping patch (`G6` proves symmetric damping blocks `94%–98%` beneficial far-ward eye recoveries).
- **Two Study 2.2 refinements on Study 2.0 & early Phase 4** (Study 2.0 archived at [`archive/study_2.0_20261213/`](../study_2.0_20261213/README.en_Study2.0_Archived.md)): (1) full disassembly of `0x40E09058` proved `0xA037D9440` is the actual winning cell `(actual_win_col, actual_win_row)` while `0xA037D9454` is the area seed cell (showing `P07-P09` won at `(14,8)` on `0 / 61 = 0.0%` frames); (2) local `M0` optical projection refined tight eye-box (`~216–238 px`) attribution from a single-cause "protruding chest pull" into the three-layer nonlinear mechanism above (`reports/Z8_EXPEED7_BirdAF_Study2.2_Technical_Report.md §3.4`).

> [!IMPORTANT]
> **Evidence Tiers & Safety Gate**  
> Claims are tagged `[Direct Observation]`, `[3-Point Verified Firmware Fact]`, `[Controlled Statistical Inference]`, or `[Uncalibrated Hypothesis / Pending Test]`. All displacements are reported in native `hw_lens_enc` **steps** (`+` nearer, `-` farther) with zero uncalibrated `µm / mm / cm / Hz / % keeper` conversions and **zero closed-loop motor control patches**.

---

## Datasets (10,172 formal captures) and Study 2.2 Figures

| Dataset & Path | Firmware | Formal Captures | Scope |
| :--- | :---: | :---: | :--- |
| **Dataset I**: [`data/4.24_official/`](../../data/4.24_official/) | `04.24` (`E7AT v3`) | **`1,651`** (`34` bursts) | Broad mode matrix (`500PF+FTZ` & `50/2 Z`), flat chart vs clean/occluded 3D bird |
| **Dataset II**: [`data/phase2_optical_truth_and_isolation/`](../../data/phase2_optical_truth_and_isolation/) | `04.24` (`E7AT v3`) | **`4,773`** (`sup1` 3,718 MF + `sup234` 1,040) | Bidirectional MF optical truth, `221` 14-bit linear RAW checks, spatial aperture isolation |
| **Dataset III**: [`data/phase3_e7at_v4_pipeline_and_ab/`](../../data/phase3_e7at_v4_pipeline_and_ab/) | `04.28 / 04.29` (`E7AT v4`) | **`1,494` measured** (`1,236` cleaned, `24` bursts) | `T_raw -> T_avg -> H` decomposition, `#0x0F00` deadband proof, `Shadow-S2`, `PCNNP744_V3` A/B |
| **Dataset IV (New in 2.2)**: [`data/phase4_e7at_v5_spatial_and_occlusion/`](../../data/phase4_e7at_v5_spatial_and_occlusion/) | `04.32` (`E7AT v5`) | **`2,254` measured** (`2,053` cleaned, `30` bursts `Q01-Q30`) | `M0` 2D depth map, `95.74%` unpooled `Grid A` calibration, `I1` 5-area & `Shadow-S1`, `I2A` black-wire bistability (`631` frames), `I2B` `3,200 steps/s` dynamic tracking (`474` frames) |

- **Figure 2 (`M0` 3D Topography & `95.74%` Unpooled `Grid A` Calibration)**: [`assets/study2_2_fig2_m0_3d_topography_and_grid_a_calibration.png`](../../assets/study2_2_fig2_m0_3d_topography_and_grid_a_calibration.png)
- **Figure 3 (`I1` Five-Area Convergence, Gate Falsification & `Shadow-S1` Counterfactuals)**: [`assets/study2_2_fig3_i1_5area_isolation_and_shadow_s1_counterfactual.png`](../../assets/study2_2_fig3_i1_5area_isolation_and_shadow_s1_counterfactual.png)
- **Figure 4 (`I2A` Foreground Black-Wire Two-Stage Bistable Hysteresis & 1:1 Crops)**: [`assets/study2_2_fig4_i2a_black_wire_bistable_hysteresis_and_crops.png`](../../assets/study2_2_fig4_i2a_black_wire_bistable_hysteresis_and_crops.png)
- **Figure 5 (`I2B` `3,200 steps/s` Longitudinal Motion Tracking & Dim-Light Fallback)**: [`assets/study2_2_fig5_i2b_dynamic_motion_tracking_zero_lag.png`](../../assets/study2_2_fig5_i2b_dynamic_motion_tracking_zero_lag.png)

---

## Reproduction, Audit Gates, and Deterministic `Z_8_0432.bin` Build

### 1. Decode `.NEF` / `.JPG` telemetry (`E7AT v1` through `v5` + `ShotInfo` AF-area disambiguation)

```bash
python firmware_telemetry/af_telemetry_decode.py /path/to/DCIM/197NCZ_8 \
  --csv my_v5_frames.csv \
  --summary my_v5_bursts.csv
```

### 2. Reproduce Study 2.2 & Study 2.0 statistics and run `G1-G6` audit gates

```bash
python firmware_telemetry/reproduce_study2_2_statistics.py
python firmware_telemetry/reproduce_study2_statistics.py

python firmware_telemetry/empirical_audit_gate.py
python firmware_telemetry/empirical_audit_gate.py \
  --telemetry-csv data/phase2_optical_truth_and_isolation/phase2_sup234_fine_noise_clean.csv \
  --measured-csv data/phase2_optical_truth_and_isolation/phase2_sup234_fine_noise_clean.csv \
  --target-scale-steps 80
python firmware_telemetry/empirical_audit_gate.py \
  --telemetry-csv data/phase3_e7at_v4_pipeline_and_ab/phase3_v4_static_audit_view.csv \
  --measured-csv data/phase3_e7at_v4_pipeline_and_ab/phase3_v4_static_audit_view.csv \
  --target-scale-steps 80
python firmware_telemetry/empirical_audit_gate.py \
  --telemetry-csv data/phase4_e7at_v5_spatial_and_occlusion/phase4_v5_gate_telemetry_view.csv \
  --measured-csv data/phase4_e7at_v5_spatial_and_occlusion/phase4_v5_gate_i1_measured_view.csv \
  --target-scale-steps 88
```

### 3. Deterministically build `Z_8_0432.bin` (`E7AT v5`) from official `Z_8_0311.bin`

Obtain official **Nikon Z8 firmware `C 3.11` (`Z_8_0311.bin`)** (`99,051,117` bytes, SHA-256 `d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96`) and [`NikonFirmwarePatch-v0.5.1-toolkit.zip`](https://github.com/XinmiaoZhao/NikonFirmwarePatch/releases/tag/v0.5.1):

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
python -m pip install -r firmware_telemetry/requirements.txt

# Optional: verify 100 3-point spatial grid instruction assertions against Z_8_0311.bin
python firmware_telemetry/spatial_grid_v5_3point_audit.py --firmware /path/to/Z_8_0311.bin

# Study 2.2 baseline: unpooled Grid A 4-cell probes + Shadow-S1 read-only telemetry (Z_8_0432.bin)
python firmware_telemetry/af_telemetry_v5_build.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1 \
  --mode stock \
  --version 04.32 \
  --tag t5 \
  --output build/0432
```

Expected SHA-256 digests ([`firmware_telemetry/audit/SHA256SUMS.txt`](../../firmware_telemetry/audit/SHA256SUMS.txt)):

```text
b4a8134fd480c8c379c84e51f37b1a2d5dfd35bb574361f7dcd39a6bcbcd8129  Z_8_0424.bin
cb6cc3c7ee32fd8bb5d887eb66694f22c57b4b10a62cac52c64a4665e8ec7c6d  Z_8_0428.bin
9db3730105cedf288a8664164279ebf8ca72a2f76f61bd7c1d44482e7d0174b8  Z_8_0429.bin
cec111727fea9da165922c6bc15ab55bb0abba83a72af66f877d636e9c89127c  Z_8_0432.bin
```

> **Disclaimer & Rollback**: Provided under GPL-3.0 with **NO WARRANTY**; flashing unofficial firmware is entirely at your own risk. Reset any custom photo crop area back to **`FX (36x24)`** before flashing, and flash official `Z_8_0311.bin` at any time to restore 100% stock `C 3.11`.
