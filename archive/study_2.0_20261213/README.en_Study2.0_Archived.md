> [!NOTE]
> **Historical Version Archive (Study 2.0 / 2026-12-13 Snapshot — 7,918-Frame Baseline & `E7AT v4`)**
> This file preserves the Study 2.0 README (commit `3dfecdf`; companion report at [`reports/Z8_EXPEED7_BirdAF_Study2_Technical_Report.md`](../../reports/Z8_EXPEED7_BirdAF_Study2_Technical_Report.md)). All empirical measurements and three-stage `T_raw -> T_avg -> H` decompositions remain valid; **[Study 2.2 (`README.en.md`)](../../README.en.md)** extends the dataset to `10,172` formal captures with `04.32` (`E7AT v5` unpooled `Grid A` telemetry + `Shadow-S1`), resolving two open items from Study 2.0: (1) clarifying that `0xA037D9440` is the actual winning cell while `0xA037D9454` is the area seed cell, and (2) proving the `2.74x` implicit `Grid A` `MIN` envelope and decomposing near-ward drift into peripheral silhouette/background-boundary phase outliers, state-dependent defocus variance amplification, and 3D anatomical slope / foreground twig capture.

# Nikon Z8 / EXPEED 7 Bird AF Micro-Drift Research & Read-Only Telemetry Toolkit (Study 2.0)

[简体中文研究 2.0 首页（默认）](README_Study2.0_Archived.md) · **English Overview & Reproduction Guide** · [Full Chinese Technical Report](../../reports/Z8_EXPEED7_BirdAF_Study2_Technical_Report.md)

## Overview

Bird photographers shooting with the Nikon Z8 and sibling EXPEED 7 bodies often encounter an elusive issue on perched birds: the bird sits still, shutter speed is high, and the green autofocus box stays locked on the bird's eye, yet several frames in a 20 fps `AF-C` burst turn noticeably soft at 100% view while Nikon NX Studio marks every single shot "In-Focus".

To observe what happens inside EXPEED 7's dedicated still-photo autofocus engine (`mode == 3`) without altering a single control threshold, register, flag, or motor command, we built two generations of strictly read-only observation firmware on top of official Nikon Z8 firmware `C 3.11`:
- **`04.24` (`E7AT v3`, shutter-snapshot telemetry)**: Copies a 48-byte snapshot of the 1000 Hz hardware lens focus encoder (`hw_lens_enc`), phase-defocus summary, deadband state, and motor command target into unused zero-padded `AFInfo2[12..59]` bytes on every `.NEF` and `.JPG`.
- **`04.28` / `04.29` (`E7AT v4`, solver-cycle-coherent telemetry + isolated `Shadow-S2` evaluator)**: Adds five read-only solver taps writing exclusively into an unreferenced boot-zeroed `.bss` window (`0xA04B88000..0xA04B880FF`) with atomic ping-pong commit, capturing the exact same AF-C solver tick's lens entry position (`H0`), raw `29x17` spatial PDAF target (`T_raw`), 64-frame temporally filtered target (`T_avg`), signed 32-bit deadband input (`q_scaled`), grid coordinates `(box_col, box_row)` vs `(win_col, win_row)`, motor deduplication hits, and zero-interference `Shadow-S2` counterfactual output.

Across **7,918 formal controlled test captures** (plus 50 hardware smoke-test frames; 7,968 `.NEF / .JPG` files decoded), anchored by same-tripod bidirectional manual-focus (MF) optical ground-truth sweeps, 14-bit linear Bayer RAW green-channel cross-checks, two-stage subpixel VR registration, and three-point ARM64 firmware disassembly, **Study 2.0** overturns our retracted Study 1.0 "5 to 7 Hz servo limit-cycle" diagnosis and establishes the true physical and firmware mechanism. **No proprietary Nikon `.bin` or `.bi` firmware binaries are included or distributed.**

![Intro visual: Real wild-bird burst showing focus shifting away from the perched bird's eye between adjacent frames](../../assets/intro_wild_bird_drift_comparison.png)

> **Intro Visual**: Two adjacent frames from the same burst of a stationary perched bird. Frame A (left) resolves fine eye-ring feathers while the rear-right trunk blurs out; moments later in Frame B (right), the bird has not moved, yet the focal plane has shifted away from the eye, ruling out motion blur or camera shake `[Direct Observation]`.

---

## Quick takeaways for bird photographers

1. **Neither intrinsic lens front-focus nor a 5 to 7 Hz motor oscillation `[Direct Observation + Controlled Statistical Inference]`**  
   On a flat radial Siemens-star chart (`sup1`), bidirectional manual-focus sweeps place the true optical peak of `AF-S NIKKOR 500mm f/5.6E PF ED VR + FTZ` at **`-710` to `-711` encoder steps** (14-bit linear RAW centroid `-711.0` steps). Three independent `AF-S` locks on the same tripod averaged **`-711.3` steps** (`< 2` steps error), and `AF-C` single-point held steady within `1` to `5` steps peak-to-peak. Do **not** dial negative AF Fine-Tune in camera menus. Furthermore, across **47** Nyquist-eligible stationary bird bursts tested with true-timestamp Lomb-Scargle periodograms against matched `AR(1)` red-noise surrogates, **`0 / 47` bursts** showed significant `5` to `7 Hz` periodicity (`min p = 0.107`).
2. **Three-dimensional bird anatomy creates a one-sided near-ward pull `[Direct Observation + Controlled Statistical Inference]`**  
   On a three-quarter-profile perched bird specimen at close range, bidirectional MF sweeps on two independent tripod stations (`sup1` 963 frames and `193NCZ_8` 293 frames) show that protruding chest plumage and high-contrast barred wing shoulders sit **`+23` to `+50` steps closer to the camera** than the tight eye core (`FWHM` roughly `62` to `88` steps, half-width `31` to `44` steps). Continuous `AF-C` does not oscillate symmetrically around the eye: it uses the eye focal plane as a far-side floor and drifts or jumps one-sidedly toward the nearer chest and wing planes. Across all three datasets (`|ΔH| >= 4` steps), **far-ward (`-`) moves improve eye sharpness `87.5%` to `97.1%` of the time**, whereas **near-ward (`+`) moves improve eye sharpness only `0.0%` to `13.0%` of the time**.
3. **Cycle-coherent telemetry isolates the bias to the upstream spatial PDAF layer (`T_raw`) `[3-Point Verified Firmware Fact + Controlled Statistical Inference]`**  
   Decomposing total focus error relative to the same-tripod MF eye peak (`H_eye = -10812.0` steps) into $(H - H_{\text{eye}}) = (T_{\text{raw}} - H_{\text{eye}}) + (T_{\text{avg}} - T_{\text{raw}}) + (H - T_{\text{avg}})$ shows that under `Wide-L + Birds` and `Wide-C1 + Birds` (despite a `100%` locked `216` to `238 px` viewfinder eye box), **the upstream spatial target `T_raw` is already biased near-ward by a median of `+18.0` and `+21.0` steps** (spiking up to `+69` steps) *before* entering the temporal ring. The **64-frame temporal filter (`T_avg - T_raw`) adds `0.0` steps of median bias** while actively shaving `27.6%` to `40.8%` off frame-to-frame target jitter, and **the static deadband plus USM motor (`H - T_avg`) adds `0.0` steps of median bias** (`840 / 840` active frames confirm `#0x0F00 = 3840` holds within `±3` steps and drives at `>= 4` steps). Switching to **`Single-Point` placed directly on the bird's eye** on the exact same framing drops `T_raw` to `+1.0` to `+5.0` steps (with lens position `H` holding `p2p = 4` steps and `T_raw` spanning `6` to `9` steps) and restores eye-core sharpness to **`101.1%` to `102.4%`** of the MF optical peak `[Direct Observation]`. This strongly points to the `29x17` spatial PDAF selection and neighbor-aggregation engine (`0x40DFF928 -> 0x40E15E58`) integrating phase contrast over an aperture wider than the displayed `~230 px` eye box `[Uncalibrated Hypothesis / Pending Test: internal multi-cell weight tables inside 0x40DFF928 remain to be disassembled line by line]`.
4. **Actionable field technique today, and why model-only swaps or scalar deadband patches fall short `[Direct Observation + Controlled Statistical Inference]`**  
   - **In the field**: Keep `AF Fine-Tune = 0`. Assign `Fn1`, `Fn2`, or lens `L-Fn` to **Hold for `Single-Point` AF**: when shooting close-range static perched birds where depth of field is razor-thin, hold the button and place the single box on the upper half of the eye/head away from the protruding chest, releasing instantly to return to `Wide-C1 / Wide-L + Birds` if the bird takes off. Alternatively, pair `a6 = AF-ON Only` with a **"tap `AF-ON` -> release for a short 10 to 15 frame burst -> re-tap"** cadence (and watch for `80` to `330 px` VR recentering drift dragging small AF boxes onto the chest on a tripod).  
   - **Firmware findings**: Same-tripod A/B testing between stock Nikon subject models (`04.28`) and the optimized 7-model EXPEED 7 bundle (`04.29`, governed by `PCNNP744_V3.BIN` in `Birds` mode) showed `100.0%` eye-box lock on both and **no significant change in eye sharpness** (`Wide-C1` Mann-Whitney `p = 0.6765`). Meanwhile, our zero-risk hardware shadow rule `Shadow-S2` (holding only the first isolated static `db=1` near-step) blocked `0 / 93` (`0.0%`) far-ward occlusion recoveries, yet could not remove persistent per-tick `T_raw` bias (shadow median remained `+16.0` and `+21.0` steps) while causing `9.6%` single-tick holds during `db=1` transitions in continuous approaching tracking (`P12`, where `27.9%` of approaching frames still pass through `db=1`). `Shadow-S2` is therefore formally rejected for closed-loop patching in favor of upstream spatial-aperture shadow exploration (`Shadow-S1`) `[Uncalibrated Hypothesis / Pending Test]`.

> [!NOTE]
> **Scientific Self-Correction: Five Study 1.0 Claims Formally Retracted in Study 2.0**  
> Using 6,267 new captures and our automated statistical audit gate (`firmware_telemetry/empirical_audit_gate.py`), Study 2.0 formally retracts five erroneous claims from the earlier 1,651-frame Study 1.0 release:
> 1. **Retracted: `1 step = 5.14 µm`, `18.9-step sharp DoF`, and centimeter sweep tables**. Nikon's coarse EXIF distance buckets span up to **`2,132` encoder steps inside a single bin**, and thin-lens regression leaves a **`637.8`-step max residual** (`33.8x` the `18.9`-step target scale, failing Gate `G3` despite `R = 0.9858`). Study 2.0 reports all displacements strictly in native encoder steps anchored to same-tripod bidirectional MF optical sweeps.
> 2. **Retracted: `±2.9-step overly narrow static deadband`**. Hardware capture of `q_scaled` across `840 / 840` active frames proves `#0x0F00` (`3840`), selected via `u16[P30+2]`, holds `100%` at `<= 3` steps and drives `100%` at `>= 4` steps.
> 3. **Retracted: `Zero temporal filtering + 1.0x unfiltered unit gain`**. Upstream function `0x40E121A8` maintains a 64-frame history shift ring and multi-stage temporal smoother (`T_avg`) that reduces frame-to-frame target jitter by `27.6%` to `40.8%` with `0.0` median bias.
> 4. **Retracted: `35 ms loop delay exciting a 5 to 7 Hz servo limit cycle`**. `drive_age_ms` stays `33` to `35 ms` even during 28-frame zero-motion flat-chart deadlocks (it measures evaluation cadence age, not mechanical lag), `0 / 47` static bird bursts beat an `AR(1)` red-noise null (`G5`), and the old symmetric bell curve was an artifact of taking unsigned `|H - opt|` against an in-sample maximum (`G4`).
> 5. **Retracted: `Widen deadband to 0x2400 + 0.375x gain damping` patch proposal**. Because focus is pulled one-sidedly near-ward, symmetric deadband widening or gain reduction blocks `94%` to `97%` beneficial far-ward eye-recovery moves (`G6`) and degrades `db=1` approaching transitions.

> [!IMPORTANT]
> **Four-Tier Evidence Tags & Unit Convention**  
> Every claim in this repository carries one of four explicit evidence boundaries:
> - **`[Direct Observation]`**: Raw encoder integers, firmware instruction literals, or registered sharpness readings read directly from captures/binaries by reproducible scripts;
> - **`[3-Point Verified Firmware Fact]`**: Software data/control flow verified across upstream writer, local gate, and downstream consumer in Z8 `C 3.11` (`eg2070_0311b0.bi`), with any untraced branch explicitly marked `untraced`;
> - **`[Controlled Statistical Inference]`**: Findings anchored to same-tripod MF optical ground truth or odd/even out-of-sample splits after background shot-noise subtraction and two-stage subpixel VR registration;
> - **`[Uncalibrated Hypothesis / Pending Test]`**: Candidate sub-mechanisms or future shadow rules awaiting direct verification.  
>
> All focus positions are reported in native `hw_lens_enc` **steps** (**`+` = nearer to camera, `-` = farther from camera**), without conversion into `µm / mm / cm` or uncalibrated "absolute `%` keeper yield".

---

## 1. Datasets (7,918 formal captures) and noise/VR measurement controls

![Indoor controlled AF test bench scenes](../../assets/fig1_test_targets_setup.png)

| Dataset & Repo Path | Firmware | Captures | Core Experimental Scope |
| :--- | :---: | :---: | :--- |
| **Dataset I: Broad Mode Matrix**<br/>[`../../data/4.24_official/`](../../data/4.24_official/) | `04.24`<br/>(`E7AT v3`) | **`1,651`**<br/>(`1,608` steady / `34` bursts) | `500PF+FTZ` (30 bursts) & `Viltrox 50/2 Z` (4 bursts); flat chart, clean 3D bird, foreground-occluded bird; `AF-S`, `Single`, `Wide-C1`, `Wide-L`, `3D`, `a1/a3/VR`, `10/20/60 fps` |
| **Dataset II: MF Optical Truth & Spatial Isolation**<br/>[`../../data/phase2_optical_truth_and_isolation/`](../../data/phase2_optical_truth_and_isolation/) | `04.24`<br/>(`E7AT v3`) | **`4,773`**<br/>(`sup0` 15 + `sup1` **3,718** MF sweeps + `sup234` **1,040** / `23` bursts) | Same-tripod bidirectional MF sweeps on flat Siemens star + `AF-S/AF-C` relocks; bidirectional MF sweeps across 3D bird anatomy; 3D bird vs tilted 2D iPad; `Single / Wide-C1 / Wide-L` x `Birds` On/Off; `AF-ON` release freeze |
| **Dataset III: Pipeline Decomposition, Dynamic & CNN A/B**<br/>[`../../data/phase3_e7at_v4_pipeline_and_ab/`](../../data/phase3_e7at_v4_pipeline_and_ab/) | `04.28` (stock) &<br/>`04.29` (`PCNNP744_V3`)<br/>(`E7AT v4`) | **`1,494` measured**<br/>(**`1,236` cleaned** / `24` bursts `P01-P24`) | `G0` same-tripod MF sweep (`293` frames); `GA` static `Wide-L / Wide-C1 / Single-Point` on eye; `GB1` longitudinal approach/recede/oscillation; `GB2` repeated foreground sweep occlusion; `GC` untouched-tripod `04.28 vs 04.29` bird CNN A/B |

**Four measurement quality gates `[Direct Observation + Controlled Statistical Inference]`**:
1. **Two-stage coarse-to-fine subpixel VR registration**: Compensates `81.7 px` median (`330.4 px` max) within-burst VR optical drift (`0.993` to `0.999` per-burst median correlation). Across `133` frozen frames (`AF-ON` released, `db=7, ΔH=0`), eye sharpness `CV` is just **`4.03%`** with zero motion-blur correlation (`r = +0.052`).
2. **Per-frame flat-background noise subtraction (`DoG_net`)**: Subtracts per-frame high-ISO shot noise (`ISO 1000-2500`) measured on a quiet `160x160 px` background patch, driving residual noise at `>= 300` steps defocus to **`0.00%` (`0.0000`)**.
3. **221-frame 14-bit linear Bayer RAW green-channel verification**: Matches embedded full-size preview `DoG_net` at `r = 0.9945` (flat chart), `0.9943` (wing), and `0.9733` to `0.9800` (eye core), agreeing on the bird-eye optical peak within **`1` step** (`+1124` vs `+1125` steps).
4. **Cross-stream temporal alignment (`G2`)**: **`44 / 45`** moving bursts (all `44` `20 fps` `.NEF` bursts across Datasets I, II, and III) peak at **`lag = 0`**, with only `60 fps` `.JPG` burst `B27` exhibiting a `-3` frame (`~50 ms`) encoding pipeline offset.

---

## 2. Five-figure visual summary of Study 2.0

### Figure 1: Flat-target zero bias, 3D anatomical depth offset, directional asymmetry, and red-noise spectrum
![Figure 1: Physical ground truth of perched-bird AF-C micro-drift](../../assets/study2_fig1_phenomenon_and_3d_optical_truth.png)

- **Panel A**: Flat Siemens-star MF sweep peak (`-710` to `-711` steps) vs same-tripod `AF-S` (`-711.3` steps) and `AF-C` single-point (`-727` to `-728` steps, `p2p = 1..5` steps) rules out intrinsic lens/FTZ front-focus `[Direct Observation + Controlled Statistical Inference]`.
- **Panel B**: Bidirectional MF sweeps on the 3D bird specimen prove protruding chest feathers and barred wing shoulders peak **`+23` to `+50` steps nearer** than the eye core (`sup1`: eye `+1124` vs breast `+1163.6` and wing `+1172`; `193NCZ_8`: eye `-10812` vs chest `-10784`). Across `24x24` local tiles (`1536x1536 px`), `0 / 230` (`0.0%`) tiles inside the `224x224 px` eye box sharpen when focus moves near-ward.
- **Panel C & D**: Far-ward (`-`) moves improve eye sharpness `87.5%` to `97.1%` of the time while near-ward (`+`) moves improve it only `0.0%` to `13.0%` of the time (`G6`), and `0 / 47` bursts exceed `AR(1)` red noise in `5` to `7 Hz` (`G5`, `min p = 0.107`).

### Figure 2: Three-stage internal EXPEED 7 pipeline decomposition (`E7AT v4`)
![Figure 2: E7AT v4 three-stage causal decomposition](../../assets/study2_fig2_e7at_v4_pipeline_causal_decomposition.png)

- **Panels A, C & D**: On untouched tripod `193NCZ_8 + 194NCZ_8` (`H_eye = -10812.0` steps), `Wide-L + Birds` (`A1`) and `Wide-C1 + Birds` (`A2`) enter the pipeline with **`T_raw - H_eye` already at `[+11.0, +18.0, +32.0]` and `[+10.0, +21.0, +51.0]` steps** (`[P05, P50, P95]`), whereas `T_avg - T_raw` has **`0.0` median bias** (actively damping `A2` `P95` spikes from `+51` down to `+37` steps) and `H - T_avg` has **`0.0` median bias** `[Direct Observation + 3-Point Verified Firmware Fact]`.
- **Panel B**: Across **`840 / 840` (`100.0%`)** active `AF-C` cycles, `1` encoder step equals `~1,000` `q_scaled` units (`[1000.0 .. 1025.7]`), proving `#0x0F00` (`3840`) holds `db=0` at `<= 3` steps and triggers `db=1` at `>= 4` steps.

### Figure 3: Spatial aperture isolation spectrum and same-tripod 1:1 `.NEF` crops
![Figure 3: Spatial aperture spectrum and 1:1 RAW pixel evidence](../../assets/study2_fig3_spatial_isolation_and_real_crops.png)

- On identical central framing (`P07-P11`, where anchor cell `win = (14, 8)` for `P07, P09, P10, P11`), switching from `Wide-C1 + Birds` (`T_raw` median `+21` steps; `P08` frame 21 `_DSC0607.NEF` jumping to `+40` steps where eye softens to `110.2` and chest sharpens to `103.3`, **Panel D**) to **`Single-Point` on the eye** (`P10` `Birds`: `T_raw` `+5.0` steps, `101.1%` of MF eye peak; `P11` `Off`: `T_raw` `+1.0` step, lens position `H` `p2p = 4` steps, **`102.4%` of MF eye peak**, **Panel B**) eliminates the upstream spatial pull `[Direct Observation + Controlled Statistical Inference]`.

### Figure 4: Longitudinal dynamic tracking, foreground occlusion recovery, and `Shadow-S2` evaluation
![Figure 4: Dynamic tracking, occlusion recovery, and Shadow-S2 hardware shadow audit](../../assets/study2_fig4_dynamic_tracking_and_occlusion_safety.png)

- Longitudinal tracking (`P12-P15`, up to `±1,270 steps/s`) transitions into `db=2` (`VEL_PRED_LEAD`) and `db=3..5` (`TRACK_FOLLOW`), **yet `29 / 104` frames (`27.9%`) of continuous approaching burst `P12` still pass through `db=1` with a `216x216 px` tight eye box** `[Direct Observation]`.
- Foreground occlusion sweeps (`P16-P19`, `13` episodes) recover in **`40` to `150 ms`** after brief `1-4` frame sweeps (`10/13`) and **`340` to `760 ms`** after deep `+814..+945` step hijacks (`3/13`). `Shadow-S2` blocked **`0 / 93` (`0.0%`)** far-ward recoveries, but left static median bias at `+16.0` / `+21.0` steps and held `9.6%` of `P12` approaching frames, leading to its formal rejection for closed-loop motor use.

### Figure 5: Same-tripod stock bird CNN (`04.28`) vs `PCNNP744_V3` (`04.29`) A/B test
![Figure 5: Stock bird CNN vs optimized PCNNP744_V3 same-tripod A/B test](../../assets/study2_fig5_cnn_model_ab_0428_vs_0429.png)

- On untouched tripod `196NCZ_8` (`261` frames), both models achieved `100.0%` tight eye-box lock; under `Wide-C1 + Birds`, eye-core sharpness `[P10, P50, P90]` was `[83.8, 101.1, 110.0]` (`04.28`) vs `[83.9, 99.2, 110.4]` (`04.29`, **Mann-Whitney `p = 0.6765`**), confirming that once the eye box is locked, the bottleneck sits downstream of IPU CNN weights at the `0x40DFF928` spatial PDAF aggregation interface `[Direct Observation + Controlled Statistical Inference]`.

*(Note on menu settings `a1`, `a3`, and `VR` across Dataset I: because AF-area modes and framing varied across historical groups, we strictly report that none eliminated wide-area near-ward bias and leave fine relative menu rankings undetermined. Likewise, we do not divide raw encoder steps across heterogeneous `500mm` FTZ and `50mm` Z-mount lenses.)*

---

## 3. Limitations and safety disclaimer

1. **Controlled indoor bench vs live outdoor ecology**: All 7,918 formal captures were recorded indoors to enable exact subpixel registration and bidirectional MF ground-truth anchoring. Live woodland birds, atmospheric shimmer at 20 to 50 m, wind-blown twigs, and native Nikon Z super-telephoto lenses (`Z 600mm f/6.3 VR S`, `Z 180-600mm`, `Z 400mm f/4.5`) merit follow-up `04.28` field telemetry.
2. **Zero proprietary binaries & experimental hardware risk**:
   - **No firmware redistribution**: This repository distributes **zero Nikon firmware images (`.bin` / `.bi`) or CNN weight binaries** and is unaffiliated with Nikon Corporation.
   - **Use at your own risk**: Although `04.24` (`E7AT v3`) and `04.28` (`E7AT v4`) are strictly read-only with respect to autofocus control and verified via Capstone round-trip disassembly and exact byte-diff isolation, flashing any unofficial firmware carries inherent risks of data loss, voided warranty, or permanent hardware damage. Provided under GPL-3.0 with **NO WARRANTY** (see [`LICENSE`](../../LICENSE)).

---

## 4. Decoding captures, running audit gates, and reproducing `04.28` / `04.29` / `04.24` locally

### Decode `.NEF` / `.JPG` telemetry (`E7AT v1` through `v4`, Python 3.10+ stdlib only)

```bash
# Decode 48-byte telemetry (including E7AT v4 H0, T_raw, T_avg, q_scaled, 29x17 grid, Shadow-S2)
python firmware_telemetry/af_telemetry_decode.py /path/to/DCIM/194NCZ_8 \
  --csv my_v4_frames.csv \
  --summary my_v4_bursts.csv

# Optional: also compute AF-box optical sharpness (requires opencv-python and numpy)
python firmware_telemetry/af_telemetry_decode.py /path/to/DCIM/194NCZ_8 \
  --csv my_v4_frames.csv \
  --summary my_v4_bursts.csv \
  --sharpness
```

### Reproduce Study 2.0 statistical summaries and `G1-G6` audit gates

```bash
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
```

### Deterministically build and verify `Z_8_0428.bin`, `Z_8_0429.bin`, and `Z_8_0424.bin`

1. Obtain official **Nikon Z8 firmware `C 3.11` (`Z_8_0311.bin`)** directly from Nikon (`99,051,117` bytes, SHA-256: `d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96`).
2. Download and extract [`NikonFirmwarePatch-v0.5.1-toolkit.zip`](https://github.com/XinmiaoZhao/NikonFirmwarePatch/releases/tag/v0.5.1) (and optionally [`XinmiaoZhao/expeed7-models`](https://github.com/XinmiaoZhao/expeed7-models) only if building `04.29` `models-only`).
3. Install `capstone==5.0.7` and build:

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
python -m pip install -r firmware_telemetry/requirements.txt

# Primary Study 2.0 stock-model cycle-coherent telemetry firmware: Z_8_0428.bin (E7AT v4)
python firmware_telemetry/af_telemetry_v4_build.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1 \
  --mode stock \
  --version 04.28 \
  --tag t5 \
  --output build/0428

# Optional A/B model-swap telemetry firmware: Z_8_0429.bin (E7AT v4 + PCNNP744_V3)
python firmware_telemetry/af_telemetry_v4_build.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1 \
  --models /path/to/expeed7-models \
  --mode models-only \
  --bird v3 \
  --version 04.29 \
  --tag t5 \
  --output build/0429

# Legacy Study 1.0 shutter-snapshot telemetry firmware: Z_8_0424.bin (E7AT v3)
python firmware_telemetry/af_telemetry_build.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1 \
  --output build/0424
```

Verify that the resulting SHA-256 digests match [`firmware_telemetry/audit/SHA256SUMS.txt`](../../firmware_telemetry/audit/SHA256SUMS.txt):

```text
b4a8134fd480c8c379c84e51f37b1a2d5dfd35bb574361f7dcd39a6bcbcd8129  Z_8_0424.bin
cb6cc3c7ee32fd8bb5d887eb66694f22c57b4b10a62cac52c64a4665e8ec7c6d  Z_8_0428.bin
9db3730105cedf288a8664164279ebf8ca72a2f76f61bd7c1d44482e7d0174b8  Z_8_0429.bin
```

> **Flashing & Rollback Note**: If your camera currently runs a custom firmware with added still-photo crop ratios (`4:3`, `65:24`, etc.), reset **Photo Shooting Menu -> Image area -> Choose image area** back to **`FX (36x24)`** before flashing `Z_8_0428.bin` / `Z_8_0429.bin` / `Z_8_0424.bin` or rolling back to official `Z_8_0311.bin`. Use a camera-formatted card with battery above 60%, place only one `.bin` file in the card root, and update via **Setup Menu -> Firmware version -> Update**. Flash official `Z_8_0311.bin` at any time to restore 100% stock `C 3.11`.
