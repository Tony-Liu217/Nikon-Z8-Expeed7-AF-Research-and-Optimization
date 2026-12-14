> [!CAUTION]
> **Historical Archive Notice (Study 1.0 / 2026-12-12 Snapshot — Preserved for Traceability Only)**
> This file preserves the original Study 1.0 README and figures (commit `134dd6d`, initial 1,651-frame `04.24` snapshot dataset) for scientific traceability. **Five quantitative claims in this early draft (`1 step = 5.14 µm / 18.9-step DoF`, `±2.9-step narrow deadband`, `zero temporal filtering`, `35 ms delay / 5–7 Hz limit cycle`, and `deadband widening + 0.375x gain` symmetric patch) were subsequently falsified and formally retracted in Study 2.0 and Study 2.2. Do NOT cite those retracted numbers.**
> - See the current authoritative release at **[Study 2.2 Home (`README.en.md`)](../../README.en.md)** and **[Study 2.0 Archive](../study_2.0_20261213/README.en_Study2.0_Archived.md)**.

# Nikon Z8 / EXPEED 7 Bird AF Micro-Drift Research & Telemetry Toolkit

[简体中文完整报告（默认）](README_Study1.0_Archived.md) · **English Overview & Reproduction Guide**

## Overview

Many bird photographers shooting with the Nikon Z8 and sibling EXPEED 7 bodies notice a recurring pattern when photographing perched birds: the bird sits still, shutter speed is fast, and the green autofocus box stays locked on the bird's eye, yet half to two-thirds of a 20 fps burst looks slightly soft at 100% zoom. Opening those soft frames in Nikon NX Studio shows a green "In-Focus" box on every single shot.

To measure what happens inside the camera without changing how autofocus behaves, we built a strictly read-only observation firmware (`04.24`, tagged `E7AT v3`) on top of official Nikon Z8 firmware `C 3.11`. At the exact instant each photo is taken, this 1,356-byte patch copies 48 bytes of live internal autofocus state (the lens's 1000 Hz focus encoder position, sensor phase-defocus readings, sampling-window contrast, and issued motor commands) into an unused zero-padded region of the `.NEF` / `.JPG` `AFInfo2` metadata block.

Across **1,651 controlled test captures in 34 bursts** (`data/4.24_official/`), we calibrated internal lens encoder steps into physical millimeters, tested every commonly recommended menu setting one by one, and traced the closed-loop mechanism behind stationary bird focus breathing.

This Phase-1 repository publishes our full findings, cleaned empirical CSV datasets, visual charts, zero-dependency `.NEF`/`.JPG` telemetry decoder, and reproducible build scripts for the `04.24` observation firmware. **No proprietary Nikon `.bin` firmware files are included or distributed.**

## Quick takeaways for bird photographers

1. **The lens focus group physically oscillates during continuous AF-C bursts on stationary birds**: With `AF-S NIKKOR 500mm f/5.6E PF ED VR + FTZ` aimed at a clean, unobstructed perched-bird target, holding `AF-C` excites a continuous **5 to 7 Hz** back-and-forth focus oscillation spanning **84 to 126 encoder steps** (roughly **4.4x to 6.7x** the 45.7MP sharp depth of field, or **36 to 55 cm** of focus plane sweep at a 15 m shooting distance). Sharp keeper yield drops to **15% to 25%**, even though 100% of frames are tagged `FocusResult = 1 (In-Focus)` in EXIF.
2. **Popular menu workarounds do not fix it**: Setting `a1` to `Focus` priority (`18%` keepers), maxing out `a3` Lock-On to `5 (Delayed) + Steady` (`22%` keepers), switching to `3D-Tracking` (`11%` keepers), or turning lens `VR` off (`16%` keepers) all failed to stop the oscillation. The camera's shutter-release "in-focus" permission window is several times wider than 45MP optical depth of field, and the firmware's stationary micro-correction threshold is hardcoded rather than controlled by `a3`.
3. **Two field habits work immediately today**:
   - **Decouple `AF-ON` once locked on a perched bird**: Use back-button focus (`a6 = AF-ON Only`). Hold `AF-ON` for ~0.3 to 0.5 s to acquire the bird's eye, then **lift your thumb off `AF-ON` while shooting the burst** (tap `AF-ON` briefly if the bird turns its head). Stopping continuous `AF-C` cuts the 5 to 7 Hz servo loop cold and restores **>90%** burst sharpness consistency.
   - **Keep lens `VR` ON in `Sport` mode** during bursts, keep `a1 = Release`, and size a custom wide box (`Wide-C1`) close to the bird's head instead of holding `3D-Tracking` on stationary woodland birds.

## 1. Research methodology: why EXIF hides the drift and how the `04.24` black-box works

Standard Nikon `.NEF` and `.JPG` EXIF metadata hides centimeter-scale focus drift behind two blind spots. First, Nikon's binary `FocusResult = 1 (In-Focus)` tag uses a very forgiving window and stays green across wide defocus excursions that already ruin 45.7MP detail. Second, the standard `LensData` focus-distance byte uses coarse logarithmic buckets: with a 500mm lens at 17 to 20 meters, adjacent integer values jump straight from **`16.79 m` to `19.95 m`** (`3.16 m` per step), whereas 45.7MP sharp depth of field at `f/5.6` is only about `10 cm`.

To observe the Z8's dedicated `100 Hz` still-photo autofocus engine directly on real hardware without altering a single control decision, `04.24` (`E7AT v3`) hooks three metadata capture sites, saves and restores full CPU register and flag state, and copies 48 bytes into `AFInfo2[12..59]` (skipped by in-camera playback, NX Studio, Adobe Camera Raw, and ExifTool):
1. **1000 Hz live hardware lens focus encoder (`hw_lens_enc`)** read from the mount DMA ring buffer on both native Z and FTZ lenses;
2. **Phase-detection defocus residual (`pdaf_final_def`) and sampling-window contrast (`pdaf_contrast_span` / `cspan`)**;
3. **Servo deadband decision state** (`0 = holding inside deadband`, `1 = zero-speed static error drive`, `2 = velocity prediction lead`, `3..5 = dynamic tracking`) and target velocity;
4. **Issued lens motor command opcode**, target position, and elapsed milliseconds since the last motor drive (`drive_age_ms`).

## 2. Experimental setup, optical calibration, and chart walkthrough

### Three controlled indoor target scenes (`Figure 1`)

We captured 34 controlled bursts (1,651 frames: 1,486 `.NEF` + 165 `60 fps` `.JPG`) indoors under constant lighting from a tripod at fixed distances (`5.01 m` primary bench and `8.91 m` distant small-box station), using `AF-S NIKKOR 500mm f/5.6E PF ED VR + FTZ` (30 bursts, 1,452 frames) and a native Z-mount stepping-motor comparison lens `Viltrox AF 50mm f/2.0 Z` (4 bursts, 199 frames):

![Figure 1: Three controlled indoor AF test targets and occlusion setups](../../assets/fig1_test_targets_setup.png)

> **Figure 1**: Real capture scenes used across the 34 bursts. **Scene A (left)** is a high-contrast radial Siemens-star and line-pair flat calibration chart (`L0`, `L1`, `L7-Fixed`). **Scene B (center)** is a perched budgerigar model with realistic fine plumage and small dark eye against a clean, unobstructed background (`L2`, `L5`, `L6`, `L7-Birds`, `L8`). **Scene C (right)** places hanging cables, a vertical metal rod, and nearby high-contrast foreground objects ~15 to 19 cm in front of the same bird target (`L3`, `L4a-L4d`) to simulate woodland twigs crossing in front of a perched bird.

### Optical calibration and empirical sharpness bell curve (`Figure 2`)

![Figure 2: Optical calibration and empirical sharpness bell curve](figures/fig2_optical_calibration_and_bell_curve.png)

> **Figure 2**: **Figure 2A (left)** calibrates `AF-S 500mm f/5.6E PF` hardware encoder steps against physical focus distance (`1 step = 5.14 µm` image-plane focus shift, `R = 0.977`). **Figure 2B (right)** plots measured bird-eye optical sharpness against focus encoder error (`r = -0.947` to `-0.977`), contrasting the firmware's narrow `±2.9 step` stationary deadband (green strip) with actual `±9.5 step` 45.7MP depth of field (blue band).

At `f/5.6` on the Z8's `4.35 µm` pixels, the 2-pixel Nyquist sharp depth of focus is **always `18.9 steps` (`±9.5 steps`)** regardless of shooting distance:

| Subject distance (`500mm f/5.6`) | Object-space shift per step | 45.7MP sharp zone (`18.9 steps` / `±9.5 steps`) | Measured stationary bird AF-C swing (`84 to 126 steps`) | Ratio to sharp depth of field |
| :---: | :---: | :---: | :---: | :---: |
| **`5.0 m`** (primary bench) | `0.42 mm` | **`7.9 mm`** (`±4.0 mm`) | **`3.5 to 5.3 cm`** | **`4.4x to 6.7x`** |
| **`8.9 m`** (distant small box) | `1.46 mm` | **`2.8 cm`** (`±1.4 cm`) | **`10.9 cm`** (`75 steps` measured) | **`4.0x`** |
| **`15.0 m`** (woodland songbird) | `4.33 mm` | **`8.2 cm`** (`±4.1 cm`) | **`36.3 to 54.5 cm`** | **`4.4x to 6.7x`** |
| **`20.0 m`** (perched raptor / wader) | `7.82 mm` | **`14.8 cm`** (`±7.4 cm`) | **`65.7 to 98.6 cm`** | **`4.4x to 6.7x`** |

### Four-stage causal contrast (`Figure 3`)

To keep chart axes compact, Figures 2 through 5 label our 16 experimental conditions `L0` through `L8` (`B01` through `B34`):

![Figure 3: Four-stage comparison from flat chart lock to bird target oscillation](figures/fig3_l0_l1_l2_l3_mechanism_contrast.png)

> **Figure 3**: Focus encoder time series across four progressive target conditions: Row 1 on the flat chart (Figure 1A), Row 2 on the unobstructed bird target (Figure 1B), and Rows 3 and 4 on the foreground-occluded bird target (Figure 1C).

1. **Figure 3, Row 1 (`L1` / `B03`, AF-C single-point on Figure 1A flat chart, Subject Detection Off)**: Starting heavily defocused at `+2785`, AF-C pulled into focus (`-94`) within 0.55 s and then held **0 steps of movement across 28 consecutive frames (1.4 s)** while `AF-ON` remained pressed. This ruled out any periodic wobble timer in Z8 still-photo AF-C.
2. **Figure 3, Row 2 (`L2` / `B06`, AF-C `Wide-C1 + Birds` on Figure 1B clean bird target)**: Switching from the geometric chart to realistic bird plumage caused phase-window contrast (`cspan`) to drop **12.4x** (`22,513` down to `1,818`) and single-frame phase jitter to jump **5.9x** (`7` up to `41`). Over 70% of frames poked outside the narrow `±2.9 step` deadband (red dots), driving a **92-step peak-to-peak oscillation** (11 reversals in 1.5 s) that dragged bird-eye sharpness (green dashed curve) up and down in lockstep.
3. **Figure 3, Row 3 (`L3` / `B08`, Figure 1C foreground-occluded bird target)**: The AF box stayed on the bird's eye, yet foreground cable and rod edges leaked into the phase correlation window, causing 26 reversals in 2.5 s (`81 steps` p2p). Foreground sharpness tracked encoder position at `r = +0.974` and flipped in anti-phase with bird-eye sharpness (`r = -0.850`).
4. **Figure 3, Row 4 (`B09` vs `B14`, full foreground focus hijack)**: When foreground contrast dominated the window, focus jumped `+374 to +450 steps` (`16 to 19 cm` forward at 5 m) onto the foreground obstacle for nearly a second, even with `a3` set to `5 (Delayed) + Steady` (`B14`).

### 1:1 RAW pixel evidence (`Figure 4`)

![Figure 4: 1:1 pixel crops showing 0.2s micro-drift and dual-plane focus hijack](figures/fig4_real_nef_visual_crops_evidence.png)

> **Figure 4**: 1:1 native pixel crops from `.NEF` captures. **Top row**: Figure 1B clean bird target drifting from tack-sharp to heavily soft within `0.20 seconds`. **Bottom row**: Figure 1C burst swapping focus between the bird's eye (`_DSC3637.NEF`) and the foreground obstacle (`_DSC3652.NEF`).

- **Figure 4, Top row (`L2` / `B06`)**: Frame `#6` (`enc = 764`) resolves individual eye-ring feathers (`sharpness = 6031`), whereas frames captured 0.1 to 0.2 s earlier at `+15`, `+34`, and `+84 steps` lose up to **85%** of their feather detail despite carrying `EXIF FocusResult = 1`.
- **Figure 4, Bottom row (`L3` / `B09`)**: At `enc = -46`, the bird eye is sharp and the foreground object is blurred out; 0.75 s later at `enc = +332`, bird sharpness collapses 31x while the foreground obstacle sharpens 35x.

### Full 16-group matrix and 60 fps waveform (`Figure 5`)

![Figure 5: 16-group matrix benchmark and 10/20/60fps oscillation waveform](figures/fig5_full_matrix_benchmark_and_frequency.png)

> **Figure 5**: **Figure 5A (top-left)** compares steady-state focus encoder swing across all 16 groups against the `18.9-step` sharp budget. **Figure 5B (top-right)** shows sharp keeper (`>=80%` P95, green), mildly soft (`65%-80%`, yellow), and soft reject (`<65%`, red) proportions. **Figure 5C (bottom)** overlays `60 fps`, `20 fps`, and `10 fps` trajectories on the same millisecond timeline.

- **Figures 5A & 5B**: Across all `500mm f/5.6 PF + FTZ` bird-target groups (`L2` through `L8`), steady-state focus swing exceeded the `18.9-step` sharp zone by 2x to 11x, keeping sharp keeper rates between **11% and 25%**. Turning lens `VR` off (`L6a-Off`) increased frame-to-frame micro-vibration 7x (`~6 px` to `36-43 px`) and pushed peak drift to `217 steps`, while `VR = Sport` produced the slowest reversal rate (`5.0/s`) and highest peak sharpness. By comparison, the Z-mount stepping-motor lens (`L7`, `Viltrox AF 50/2.0 Z`, driven via native absolute target commands `ABS_TARGET`) swung only **12 to 20 steps** (`56%` sharp keepers, `11%` heavy blur).
- **Figure 5C (`10 fps` vs `20 fps` vs `60 fps`)**: Because the Z8 uses an electronic shutter with zero mechanical shock, shooting at `60 fps` (`16.6 ms` per frame, matching 1 AF evaluation per photo) directly resolved the **5 to 7 Hz (`140 to 200 ms` period, 8 to 12 frames per cycle) continuous servo oscillation wave**. At `20 fps` (`50 ms`), that wave is undersampled into a 2 to 4 frame sawtooth.

## 3. Root cause diagnosis and Phase-2 optimization preview

### Why the loop oscillates on stationary birds

Hardware telemetry across all 1,651 frames ruled out periodic contrast-wobble timers (`0` wobble commands issued) and ruled out false velocity-predictor triggers (`VEL_PRED_LEAD` fired on only **1 of 1,608** steady frames; **99.94%** of reversals came from the zero-velocity stationary correction branch `STATIC_ERR_DRIVE`).

The oscillation comes from a three-part closed-loop mismatch on stationary low-contrast subjects. First, a small bird eye and fine plumage yield ~12x weaker phase contrast than a printed test chart, while the sensor's minimum phase-correlation strip extends slightly beyond the visible green box into neighboring background or twig edges, introducing `±5 to ±8 steps` of natural frame-to-frame measurement ripple. Second, although `±5 to ±8 steps` already sits inside the 45.7MP sharp depth of field (`±9.5 steps`, Figure 2B), the Z8 still-photo servo hardcodes its zero-speed deadband to **`±15 µm` (`±2.9 steps`)** (and `±5 µm` / `±1.0 step`), more than 3x narrower than optical depth of field. Third, whenever a single `10 ms` reading pokes past `±2.9 steps`, the firmware immediately issues an unfiltered **100% full-step motor command** (using relative step pulses `STEP_TO_TARGET` on FTZ F-mount ultrasonic lenses). With a measured median drive lag of `34 ms` (`~35 to 50 ms` total sensor-to-motor turnaround), a unit-gain feedback loop naturally overshoots and oscillates at $f \approx 1 / (4 \times 0.04\text{ s}) \approx 6.2\text{ Hz}$, matching Figure 5C.

### Phase-2 non-invasive firmware damping direction

Because flying-bird tracking (`target_velocity != 0`) uses a separate dynamic branch in firmware, Phase 2 plans to test a minimal, reversible 3-part damping refinement restricted exclusively to **already-locked, zero-velocity stationary targets**:
1. **Depth-of-field-aligned hysteresis deadband**: Widen the stationary start-drive threshold when locked (`af_focus_status == 2` and `velocity == 0`) from `±2.9 steps` to roughly `±6 to 7 steps` (still well inside `±9.5 steps` sharp half-DoF), while keeping the stop-convergence threshold at `±2.9 steps`.
2. **2-tick (`10 ms`) directional confirmation**: Require two consecutive `100 Hz` evaluations exceeding the stationary deadband in the same direction before initiating a zero-speed micro-drive, rejecting single-frame twig spikes with `0 ms` impact on dynamic Bird-in-Flight tracking.
3. **Small-step proportional under-relaxation on FTZ**: For small stationary adjustments (`<= 60 steps`) on FTZ lenses, step `0.375x` (`3/8`) of the measured residual per command instead of `1.0x`, breaking the 5 to 7 Hz overshoot loop while keeping large defocus pulls (`> 60 steps`) at 100% full speed.

## 4. Limitations and safety disclaimer

1. **Controlled indoor static targets**: All 1,651 frames in `data/4.24_official/` were shot indoors under constant lighting on static targets at `5.01 m` and `8.91 m` to isolate camera and lens variables. Outdoor lighting, distant atmospheric shimmer, wind-moved foliage, and live perched/flying birds require follow-up field validation.
2. **Focal-length gap in Z-mount lens comparison**: Our primary lens was `AF-S 500mm f/5.6E PF + FTZ`, while the Z-mount comparison used a `Viltrox AF 50mm f/2.0 Z` (`10x` shorter focal length). Follow-up testing with a native Nikon Z super-telephoto (`Z 600mm f/6.3 VR S`, `Z 180-600mm`, or `Z 400mm f/4.5`) on the same bench is needed to separate protocol gains from focal-length and actuator differences.
3. **Single body & firmware baseline**: Tested on one Nikon Z8 body based on official firmware `C 3.11`. Do not extrapolate exact thresholds to other EXPEED 7 models or firmware versions without measurement.
4. **No firmware redistribution & experimental hardware risk**:
   - **Zero proprietary binaries**: This repository distributes **no Nikon firmware binaries (`.bin` / `.bi`)**. It is an independent research project unaffiliated with and unendorsed by Nikon Corporation.
   - **Use at your own risk**: Although `04.24` (`E7AT v3`) is strictly read-only with respect to autofocus control, building or installing any unofficial firmware carries inherent risks of data loss, voided warranty, camera malfunction, or permanent hardware damage. Never use experimental firmware on critical assignments. Provided under GPL-3.0 with **NO WARRANTY**.

## 5. Decoding photos and reproducing the `04.24` telemetry firmware locally

### Decode `.NEF` / `.JPG` telemetry captures (zero third-party dependencies)

```bash
# Decode 48-byte E7AT telemetry + menu settings (Python 3.10+ standard library only)
python firmware_telemetry/af_telemetry_decode.py /path/to/DCIM/100NZ_8 \
  --csv my_frames.csv \
  --summary my_bursts.csv

# Optional: also compute AF-box optical sharpness (requires opencv-python and numpy)
python firmware_telemetry/af_telemetry_decode.py /path/to/DCIM/100NZ_8 \
  --csv my_frames.csv \
  --summary my_bursts.csv \
  --sharpness
```

### Build and verify `Z_8_0424.bin` locally

1. Obtain official **Nikon Z8 firmware `C 3.11` (`Z_8_0311.bin`)** directly from Nikon (`99,051,117` bytes, SHA-256: `d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96`).
2. Download and extract [`NikonFirmwarePatch-v0.5.1-toolkit.zip`](https://github.com/XinmiaoZhao/NikonFirmwarePatch/releases/tag/v0.5.1) (used for Z8 container unpack/repack and independent integrity verification).
3. Install `capstone==5.0.7` and run the deterministic builder:

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
python -m pip install -r firmware_telemetry/requirements.txt

python firmware_telemetry/af_telemetry_build.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1 \
  --output build/0424
```

Verify that `build/0424/Z_8_0424.bin` matches `firmware_telemetry/audit/SHA256SUMS.txt`:

```text
b4a8134fd480c8c379c84e51f37b1a2d5dfd35bb574361f7dcd39a6bcbcd8129  Z_8_0424.bin
```

> **Flashing & Rollback Note**: If your camera currently runs a custom firmware with added still-photo crop ratios (such as `4:3` or `65:24`), reset **Photo Shooting Menu -> Image area -> Choose image area** back to **`FX (36x24)`** before flashing `Z_8_0424.bin` or rolling back to official `Z_8_0311.bin`. Use a camera-formatted card with battery above 60%, place only one `.bin` file in the card root, and update via **Setup Menu -> Firmware version -> Update**. You can return to stock Nikon `C 3.11` at any time by flashing official `Z_8_0311.bin`.
