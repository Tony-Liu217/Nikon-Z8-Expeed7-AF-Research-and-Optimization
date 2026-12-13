#!/usr/bin/env python3
"""Pre-publication Empirical & Telemetry Audit Gate (empirical_audit_gate.py).

Mechanically enforces the workspace's statistical and telemetry hygiene rules
before any diagnostic report, README, or firmware patch proposal is written:
  G1_FIELD_HYGIENE                  - Low-cardinality discrete columns, stale non-zero
                                      constants, and duplicate AF snapshot cadence.
  G2_TEMPORAL_ALIGNMENT             - Frame-lag cross-correlation r(H_{t+k}, Q_t) for
                                      k in [-6..+6] across FPS modes (catches pipeline lag).
  G3_CALIBRATION_RESIDUALS          - Pointwise residuals & single-bin encoder span vs
                                      target physical scale (blocks high-R / huge-residual fits).
  G4_ANTI_CIRCULARITY_AND_ASYMMETRY - Odd/even out-of-sample reference split, signed offset
                                      skew, and boundary-peak check (blocks |H - opt| traps).
  G5_SPECTRUM_VS_AR1_NULL           - True-timestamp Lomb-Scargle periodogram vs matched
                                      AR(1) red-noise surrogates (blocks reversal-count Hz claims).
  G6_DIRECTIONAL_HARM_CHECK         - 4-quadrant (near/far x same/reversal) post-move ΔQ>0
                                      rate & odd/even counterfactual hold comparison.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scipy.signal import lombscargle

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
DEFAULT_TELEMETRY = REPO_ROOT / "data" / "4.24_official" / "frames_cleaned.csv"
DEFAULT_MEASURED = REPO_ROOT / "data" / "4.24_official" / "agy_frames_measured.csv"

TELEMETRY_AUDIT_COLS = [
    "hw_lens_enc_clean",
    "drive_age_ms",
    "lens_pos_at_drive",
    "travel_since_drive",
    "drive_target_pos",
    "servo_cmd_step",
    "drive_opcode",
    "pdaf_defocus",
    "pdaf_defocus_q8",
    "pdaf_final_def",
    "pdaf_rel_span",
    "pdaf_contrast_span",
    "target_velocity",
    "af_focus_status",
    "deadband_substate",
    "drive_decision_mode",
]


def gate_g1_field_hygiene(fr: pd.DataFrame) -> dict[str, Any]:
    steady = fr[fr["frame_phase"] == "STEADY_VALID"].copy() if "frame_phase" in fr.columns else fr.copy()
    discrete_cols: list[dict[str, Any]] = []
    stale_cols: list[dict[str, Any]] = []
    zero_or_const_cols: list[str] = []

    for col in TELEMETRY_AUDIT_COLS:
        if col not in steady.columns:
            continue
        s = pd.to_numeric(steady[col], errors="coerce").dropna()
        if len(s) == 0:
            zero_or_const_cols.append(f"{col}(all-NaN)")
            continue
        vc = s.value_counts()
        n_uniq = int(len(vc))
        top_val = float(vc.index[0])
        top_share = float(vc.iloc[0] / len(s))
        if n_uniq <= 1:
            zero_or_const_cols.append(f"{col}(const={top_val:g})")
        elif n_uniq <= 5:
            vals = [float(v) for v in vc.index[:5]]
            discrete_cols.append({"column": col, "n_unique": n_uniq, "values": vals})
        nz = s[s != 0.0]
        if len(nz) >= 20 and n_uniq > 5:
            nz_vc = nz.value_counts()
            nz_top_val = float(nz_vc.index[0])
            nz_top_share = float(nz_vc.iloc[0] / len(nz))
            if nz_top_share >= 0.50:
                stale_cols.append(
                    {
                        "column": col,
                        "dominant_nonzero_value": nz_top_val,
                        "share_of_nonzero": round(nz_top_share, 4),
                        "n_nonzero": int(len(nz)),
                        "n_total": int(len(s)),
                    }
                )

    # Check consecutive AF sequence duplicate rate by burst FPS regime
    repeat_by_burst: list[dict[str, Any]] = []
    if {"burst_id", "af_seq", "epoch_s"}.issubset(steady.columns):
        for bid, g in steady.sort_values("frame_in_burst").groupby("burst_id"):
            if len(g) < 10:
                continue
            dt = g["epoch_s"].iloc[-1] - g["epoch_s"].iloc[0]
            fps = (len(g) - 1) / dt if dt > 0 else np.nan
            seq = pd.to_numeric(g["af_seq"], errors="coerce")
            rep_rate = float((seq.diff() == 0).iloc[1:].mean()) if seq.notna().sum() > 5 else 0.0
            if rep_rate >= 0.15:
                repeat_by_burst.append(
                    {"burst_id": str(bid), "fps": round(float(fps), 1), "af_seq_repeat_rate": round(rep_rate, 3)}
                )

    status = "WARN" if (discrete_cols or stale_cols or repeat_by_burst) else "PASS"
    return {
        "gate": "G1_FIELD_HYGIENE",
        "status": status,
        "zero_or_constant_columns": zero_or_const_cols,
        "low_cardinality_discrete_columns": discrete_cols,
        "stale_dominant_nonzero_columns": stale_cols,
        "high_snapshot_repeat_bursts": repeat_by_burst,
        "rule": (
            "Discrete columns (n_unique<=5) MUST NOT be treated as continuous physical quantities; "
            "stale dominant non-zero columns (>50% identical) MUST NOT be treated as per-frame live commands."
        ),
    }


def gate_g2_temporal_alignment(fr: pd.DataFrame, meas: pd.DataFrame | None) -> dict[str, Any]:
    steady = fr[fr["frame_phase"] == "STEADY_VALID"].copy() if "frame_phase" in fr.columns else fr.copy()
    if meas is not None and {"file", "h", "tg_rel"}.issubset(meas.columns):
        df = steady[["file", "burst_id", "frame_in_burst", "epoch_s"]].merge(
            meas[["file", "h", "tg_rel"]], on="file", how="inner"
        )
        h_col, q_col = "h", "tg_rel"
    else:
        df = steady.copy()
        h_col, q_col = "hw_lens_enc_clean", "box_tenengrad"

    misaligned: list[dict[str, Any]] = []
    aligned_zero = 0
    tested = 0
    lags = list(range(-6, 7))

    for bid, g in df.sort_values("frame_in_burst").groupby("burst_id"):
        h = pd.to_numeric(g[h_col], errors="coerce").to_numpy(dtype=float)
        q = pd.to_numeric(g[q_col], errors="coerce").to_numpy(dtype=float)
        if len(h) < 18 or np.nanstd(h) < 3.0 or np.nanstd(q) == 0:
            continue
        dt = float(g["epoch_s"].iloc[-1] - g["epoch_s"].iloc[0])
        fps = (len(g) - 1) / dt if dt > 0 else np.nan
        corrs: dict[int, float] = {}
        for k in lags:
            if k < 0:
                hk, qk = h[:k], q[-k:]
            elif k > 0:
                hk, qk = h[k:], q[:-k]
            else:
                hk, qk = h, q
            ok = np.isfinite(hk) & np.isfinite(qk)
            if ok.sum() >= 12 and np.std(hk[ok]) > 0 and np.std(qk[ok]) > 0:
                corrs[k] = float(np.corrcoef(hk[ok], qk[ok])[0, 1])
        if 0 not in corrs:
            continue
        tested += 1
        k_best = max(corrs, key=lambda k: abs(corrs[k]))
        r0 = corrs[0]
        rb = corrs[k_best]
        if k_best != 0 and abs(rb) >= 0.45 and (abs(rb) - abs(r0)) > 0.15:
            misaligned.append(
                {
                    "burst_id": str(bid),
                    "fps": round(fps, 1),
                    "best_lag_frames": int(k_best),
                    "r_at_lag0": round(r0, 3),
                    "r_at_best_lag": round(rb, 3),
                }
            )
        else:
            aligned_zero += 1

    status = "FAIL" if misaligned else "PASS"
    return {
        "gate": "G2_TEMPORAL_ALIGNMENT",
        "status": status,
        "tested_moving_bursts": tested,
        "lag0_aligned_bursts": aligned_zero,
        "misaligned_bursts": misaligned,
        "rule": "Bursts with best |r(H_{t+k}, Q_t)| at k!=0 have pipeline phase lag and MUST NOT be plotted as unshifted frame-synchronous waveforms.",
    }


def gate_g3_calibration_residuals(fr: pd.DataFrame, target_scale_steps: float) -> dict[str, Any]:
    steady = fr[fr["frame_phase"] == "STEADY_VALID"].copy() if "frame_phase" in fr.columns else fr.copy()
    req = {"focal_mm", "lens_reported_m", "hw_lens_enc_clean", "lens_model"}
    if not req.issubset(steady.columns):
        return {"gate": "G3_CALIBRATION_RESIDUALS", "status": "SKIP", "reason": "Missing distance/focal columns"}

    primary_lens = steady["lens_model"].mode().iloc[0]
    sub = steady[steady["lens_model"] == primary_lens].copy()
    sub["s_mm"] = pd.to_numeric(sub["lens_reported_m"], errors="coerce") * 1000.0
    sub["f_mm"] = pd.to_numeric(sub["focal_mm"], errors="coerce")
    sub["h"] = pd.to_numeric(sub["hw_lens_enc_clean"], errors="coerce")
    sub = sub.dropna(subset=["s_mm", "f_mm", "h"])
    sub = sub[sub["s_mm"] > sub["f_mm"] * 1.5]

    bins = (
        sub.groupby("lens_reported_m")
        .agg(
            n=("h", "size"),
            f_mm=("f_mm", "median"),
            h_med=("h", "median"),
            h_min=("h", "min"),
            h_max=("h", "max"),
        )
        .reset_index()
    )
    bins["intra_bin_span"] = bins["h_max"] - bins["h_min"]
    bins["ds_img_mm"] = (bins["f_mm"] ** 2) / (bins["lens_reported_m"] * 1000.0 - bins["f_mm"])

    if len(bins) < 3:
        return {"gate": "G3_CALIBRATION_RESIDUALS", "status": "SKIP", "reason": "<3 distance bins"}

    x = bins["ds_img_mm"].to_numpy(dtype=float)
    y = bins["h_med"].to_numpy(dtype=float)
    slope, intercept = np.polyfit(x, y, 1)
    y_hat = slope * x + intercept
    resid = y - y_hat
    r_val = float(np.corrcoef(x, y)[0, 1])
    max_resid = float(np.max(np.abs(resid)))
    med_resid = float(np.median(np.abs(resid)))
    max_span = float(bins["intra_bin_span"].max())
    resid_ratio = max_resid / target_scale_steps
    span_ratio = max_span / target_scale_steps

    failed = (max_resid > 0.25 * target_scale_steps) or (max_span > target_scale_steps)
    return {
        "gate": "G3_CALIBRATION_RESIDUALS",
        "status": "FAIL" if failed else "PASS",
        "primary_lens": str(primary_lens),
        "n_distance_bins": int(len(bins)),
        "macro_R": round(r_val, 4),
        "apparent_um_per_step": round(1000.0 / abs(slope), 2) if slope != 0 else None,
        "target_scale_steps": target_scale_steps,
        "max_abs_residual_steps": round(max_resid, 1),
        "median_abs_residual_steps": round(med_resid, 1),
        "pointwise_residuals_steps": [round(float(v), 1) for v in resid],
        "max_intra_bin_span_steps": round(max_span, 1),
        "max_residual_to_target_ratio": round(resid_ratio, 2),
        "max_bin_span_to_target_ratio": round(span_ratio, 2),
        "rule": (
            "Calibration FAILS whenever max_abs_residual > 0.25 * target_scale or single-bin span > target_scale, "
            "regardless of how close macro R is to 1.0."
        ),
    }


def _ref_pos(g: pd.DataFrame, h_col: str, q_col: str, quantile: float = 0.80) -> float:
    thr = g[q_col].quantile(quantile)
    return float(g.loc[g[q_col] >= thr, h_col].median())


def gate_g4_anti_circularity_and_asymmetry(meas: pd.DataFrame | None) -> dict[str, Any]:
    if meas is None or not {"burst_id", "frame", "h", "tg", "tg_rel"}.issubset(meas.columns):
        return {"gate": "G4_ANTI_CIRCULARITY_AND_ASYMMETRY", "status": "SKIP", "reason": "No measured sharpness CSV"}

    near17 = [f"B{i:02d}" for i in range(6, 25) if i not in (9, 14)]
    sub = meas[meas["burst_id"].isin(near17)].sort_values(["burst_id", "frame"]).copy()
    if sub.empty:
        sub = meas.sort_values(["burst_id", "frame"]).copy()

    signed_corrs, abs_in_sample_corrs = [], []
    split_offsets = []
    below_m2, gauss_below_m2 = [], []
    pooled_test: list[pd.DataFrame] = []

    for _, g in sub.groupby("burst_id"):
        if len(g) < 16 or g["h"].std() < 2.0:
            continue
        signed_corrs.append(float(g["h"].corr(g["tg_rel"])))
        opt_in = _ref_pos(g, "h", "tg_rel")
        abs_in_sample_corrs.append(float((g["h"] - opt_in).abs().corr(g["tg_rel"])))

        x = g["h"] - opt_in
        sd = float(x.std())
        med = float(x.median())
        below_m2.append(float((x < -2.0).mean()))
        if sd > 0:
            gauss_below_m2.append(float(0.5 * (1.0 + math.erf((-2.0 - med) / (sd * math.sqrt(2.0))))))

        for parity in (0, 1):
            tr, te = g.iloc[parity::2], g.iloc[1 - parity :: 2].copy()
            r_tr = _ref_pos(tr, "h", "tg")
            p95_tr = float(tr["tg"].quantile(0.95))
            if p95_tr <= 0:
                continue
            te["dref"] = te["h"] - r_tr
            te["q_norm"] = te["tg"] / p95_tr
            split_offsets.append(float(te["dref"].median()))
            pooled_test.append(te[["dref", "q_norm"]])

    P = pd.concat(pooled_test, ignore_index=True)
    edges = [-60, -12, -6, -2, 2, 6, 12, 25, 50, 120]
    P["bin"] = pd.cut(P["dref"], edges)
    curve = P.groupby("bin", observed=False).agg(n=("q_norm", "size"), q_med=("q_norm", "median")).reset_index()
    valid_bins = curve[curve["n"] >= 3].reset_index(drop=True)
    peak_idx = int(valid_bins["q_med"].idxmax())
    boundary_monotone = peak_idx in (0, len(valid_bins) - 1)

    n_splits = len(split_offsets)
    pos_splits = int(sum(v > 0 for v in split_offsets))
    obs_far = float(np.median(below_m2)) if below_m2 else np.nan
    exp_far = float(np.median(gauss_below_m2)) if gauss_below_m2 else np.nan
    one_sided = (pos_splits >= 0.85 * n_splits) and (obs_far < 0.5 * exp_far)

    status = "FAIL" if (boundary_monotone or one_sided) else "PASS"
    return {
        "gate": "G4_ANTI_CIRCULARITY_AND_ASYMMETRY",
        "status": status,
        "n_bursts": len(signed_corrs),
        "median_signed_corr_H_vs_Q": round(float(np.median(signed_corrs)), 3),
        "median_insample_abs_corr_trap": round(float(np.median(abs_in_sample_corrs)), 3),
        "odd_even_positive_offset_splits": f"{pos_splits}/{n_splits}",
        "odd_even_median_offset_steps": round(float(np.median(split_offsets)), 2),
        "pooled_dref_p05_p50_p95": [
            round(float(P["dref"].quantile(q)), 2) for q in (0.05, 0.50, 0.95)
        ],
        "share_below_ref_minus_2": round(obs_far, 4),
        "symmetric_gaussian_expected_below_minus_2": round(exp_far, 4),
        "boundary_peak_no_interior_turnover": bool(boundary_monotone),
        "peak_bin": str(valid_bins.loc[peak_idx, "bin"]),
        "peak_bin_median_q": round(float(valid_bins.loc[peak_idx, "q_med"]), 3),
        "rule": (
            "When boundary_peak_no_interior_turnover=True or distribution is one-sided, in-sample high-Q reference "
            "IS NOT the true optical focus peak (MF sweep ground truth required), and |H - opt| bell-curve plots are FORBIDDEN."
        ),
    }


def gate_g5_spectrum_vs_ar1(
    fr: pd.DataFrame, band_low: float, band_high: float, n_surrogates: int, seed: int = 20261213
) -> dict[str, Any]:
    steady = fr[fr["frame_phase"] == "STEADY_VALID"].copy() if "frame_phase" in fr.columns else fr.copy()
    rng = np.random.default_rng(seed)
    n_total = 0
    n_nyquist_ok = 0
    peaks_in_band = 0
    sig_ar1 = 0
    min_p = 1.0

    for _, g in steady.sort_values("frame_in_burst").groupby("burst_id"):
        h = pd.to_numeric(g["hw_lens_enc_clean"], errors="coerce").to_numpy(dtype=float)
        t = pd.to_numeric(g["epoch_s"], errors="coerce").to_numpy(dtype=float)
        ok = np.isfinite(h) & np.isfinite(t)
        h, t = h[ok], t[ok]
        if len(h) < 20 or np.std(h) < 2.0:
            continue
        t = t - t[0]
        if t[-1] <= 0:
            continue
        n_total += 1
        h_dt = h - np.polyval(np.polyfit(t, h, 1), t)
        fs = (len(t) - 1) / t[-1]
        fmax = min(fs / 2.0 * 0.98, 25.0)
        f = np.linspace(0.25, fmax, 500)
        pw = lombscargle(t, h_dt, 2.0 * np.pi * f, normalize=False)
        peak_hz = float(f[int(np.argmax(pw))])
        if band_low <= peak_hz <= band_high:
            peaks_in_band += 1

        band = (f >= band_low) & (f <= band_high)
        if not band.any():
            continue
        n_nyquist_ok += 1
        frac = float(pw[band].sum() / pw.sum())
        rho = float(np.corrcoef(h_dt[:-1], h_dt[1:])[0, 1])
        rho = float(np.clip(rho, -0.98, 0.98))

        sur_ge = 0
        for _ in range(n_surrogates):
            eps = rng.normal(size=len(h_dt))
            x = np.empty(len(h_dt), dtype=float)
            x[0] = eps[0]
            for i in range(1, len(h_dt)):
                x[i] = rho * x[i - 1] + eps[i]
            x = x - np.polyval(np.polyfit(t, x, 1), t)
            ps = lombscargle(t, x, 2.0 * np.pi * f, normalize=False)
            if float(ps[band].sum() / ps.sum()) >= frac:
                sur_ge += 1
        p_val = sur_ge / n_surrogates
        min_p = min(min_p, p_val)
        if p_val < 0.05:
            sig_ar1 += 1

    failed = (n_nyquist_ok > 0) and (sig_ar1 < max(1, int(0.3 * n_nyquist_ok)))
    return {
        "gate": "G5_SPECTRUM_VS_AR1_NULL",
        "status": "FAIL" if failed else "PASS",
        "target_band_hz": [band_low, band_high],
        "tested_bursts": n_total,
        "nyquist_eligible_bursts": n_nyquist_ok,
        "dominant_peak_in_band": f"{peaks_in_band}/{n_total}",
        "significant_vs_ar1_p_lt_0p05": f"{sig_ar1}/{n_nyquist_ok}",
        "min_p_ar1": round(min_p, 3) if n_nyquist_ok else None,
        "rule": (
            "Claiming a periodic limit cycle in target_band_hz is FORBIDDEN when AR(1) red-noise null hypothesis "
            "is not rejected (p < 0.05)."
        ),
    }


def gate_g6_directional_harm_check(meas: pd.DataFrame | None, min_step: float = 4.0) -> dict[str, Any]:
    if meas is None or not {"burst_id", "frame", "h", "tg", "tg_rel"}.issubset(meas.columns):
        return {"gate": "G6_DIRECTIONAL_HARM_CHECK", "status": "SKIP", "reason": "No measured sharpness CSV"}

    near17 = [f"B{i:02d}" for i in range(6, 25) if i not in (9, 14)]
    sub = meas[meas["burst_id"].isin(near17)].sort_values(["burst_id", "frame"]).copy()
    if sub.empty:
        sub = meas.sort_values(["burst_id", "frame"]).copy()

    rows = []
    all_q, med_hold_q, ref_hold_q = [], [], []
    for _, g in sub.groupby("burst_id"):
        g = g.reset_index(drop=True)
        last_sign = 0
        for i in range(1, len(g)):
            dh = float(g.loc[i, "h"] - g.loc[i - 1, "h"])
            if not np.isfinite(dh) or abs(dh) < min_step:
                continue
            sgn = 1 if dh > 0 else -1
            is_rev = bool(last_sign != 0 and sgn != last_sign)
            dq = float(g.loc[i, "tg_rel"] - g.loc[i - 1, "tg_rel"])
            rows.append({"dir": "near(+)" if sgn > 0 else "far(-)", "reversal": is_rev, "improved": dq > 0})
            last_sign = sgn

        for parity in (0, 1):
            tr, te = g.iloc[parity::2], g.iloc[1 - parity :: 2]
            p95 = float(tr["tg"].quantile(0.95))
            if p95 <= 0:
                continue
            med_h = float(tr["h"].median())
            ref_h = _ref_pos(tr, "h", "tg")
            all_q.extend((te["tg"] / p95).tolist())
            med_hold_q.extend((te.loc[(te["h"] - med_h).abs() <= 3.0, "tg"] / p95).tolist())
            ref_hold_q.extend((te.loc[(te["h"] - ref_h).abs() <= 3.0, "tg"] / p95).tolist())

    rdf = pd.DataFrame(rows)
    quad: dict[str, dict[str, Any]] = {}
    for (d_label, rev_flag), grp in rdf.groupby(["dir", "reversal"]):
        key = f"{d_label}_{'reversal' if rev_flag else 'samedir'}"
        quad[key] = {
            "n": int(len(grp)),
            "improved": int(grp["improved"].sum()),
            "improve_rate": round(float(grp["improved"].mean()), 3),
        }

    far_rev_rate = quad.get("far(-)_reversal", {}).get("improve_rate", 0.5)
    near_rev_rate = quad.get("near(+)_reversal", {}).get("improve_rate", 0.5)
    asymmetry = abs(far_rev_rate - near_rev_rate)

    share_all_80 = float(np.mean(np.array(all_q) >= 0.8)) if all_q else np.nan
    share_med_80 = float(np.mean(np.array(med_hold_q) >= 0.8)) if med_hold_q else np.nan
    share_ref_80 = float(np.mean(np.array(ref_hold_q) >= 0.8)) if ref_hold_q else np.nan

    failed = asymmetry > 0.35
    return {
        "gate": "G6_DIRECTIONAL_HARM_CHECK",
        "status": "FAIL" if failed else "PASS",
        "min_step": min_step,
        "quadrants": quad,
        "reversal_improve_rate_gap": round(asymmetry, 3),
        "counterfactual_ge_0p8_p95": {
            "actual_all_frames": round(share_all_80, 3),
            "freeze_near_burst_median_pm3": round(share_med_80, 3),
            "hold_near_highQ_ref_pm3": round(share_ref_80, 3),
        },
        "rule": (
            "When reversal_improve_rate_gap > 0.35, direction-blind deadband widening or symmetric reversal damping "
            "is FORBIDDEN because it blocks beneficial recovery moves and freezes bias."
        ),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Run 6 automated statistical & telemetry hygiene gates.")
    ap.add_argument("--telemetry-csv", type=Path, default=DEFAULT_TELEMETRY)
    ap.add_argument("--measured-csv", type=Path, default=DEFAULT_MEASURED)
    ap.add_argument("--target-scale-steps", type=float, default=18.9)
    ap.add_argument("--band-hz", type=float, nargs=2, default=(5.0, 7.0))
    ap.add_argument("--n-surrogates", type=int, default=300)
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args()

    if not args.telemetry_csv.exists():
        print(f"ERROR: telemetry CSV not found: {args.telemetry_csv}", file=sys.stderr)
        return 2

    fr = pd.read_csv(args.telemetry_csv, encoding="utf-8-sig")
    meas = pd.read_csv(args.measured_csv, encoding="utf-8-sig") if args.measured_csv and args.measured_csv.exists() else None

    gates = [
        gate_g1_field_hygiene(fr),
        gate_g2_temporal_alignment(fr, meas),
        gate_g3_calibration_residuals(fr, args.target_scale_steps),
        gate_g4_anti_circularity_and_asymmetry(meas),
        gate_g5_spectrum_vs_ar1(fr, args.band_hz[0], args.band_hz[1], args.n_surrogates),
        gate_g6_directional_harm_check(meas),
    ]

    print("=" * 78)
    print("EMPIRICAL & TELEMETRY PRE-PUBLICATION AUDIT GATE REPORT")
    print(f"Telemetry CSV : {args.telemetry_csv}")
    print(f"Measured CSV  : {args.measured_csv if meas is not None else '(not provided)'}")
    print("=" * 78)
    for g in gates:
        print(f"\n[{g['status']}] {g['gate']}")
        for k, v in g.items():
            if k in ("gate", "status"):
                continue
            print(f"  - {k}: {json.dumps(v, ensure_ascii=False)}")

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(gates, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nSaved JSON report -> {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
