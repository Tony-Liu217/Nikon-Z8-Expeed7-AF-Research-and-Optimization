#!/usr/bin/env python3
"""Comprehensive Phase-4 (Track 3A, Dataset_IV_0432, E7AT v5 / Z_8_0432.bin)
statistical, optical-calibration, 4-quadrant counterfactual, foreground-wire hysteresis,
and dynamic-tracking lag analysis.

Strictly enforces Nikon/AGENTS.md §§1-6:
  - G1 Telemetry Hygiene & G2 Temporal Lag Alignment
  - M0 (196NCZ_8): Bidirectional MF optical ground truth & open-loop Grid A residual audit
  - I1 (197NCZ_8): 5 AF-Area modes vs independent MF eye peak, Track 1 gate falsification,
    odd/even split holdout, 4-quadrant directional harm check, & Shadow-S1 counterfactuals
  - I2A (198NCZ_8 + 199 early): Thin black wire foreground occlusion two-stage bistable
    hysteresis (Stage-1 MIN/#0x15DFF hijack vs Stage-2 optical correlator + CNN decoupling)
  - I2B (199NCZ_8 B30-B32): Slow/Fast & Dim/Bright longitudinal motion tracking lag audit
"""
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True

import numpy as np
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / 'data' / 'phase4_e7at_v5_spatial_and_occlusion'


def pct_tuple(s: pd.Series) -> list:
    v = pd.to_numeric(s, errors='coerce').dropna().to_numpy()
    if len(v) == 0:
        return [None, None, None]
    return [round(float(x), 2) for x in np.percentile(v, [5, 50, 95])]


def best_lag_corr(h: np.ndarray, q: np.ndarray, max_lag: int = 6) -> dict:
    best_k, best_r, r0 = 0, 0.0, 0.0
    for k in range(-max_lag, max_lag + 1):
        if k < 0:
            hk, qk = h[:k], q[-k:]
        elif k > 0:
            hk, qk = h[k:], q[:-k]
        else:
            hk, qk = h, q
        m = np.isfinite(hk) & np.isfinite(qk)
        if m.sum() < 10 or np.std(hk[m]) < 1e-6 or np.std(qk[m]) < 1e-6:
            continue
        r = float(np.corrcoef(hk[m], qk[m])[0, 1])
        if k == 0:
            r0 = r
        if abs(r) > abs(best_r):
            best_r, best_k = r, k
    return dict(best_lag=int(best_k), r_at_lag0=round(r0, 4), r_at_best_lag=round(best_r, 4))


def main():
    full = pd.read_csv(DATA_DIR / 'phase4_v5_all2254_measured.csv', low_memory=False)
    df = pd.read_csv(DATA_DIR / 'phase4_v5_frames_cleaned.csv', low_memory=False)
    bdf = pd.read_csv(DATA_DIR / 'phase4_v5_bursts_cleaned.csv', low_memory=False)

    num_cols = [
        'hw_lens_enc', 'h0_at_solver', 't_raw_spatial', 't_avg_temporal', 'raw_drive_target_pos',
        't_cell_eye', 't_cell_win', 't_cell_above', 't_cell_below', 't_shadow_s1',
        'st_cell_eye', 'st_cell_win', 'st_cell_above', 'st_cell_below',
        'eye_col', 'eye_row', 'actual_win_col', 'actual_win_row', 'area_seed_col', 'area_seed_row',
        'win_minus_eye_row', 'win_minus_eye_steps', 'eye_vs_win_overridden', 'grid_cell_overridden',
        's1_reason', 'ipu_subbox_src', 'eye_lt_0xc0', 'eye_strip_overlap', 'dilate_gate_active',
        'pre_smooth_mode', 'f_q8_gate', 'f_lt_2d4', 'q_scaled', 'win_cap', 'jump_bypass',
        'dog_eye128_net', 'dog_eye224_net', 'dog_beak160_net', 'dog_neckbars224_net',
        'dog_chest256_net', 'dog_wing256_net', 'dog_wire_upper_net', 'sobelx_wire_upper_net',
        'dog_afbox_net', 'preview_mean_lum', 'epoch_s',
    ]
    for c in num_cols:
        if c in df.columns:
            df[c] = pd.to_numeric(df[c], errors='coerce')
        if c in full.columns:
            full[c] = pd.to_numeric(full[c], errors='coerce')

    # =========================================================================
    # 1. G1 Telemetry Hygiene & G2 Temporal Alignment (AGENTS.md §3)
    # =========================================================================
    hygiene_cols = [
        'hw_lens_enc', 'h0_at_solver', 't_raw_spatial', 't_avg_temporal', 't_shadow_s1',
        't_cell_eye', 't_cell_win', 't_cell_above', 't_cell_below',
        'st_cell_eye', 'st_cell_win', 's1_reason', 'ipu_subbox_src',
        'eye_lt_0xc0', 'eye_strip_overlap', 'dilate_gate_active', 'pre_smooth_mode',
        'f_q8_gate', 'f_lt_2d4', 'win_cap', 'q_scaled',
    ]
    g1_hygiene = {}
    for c in hygiene_cols:
        s = df[c].dropna()
        vc = s.value_counts()
        dom_val = float(vc.index[0]) if len(vc) else None
        dom_share = round(float(vc.iloc[0] / len(s)), 4) if len(s) else 0.0
        g1_hygiene[c] = dict(
            non_null=int(len(s)),
            n_total=int(len(df)),
            n_unique=int(s.nunique()),
            is_discrete_le5=bool(s.nunique() <= 5),
            dominant_val=dom_val,
            dominant_share=dom_share,
        )

    # G2 Lag check on M0 core sweep & I1 moving bursts (20 fps RAW -> verify peak at lag 0!)
    lag_checks = {}
    for qid in ('Q01', 'Q02', 'Q04', 'Q07', 'Q10', 'Q11', 'Q22'):
        g = df[df.burst_id == qid]
        if len(g) >= 20:
            lag_checks[qid] = best_lag_corr(g.hw_lens_enc.to_numpy(), g.dog_eye128_net.to_numpy())

    # =========================================================================
    # 2. M0 (196NCZ_8): Bidirectional MF Ground Truth & Open-Loop Grid A Audit
    # =========================================================================
    m0 = full[(full.exp_group == 'M0_MF_SWEEP_TRUTH') & (full.reg_ok == True)].copy()
    m0_core = m0[m0.hw_lens_enc.between(-9520, -9120)].copy()
    m0_core['b4'] = (np.round(m0_core.hw_lens_enc / 4.0) * 4).astype(int)

    roi_truth = {}
    for col_n in ('dog_eye128_net', 'dog_eye224_net', 'dog_beak160_net', 'dog_neckbars224_net', 'dog_chest256_net', 'dog_wing256_net'):
        env = m0_core.groupby('b4')[col_n].quantile(0.90).sort_index()
        pk_h = int(env.idxmax())
        pk_q = float(env.max())
        top_s = m0_core[m0_core[col_n] >= 0.80 * pk_q]
        cent = float(np.average(top_s.hw_lens_enc, weights=top_s[col_n]))
        # Compute FWHM on smoothed 4-step P90 envelope
        above_half = env[env >= 0.50 * pk_q]
        fwhm_steps = int(above_half.index.max() - above_half.index.min()) if len(above_half) >= 2 else None
        f2n_s = m0_core[(m0_core.sweep_dir == 'far_to_near') & (m0_core[col_n] >= 0.75 * pk_q)]
        n2f_s = m0_core[(m0_core.sweep_dir == 'near_to_far') & (m0_core[col_n] >= 0.75 * pk_q)]
        roi_truth[col_n] = dict(
            peak_bin_h=pk_h,
            top80_centroid_h=round(cent, 2),
            f2n_centroid_h=round(float(np.average(f2n_s.hw_lens_enc, weights=f2n_s[col_n])), 2),
            n2f_centroid_h=round(float(np.average(n2f_s.hw_lens_enc, weights=n2f_s[col_n])), 2),
            peak_dog_p90=round(pk_q, 2),
            fwhm_steps=fwhm_steps,
        )

    H_EYE_TRUE = -9330.0  # Exact MF bidirectional top-80% optical peak centroid (-9329.80, peak_bin = -9332)
    H_CHEST_TRUE = -9300.0

    # Open-loop Grid A single-cell accuracy across near-focus linear capture window [-9430 .. -9230] (+-100 steps around H_eye_true)
    m0_lin = m0[
        m0.hw_lens_enc.between(H_EYE_TRUE - 100, H_EYE_TRUE + 100)
        & (m0.ipu_subbox_src == 1)
        & (m0.st_cell_eye <= 1)
        & m0.t_cell_eye.notna()
    ].copy()
    err_ceye = m0_lin.t_cell_eye - H_EYE_TRUE
    err_traw = m0_lin.t_raw_spatial - H_EYE_TRUE
    m0_open_loop_cal = dict(
        window_h=[H_EYE_TRUE - 100, H_EYE_TRUE + 100],
        n_frames=int(len(m0_lin)),
        t_cell_eye_err_p05_p50_p95=pct_tuple(err_ceye),
        t_cell_eye_med_abs_err=round(float(err_ceye.abs().median()), 2),
        t_cell_eye_max_abs_err=round(float(err_ceye.abs().max()), 2),
        t_raw_err_p05_p50_p95=pct_tuple(err_traw),
        t_raw_med_abs_err=round(float(err_traw.abs().median()), 2),
    )

    # Build empirical MF optical sharpness lookup curve Q_hat_eye128(H) for counterfactual evaluation!
    env_eye_full = m0.assign(b4=(np.round(m0.hw_lens_enc / 4.0) * 4).astype(int)).groupby('b4')['dog_eye128_net'].quantile(0.90).sort_index()
    grid_h = env_eye_full.index.to_numpy(dtype=float)
    grid_q = np.convolve(env_eye_full.to_numpy(dtype=float), [0.25, 0.5, 0.25], mode='same')
    q_eye_peak_mf = float(grid_q.max())

    def q_hat_from_h(h_arr: np.ndarray) -> np.ndarray:
        return np.interp(h_arr, grid_h, grid_q, left=0.0, right=0.0)

    # =========================================================================
    # 3. I1 (197NCZ_8): 5 AF-Area Modes, Track 1 Gate Check, Odd/Even, 4-Quadrant & Shadow-S1
    # =========================================================================
    i1 = df[df.exp_group == 'I1_AREA_ISOLATION'].copy()
    # Add causal 5-frame smoothed Shadow-S1 trajectory per burst (simulating stock temporal filter fed by Shadow-S1)
    i1['t_shadow_s1_sm5'] = np.nan
    for qid, g in i1.groupby('burst_id', sort=False):
        s1_s = g.t_shadow_s1.rolling(5, min_periods=1).mean()
        i1.loc[g.index, 't_shadow_s1_sm5'] = s1_s

    i1_by_cond = {}
    for cid, g in i1.groupby('condition_id', sort=False):
        dh_stock = g.hw_lens_enc - H_EYE_TRUE
        dh_traw = g.t_raw_spatial - H_EYE_TRUE
        dh_s1 = g.t_shadow_s1 - H_EYE_TRUE
        dh_s1_sm = g.t_shadow_s1_sm5 - H_EYE_TRUE
        med_b = g.groupby('burst_id')['hw_lens_enc'].transform('median') - H_EYE_TRUE
        i1_by_cond[cid] = dict(
            af_area=str(g.af_area_name.iloc[0]),
            n_frames=int(len(g)),
            bursts=sorted(g.burst_id.unique().tolist()),
            af_y_med=round(float(g.af_y.median()), 1),
            H_minus_eye_p05_p50_p95=pct_tuple(dh_stock),
            H_p2p_max_burst=int(g.groupby('burst_id')['hw_lens_enc'].apply(lambda s: s.max() - s.min()).max()),
            H_std_pooled=round(float(dh_stock.std()), 2),
            Traw_minus_eye_p05_p50_p95=pct_tuple(dh_traw),
            ShadowS1_minus_eye_p05_p50_p95=pct_tuple(dh_s1),
            ShadowS1_std_pooled=round(float(dh_s1.std()), 2),
            ShadowS1_sm5_minus_eye_p05_p50_p95=pct_tuple(dh_s1_sm),
            ShadowS1_sm5_std_pooled=round(float(dh_s1_sm.std()), 2),
            share_within_pm15_steps=dict(
                t_raw_spatial=round(float((dh_traw.abs() <= 15).mean()), 4),
                t_shadow_s1=round(float((dh_s1.abs() <= 15).mean()), 4),
                t_shadow_s1_sm5=round(float((dh_s1_sm.abs() <= 15).mean()), 4),
                stock_H=round(float((dh_stock.abs() <= 15).mean()), 4),
                freeze_burst_median=round(float((med_b.abs() <= 15).mean()), 4),
            ),
            share_within_pm10_steps=dict(
                t_raw_spatial=round(float((dh_traw.abs() <= 10).mean()), 4),
                t_shadow_s1=round(float((dh_s1.abs() <= 10).mean()), 4),
                t_shadow_s1_sm5=round(float((dh_s1_sm.abs() <= 10).mean()), 4),
                stock_H=round(float((dh_stock.abs() <= 10).mean()), 4),
                freeze_burst_median=round(float((med_b.abs() <= 10).mean()), 4),
            ),
            win_below_eye_share=round(float((g.win_minus_eye_row > 0).mean()), 4),
            win_above_eye_share=round(float((g.win_minus_eye_row < 0).mean()), 4),
            dog_eye128_med=round(float(g.dog_eye128_net.median()), 2),
            dog_eye128_p10=round(float(g.dog_eye128_net.quantile(0.10)), 2),
        )

    # Pooled 4 Subject-Tracking Modes (Q10..Q17, n=513) vs Single-Point (Q08..Q09, n=150)
    i1_subj = i1[i1.condition_id != 'I1_SinglePoint_Birds'].copy()
    i1_sp = i1[i1.condition_id == 'I1_SinglePoint_Birds'].copy()

    # Odd/Even split check across Q10..Q17 (AGENTS.md §4.1)
    oe_splits_stock_pos = 0
    oe_splits_s1_closer = 0
    for qid, g in i1_subj.groupby('burst_id', sort=False):
        for parity in (0, 1):
            sub = g[g.frame_in_burst % 2 == parity]
            m_st = float((sub.hw_lens_enc - H_EYE_TRUE).median())
            m_s1 = float((sub.t_shadow_s1 - H_EYE_TRUE).median())
            if m_st > 0:
                oe_splits_stock_pos += 1
            if abs(m_s1) < abs(m_st):
                oe_splits_s1_closer += 1

    # Track 1 Diagnostic Gates on Q10..Q17 (n=513)
    drow_pos_sub = i1_subj[i1_subj.win_minus_eye_row > 0]
    drow_zero_sub = i1_subj[i1_subj.win_minus_eye_row == 0]
    drow_neg_sub = i1_subj[i1_subj.win_minus_eye_row < 0]
    track1_gate_verification = dict(
        n_subject_box_frames=int(len(i1_subj)),
        ipu_eye_subbox_frames=int((i1_subj.ipu_subbox_src == 1).sum()),
        eye_lt_0xc0_frames=int((i1_subj.eye_lt_0xc0 == 1).sum()),
        dilate_gate_active_frames=int((i1_subj.dilate_gate_active == 1).sum()),
        eye_strip_overlap_frames=int((i1_subj.eye_strip_overlap == 1).sum()),
        s1_active_frames=int((i1_subj.s1_reason == 0).sum()),
        win_row_gt_eye_row_frames=int(len(drow_pos_sub)),
        win_row_eq_eye_row_frames=int(len(drow_zero_sub)),
        win_row_lt_eye_row_frames=int(len(drow_neg_sub)),
        win_minus_eye_steps_when_row_gt0_p05_p50_p95=pct_tuple(drow_pos_sub.win_minus_eye_steps),
        win_minus_eye_steps_when_row_eq0_p05_p50_p95=pct_tuple(drow_zero_sub.win_minus_eye_steps),
        win_minus_eye_steps_when_row_lt0_p05_p50_p95=pct_tuple(drow_neg_sub.win_minus_eye_steps),
    )

    # Four-Quadrant Action Direction x Reversal Harm Assessment on Q10..Q17 (AGENTS.md §6.2)
    quads = {k: {'n': 0, 'improved': 0} for k in ('far_samedir', 'far_reversal', 'near_samedir', 'near_reversal')}
    s1_supports_far_recovery_n = 0
    s1_supports_far_recovery_tot = 0
    for qid, g in i1_subj.groupby('burst_id', sort=False):
        hs = g.hw_lens_enc.to_numpy()
        qs = g.dog_eye128_net.to_numpy()
        s1s = g.t_shadow_s1.to_numpy()
        prev_sign = 0
        for i in range(1, len(hs)):
            dh = hs[i] - hs[i - 1]
            dq = qs[i] - qs[i - 1]
            if hs[i - 1] > H_EYE_TRUE + 12 and np.isfinite(s1s[i - 1]):
                s1_supports_far_recovery_tot += 1
                if s1s[i - 1] < hs[i - 1] - 4:
                    s1_supports_far_recovery_n += 1
            if abs(dh) < 3:
                continue
            cur_sign = 1 if dh > 0 else -1
            if prev_sign != 0:
                is_rev = (cur_sign != prev_sign)
                q_key = ('near_' if cur_sign > 0 else 'far_') + ('reversal' if is_rev else 'samedir')
                quads[q_key]['n'] += 1
                if dq > 0:
                    quads[q_key]['improved'] += 1
            prev_sign = cur_sign

    for k, v in quads.items():
        v['improve_rate'] = round(v['improved'] / v['n'], 4) if v['n'] > 0 else None

    # Pooled counterfactual comparison on Q10..Q17 (n=513), plus Worst-Drift Wide-C1 subset (Q10..Q11, n=151)
    def cf_block(sub_df: pd.DataFrame) -> dict:
        med_per_b = sub_df.groupby('burst_id')['hw_lens_enc'].transform('median').to_numpy()
        return dict(
            n=int(len(sub_df)),
            stock_Traw_minus_eye_p05_p50_p95=pct_tuple(sub_df.t_raw_spatial - H_EYE_TRUE),
            stock_H_minus_eye_p05_p50_p95=pct_tuple(sub_df.hw_lens_enc - H_EYE_TRUE),
            shadowS1_minus_eye_p05_p50_p95=pct_tuple(sub_df.t_shadow_s1 - H_EYE_TRUE),
            shadowS1_sm5_minus_eye_p05_p50_p95=pct_tuple(sub_df.t_shadow_s1_sm5 - H_EYE_TRUE),
            share_within_pm15_steps_of_eye=dict(
                t_raw_spatial=round(float(((sub_df.t_raw_spatial - H_EYE_TRUE).abs() <= 15).mean()), 4),
                stock_H=round(float(((sub_df.hw_lens_enc - H_EYE_TRUE).abs() <= 15).mean()), 4),
                freeze_burst_median=round(float((np.abs(med_per_b - H_EYE_TRUE) <= 15).mean()), 4),
                shadow_s1_raw=round(float(((sub_df.t_shadow_s1 - H_EYE_TRUE).abs() <= 15).mean()), 4),
                shadow_s1_sm5=round(float(((sub_df.t_shadow_s1_sm5 - H_EYE_TRUE).abs() <= 15).mean()), 4),
            ),
            share_within_pm10_steps_of_eye=dict(
                t_raw_spatial=round(float(((sub_df.t_raw_spatial - H_EYE_TRUE).abs() <= 10).mean()), 4),
                stock_H=round(float(((sub_df.hw_lens_enc - H_EYE_TRUE).abs() <= 10).mean()), 4),
                freeze_burst_median=round(float((np.abs(med_per_b - H_EYE_TRUE) <= 10).mean()), 4),
                shadow_s1_raw=round(float(((sub_df.t_shadow_s1 - H_EYE_TRUE).abs() <= 10).mean()), 4),
                shadow_s1_sm5=round(float(((sub_df.t_shadow_s1_sm5 - H_EYE_TRUE).abs() <= 10).mean()), 4),
            ),
        )

    i1_summary = dict(
        H_eye_true_mf=H_EYE_TRUE,
        H_chest_true_mf=H_CHEST_TRUE,
        odd_even_stock_positive_splits=f'{oe_splits_stock_pos}/16',
        odd_even_s1_closer_to_truth_splits=f'{oe_splits_s1_closer}/16',
        by_condition=i1_by_cond,
        pooled_4_subject_modes=cf_block(i1_subj),
        wide_c1_excursion_subset=cf_block(i1_subj[i1_subj.condition_id == 'I1_WideC1_UpperBody_Birds']),
        single_point_benchmark=cf_block(i1_sp),
        track1_gate_verification=track1_gate_verification,
        four_quadrant_harm_check=quads,
        s1_supports_far_recovery_when_near_biased=dict(
            supported=s1_supports_far_recovery_n,
            total=s1_supports_far_recovery_tot,
            rate=round(s1_supports_far_recovery_n / s1_supports_far_recovery_tot, 4) if s1_supports_far_recovery_tot else None,
        ),
    )

    # =========================================================================
    # 4. I2A (198NCZ_8 + 199 early Q18..Q27): Thin Black Wire Occlusion Hysteresis
    # =========================================================================
    occ = df[df.exp_group == 'I2A_OCCLUSION_WIRE'].copy()
    occ_bursts = []
    for qid, g in occ.groupby('burst_id', sort=False):
        hs = g.hw_lens_enc
        tr = g.t_raw_spatial
        ce = g.t_cell_eye
        st_e = g.st_cell_eye
        stage1_hijack = int(((ce < -200) & (st_e <= 1) & (tr > 50)).sum())
        stage2_optical_trap = int(((hs > 50) & ((ce > 50) | (st_e > 1))).sum())
        occ_bursts.append(dict(
            burst_id=qid,
            raw_burst_id=str(g.raw_burst_id.iloc[0]),
            condition_id=str(g.condition_id.iloc[0]),
            files=f"{g.file.iloc[0]}..{g.file.iloc[-1]}",
            n=int(len(g)),
            H_start=int(hs.iloc[0]),
            H_end=int(hs.iloc[-1]),
            H_med=round(float(hs.median()), 1),
            H_min=int(hs.min()),
            H_max=int(hs.max()),
            share_bird_basin_lt_m480=round(float((hs < -480).mean()), 4),
            share_intermediate_pull_m480_to_0=round(float(((hs >= -480) & (hs <= 0)).mean()), 4),
            share_wire_locked_gt_0=round(float((hs > 0).mean()), 4),
            dog_eye128_med=round(float(g.dog_eye128_net.median()), 2),
            sobelx_wire_upper_med=round(float(g.sobelx_wire_upper_net.median()), 2),
            ipu_src_counts=g.ipu_subbox_src_name.value_counts().to_dict(),
            stage1_spatial_hijack_frames=stage1_hijack,
            stage2_correlator_trap_frames=stage2_optical_trap,
            t_cell_eye_med=round(float(ce.median()), 1) if ce.notna().any() else None,
            t_raw_med=round(float(tr.median()), 1) if tr.notna().any() else None,
        ))

    # =========================================================================
    # 5. I2B (199NCZ_8 Q28..Q30): Dynamic Longitudinal Back-and-Forth Tracking Safety
    # =========================================================================
    dyn = df[df.exp_group == 'I2B_DYNAMIC_MOTION'].copy()
    dyn_bursts = []
    for qid, g in dyn.groupby('burst_id', sort=False):
        g = g.sort_values('frame_in_burst')
        hs = g.hw_lens_enc.to_numpy(dtype=float)
        ts = g.epoch_s.to_numpy(dtype=float)
        tr = g.t_raw_spatial.to_numpy(dtype=float)
        s1 = g.t_shadow_s1.to_numpy(dtype=float)
        vel = np.zeros_like(hs)
        for i in range(1, len(hs)):
            dt = max(0.01, ts[i] - ts[i - 1])
            vel[i] = (hs[i] - hs[i - 1]) / dt
        vel[0] = vel[1] if len(vel) > 1 else 0.0

        diff_s1_tr = pd.Series(s1 - tr)
        app_mask = (vel > 150.0) & np.isfinite(s1) & np.isfinite(tr)
        rec_mask = (vel < -150.0) & np.isfinite(s1) & np.isfinite(tr)
        m_valid = np.isfinite(s1) & np.isfinite(tr)
        r_sync = float(np.corrcoef(s1[m_valid], tr[m_valid])[0, 1]) if m_valid.sum() > 5 else None

        dyn_bursts.append(dict(
            burst_id=qid,
            raw_burst_id=str(g.raw_burst_id.iloc[0]),
            condition_id=str(g.condition_id.iloc[0]),
            n=int(len(g)),
            duration_s=round(float(ts[-1] - ts[0]), 2),
            H_span=[int(hs.min()), int(hs.max())],
            H_p2p=int(hs.max() - hs.min()),
            vel_abs_p50_p95_max_steps_per_s=[
                round(float(np.percentile(np.abs(vel), 50)), 1),
                round(float(np.percentile(np.abs(vel), 95)), 1),
                round(float(np.max(np.abs(vel))), 1),
            ],
            lum_min_max=[round(float(g.preview_mean_lum.min()), 1), round(float(g.preview_mean_lum.max()), 1)],
            s1_active_frames=int((g.s1_reason == 0).sum()),
            s1_active_pct=round(100.0 * float((g.s1_reason == 0).mean()), 1),
            s1_minus_traw_min=round(float(diff_s1_tr.min()), 2),
            s1_minus_traw_all_p05_p50_p95=pct_tuple(diff_s1_tr),
            s1_minus_traw_max=round(float(diff_s1_tr.max()), 2),
            s1_minus_traw_approaching_med=round(float(np.median((s1 - tr)[app_mask])), 2) if app_mask.sum() >= 5 else None,
            s1_minus_traw_receding_med=round(float(np.median((s1 - tr)[rec_mask])), 2) if rec_mask.sum() >= 5 else None,
            approaching_frames=int(app_mask.sum()),
            receding_frames=int(rec_mask.sum()),
            corr_s1_vs_traw_lag0=round(r_sync, 5) if r_sync is not None else None,
            dog_afbox_p10_p50_p90=[round(float(x), 2) for x in np.percentile(g.dog_afbox_net.dropna(), [10, 50, 90])],
        ))

    summary = dict(
        dataset='Phase 4 Track 3A (Dataset_IV_0432, Z_8_0432.bin, E7AT v5)',
        total_raw_frames=int(len(full)),
        retained_clean_frames=int(len(df)),
        clean_bursts=int(len(bdf)),
        g1_telemetry_hygiene=g1_hygiene,
        g2_temporal_lag_checks=lag_checks,
        m0_mf_ground_truth=roi_truth,
        m0_open_loop_grid_a_calibration=m0_open_loop_cal,
        i1_area_and_shadow_s1=i1_summary,
        i2a_black_wire_occlusion=occ_bursts,
        i2b_dynamic_longitudinal_motion=dyn_bursts,
    )

    # Study 2.2 Section 2.3 & 3.4: 2.74x Grid-A Footprint & 3-Factor Mechanism Audit
    from scipy.stats import norm
    scale = 8256.0 / 8160.0
    x0_px, y0_px = 368.0 * scale, 272.0 * scale
    cp_a, cw_a, rp, sh = 128.0 * scale, 256.0 * scale, 288.0 * scale, 96.0 * scale
    i1_sub = df[df.burst_id.between('Q10', 'Q17')].copy()
    col_hits, row_strip_hits, row_exp_hits, ratios = 0, 0, 0, []
    for r in i1_sub.itertuples():
        xb0, xb1 = r.af_x - r.box_w / 2.0, r.af_x + r.box_w / 2.0
        yb0, yb1 = r.af_y - r.box_h / 2.0, r.af_y + r.box_h / 2.0
        hk = [k for k in range(58) if max(xb0, x0_px + k * cp_a) < min(xb1, x0_px + k * cp_a + cw_a)]
        if hk:
            ratios.append(((x0_px + max(hk) * cp_a + cw_a) - (x0_px + min(hk) * cp_a)) / r.box_w)
            if int(r.actual_win_col) in {k // 2 for k in hk}:
                col_hits += 1
        hrs = [rr for rr in range(17) if max(yb0, y0_px + rr * rp) < min(yb1, y0_px + rr * rp + sh)]
        hre = [rr for rr in range(17) if max(yb0, y0_px - sh + rr * rp) < min(yb1, y0_px - sh + rr * rp + rp)]
        if int(r.actual_win_row) in hrs:
            row_strip_hits += 1
        if int(r.actual_win_row) in hre:
            row_exp_hits += 1
    nf = i1_sub[(i1_sub.h0_at_solver + 9330.0).abs() <= 15]
    oof = i1_sub[(i1_sub.h0_at_solver + 9330.0) > 15]
    sp55 = i1_sub[(i1_sub.t_raw_spatial + 9330.0) > 30]
    mu_nf, sd_nf = float((nf.t_cell_eye + 9330.0).mean()), float((nf.t_cell_eye + 9330.0).std())
    summary['study2_2_footprint_and_3factor_audit'] = dict(
        n_i1_subject_frames=int(len(i1_sub)),
        horizontal_width_ratio_median=round(float(np.median(ratios)), 3),
        win_col_in_reconstructed_grida_envelope=f'{col_hits}/{len(i1_sub)} ({100*col_hits/len(i1_sub):.1f}%)',
        win_row_in_primary_0x60_strips=f'{row_strip_hits}/{len(i1_sub)} ({100*row_strip_hits/len(i1_sub):.1f}%)',
        win_row_in_secondary_0x120_rows=f'{row_exp_hits}/{len(i1_sub)} ({100*row_exp_hits/len(i1_sub):.1f}%)',
        spikes_gt30_total=int(len(sp55)),
        spikes_gt30_row_le0=int(((sp55.actual_win_row - sp55.eye_row) <= 0).sum()),
        spikes_gt30_col_le0=int(((sp55.actual_win_col - sp55.eye_col) <= 0).sum()),
        spikes_gt30_col_gt0=int(((sp55.actual_win_col - sp55.eye_col) > 0).sum()),
        near_focus_n=int(len(nf)),
        near_focus_c_eye_mean_std=[round(mu_nf, 2), round(sd_nf, 2)],
        near_focus_c_eye_gt_plus15=int(((nf.t_cell_eye + 9330.0) > 15).sum()),
        near_focus_c_eye_within_pm15_pct=round(100.0 * float(((nf.t_cell_eye + 9330.0).abs() <= 15).mean()), 1),
        parametric_iid_k12_p95_steps=round(float(norm.ppf(0.95 ** (1.0 / 12.0), loc=mu_nf, scale=sd_nf)), 2),
        parametric_iid_k12_prob_gt30=float(1.0 - (norm.cdf(30.0, loc=mu_nf, scale=sd_nf) ** 12)),
        defocused_gt15_n=int(len(oof)),
        defocused_s1_pulls_back_pct=round(100.0 * float((oof.t_shadow_s1 < oof.h0_at_solver - 3).mean()), 1),
    )

    out_json = DATA_DIR / 'phase4_v5_comprehensive_summary.json'
    out_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f'[DONE] Wrote {out_json} ({out_json.stat().st_size} bytes)')
    print('=== QUICK HIGHLIGHTS ===')
    print('M0 Open-Loop Grid A C_eye Error:', json.dumps(m0_open_loop_cal))
    print('I1 Track1 Gates:', json.dumps(track1_gate_verification))
    print('I1 Pooled 4-Mode CF:', json.dumps(i1_summary['pooled_4_subject_modes']))
    print('I1 Wide-C1 CF:', json.dumps(i1_summary['wide_c1_excursion_subset']))
    print('I1 4-Quadrant:', json.dumps(quads))
    print('I2B Dynamic:', json.dumps(dyn_bursts))


if __name__ == '__main__':
    main()
