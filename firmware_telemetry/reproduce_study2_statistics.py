#!/usr/bin/env python3
"""Phase-3 (E7AT v4) + Multi-Campaign Unified Causal, Dynamic Safety & Model A/B Analysis.

Strictly enforces AGENTS.md Red Lines 1-7:
  1. Telemetry field hygiene audit first (cardinality, sentinels, H0 alignment, empirical deadband gate).
  2. Bidirectional MF optical ground-truth anchor (193NCZ_8 all 293 raw frames) — zero circular |H - opt|.
  3. Exact 3-stage additive pipeline decomposition on same-tripod Group A (194NCZ_8, P04-P11):
       (H - H_eye_true) = (T_raw - H_eye_true) + (T_avg - T_raw) + (H - T_avg)
  4. Upstream 29x17 spatial grid override vector ((box_col, box_row) -> (win_col, win_row)) analysis.
  5. Read-only Shadow-S2 counterfactual audit across static (GA/GC), dynamic tracking (GB1: B1a/B1b/B1c),
     and foreground occlusion recovery (GB2: B2).
  6. Reboot-invariant same-tripod A/B evaluation of 04.28 (stock bird CNN) vs 04.29 (PCNNP744_V3).
  7. Lomb-Scargle PSD + 400 AR(1) red-noise surrogates on Phase-3 continuous static bursts.
"""
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True

import numpy as np
import pandas as pd
from scipy import signal, stats

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
DATA_P1 = REPO_ROOT / 'data' / '4.24_official'
DATA_P2 = REPO_ROOT / 'data' / 'phase2_optical_truth_and_isolation'
DATA_P3 = REPO_ROOT / 'data' / 'phase3_e7at_v4_pipeline_and_ab'


def q_list(arr, qs=(0.05, 0.25, 0.50, 0.75, 0.95), ndigits=2):
    a = pd.to_numeric(pd.Series(arr), errors='coerce').dropna().to_numpy(dtype=float)
    if len(a) == 0:
        return [None] * len(qs)
    return [round(float(np.quantile(a, q)), ndigits) for q in qs]


def lomb_ar1_test(t: np.ndarray, x: np.ndarray, band=(5.0, 7.0), n_surr: int = 400, seed: int = 42) -> dict:
    """Lomb-Scargle PSD on true exposure timestamps vs matched AR(1) red-noise surrogates."""
    y = x.astype(float) - float(np.mean(x))
    if len(y) < 15 or np.std(y) < 1e-6:
        return dict(valid=False)
    dt_med = float(np.median(np.diff(t)))
    f_nyq = 0.5 / dt_med if dt_med > 0 else 0.0
    if f_nyq <= band[1]:
        return dict(valid=False, f_nyq=round(f_nyq, 2))
    freqs = np.linspace(0.4, min(9.8, f_nyq * 0.98), 240)
    w = 2.0 * np.pi * freqs
    pgram = signal.lombscargle(t - t[0], y, w, precenter=True, normalize=True)
    tot = float(np.sum(pgram))
    if tot <= 0:
        return dict(valid=False)
    in_band = (freqs >= band[0]) & (freqs <= band[1])
    band_frac = float(np.sum(pgram[in_band]) / tot)
    f_peak = float(freqs[int(np.argmax(pgram))])

    # Estimate lag-1 autocorrelation phi
    phi = float(np.corrcoef(y[:-1], y[1:])[0, 1]) if len(y) > 3 else 0.0
    phi = float(np.clip(phi, -0.98, 0.98))
    rng = np.random.default_rng(seed)
    sigma_e = float(np.std(y) * np.sqrt(max(1e-4, 1.0 - phi ** 2)))
    surr_fracs = np.empty(n_surr, dtype=float)
    n = len(y)
    for si in range(n_surr):
        s = np.empty(n, dtype=float)
        s[0] = rng.normal(0.0, float(np.std(y)))
        eps = rng.normal(0.0, sigma_e, size=n - 1)
        for k in range(1, n):
            s[k] = phi * s[k - 1] + eps[k - 1]
        s -= s.mean()
        pg_s = signal.lombscargle(t - t[0], s, w, precenter=True, normalize=True)
        ts = float(np.sum(pg_s))
        surr_fracs[si] = float(np.sum(pg_s[in_band]) / ts) if ts > 0 else 0.0
    pval = float((np.sum(surr_fracs >= band_frac) + 1.0) / (n_surr + 1.0))
    return dict(
        valid=True,
        n=int(n),
        f_nyq=round(f_nyq, 2),
        ar1_phi=round(phi, 3),
        peak_hz=round(f_peak, 2),
        band_5_7_frac=round(band_frac, 4),
        ar1_p_value=round(pval, 4),
    )


def main():
    all1494 = pd.read_csv(DATA_P3 / 'phase3_v4_all1494_measured.csv', encoding='utf-8-sig')
    df = pd.read_csv(DATA_P3 / 'phase3_v4_frames_cleaned.csv', encoding='utf-8-sig')
    bdf = pd.read_csv(DATA_P3 / 'phase3_v4_bursts_cleaned.csv', encoding='utf-8-sig')

    # Cross-campaign inventory counts (strictly direct observation)
    off_frames = pd.read_csv(DATA_P1 / 'frames_cleaned.csv', encoding='utf-8-sig')
    sup1_all = pd.read_csv(DATA_P2 / 'sup1_all3718_measured.csv', encoding='utf-8-sig')
    sup234 = pd.read_csv(DATA_P2 / 'phase2_sup234_fine_noise_clean.csv', encoding='utf-8-sig')

    campaign_inventory = dict(
        phase1_0424_official_raw=1651,
        phase1_0424_steady_valid=int((off_frames.frame_phase == 'STEADY_VALID').sum()),
        phase2_sup0_raw=15,
        phase2_sup1_raw=int(len(sup1_all)),
        phase2_sup1_retained_nef=536,
        phase2_sup234_raw=1040,
        phase2_sup234_valid=int((~sup234['is_dark'].astype(bool)).sum()),
        phase3_v4_smoke_0426=50,
        phase3_v4_formal_raw=int(len(all1494)),
        phase3_v4_cleaned=int(len(df)),
        phase3_v4_clean_bursts=int(len(bdf)),
        total_formal_captures=int(1651 + 15 + len(sup1_all) + 1040 + len(all1494)),
        total_including_smoke=int(1651 + 15 + len(sup1_all) + 1040 + 50 + len(all1494)),
    )

    # =========================================================================
    # 1. Telemetry Field Hygiene & Hardware Deadband Law Verification
    # =========================================================================
    v4_cols = [
        'hw_lens_enc', 'h0_at_solver', 't_raw_spatial', 't_avg_temporal',
        'drive_target_pos', 't_shadow_s2', 'shadow_delta_steps', 'q_scaled',
        'f_q8_gate', 'win_cap', 'avg_cnt', 'jump_bypass', 'box_col', 'box_row',
        'win_col', 'win_row', 'grid_cell_overridden', 'spatial_sel_branch',
        'bird_latch_bit', 'cand_path', 'cand_b_q_div4096', 'post_mode',
        'dedup_hit_last', 'shadow_s2_held', 'deadband_substate',
    ]
    hygiene = {}
    for c in v4_cols:
        s = df[c]
        nn = s.dropna()
        if nn.dtype == object:
            nn = nn[nn != '']
        vc = nn.value_counts()
        top_val = str(vc.index[0]) if len(vc) else None
        top_pct = round(100.0 * int(vc.iloc[0]) / len(df), 2) if len(vc) else 0.0
        hygiene[c] = dict(
            non_null=int(len(nn)),
            unique=int(nn.nunique()),
            top_value=top_val,
            top_pct_of_all=top_pct,
            discrete_enum_flag=bool(nn.nunique() <= 5),
        )

    # Check H0 vs hw_lens_enc alignment on static AF-C bursts (GA + GC)
    static_afc = df[df.exp_group.isin(['GA_STATIC_3D_BIRD', 'GC_MODEL_AB_COMPARE'])].copy()
    h_diff = (pd.to_numeric(static_afc.hw_lens_enc) - pd.to_numeric(static_afc.h0_at_solver)).abs()
    h0_alignment = dict(
        n_static_afc=int(len(static_afc)),
        abs_diff_quantiles=q_list(h_diff, (0.50, 0.75, 0.90, 0.95, 0.99)),
        exact_zero_pct=round(100.0 * float((h_diff == 0).mean()), 2),
        within_2steps_pct=round(100.0 * float((h_diff <= 2).mean()), 2),
    )

    # Empirical deadband verification: q_scaled vs (h0_at_solver - t_avg_temporal) on active AF-C (db in 0, 1)
    afc_q = df[df.deadband_substate.isin([0, 1])].copy()
    afc_q['h0_n'] = pd.to_numeric(afc_q.h0_at_solver, errors='coerce')
    afc_q['ta_n'] = pd.to_numeric(afc_q.t_avg_temporal, errors='coerce')
    afc_q['qs_n'] = pd.to_numeric(afc_q.q_scaled, errors='coerce')
    afc_q = afc_q.dropna(subset=['h0_n', 'ta_n', 'qs_n'])
    afc_q = afc_q[afc_q.qs_n != 0].copy()
    afc_q['err_steps'] = afc_q.h0_n - afc_q.ta_n
    afc_q['abs_err_steps'] = afc_q.err_steps.abs()
    afc_q['abs_q'] = afc_q.qs_n.abs()
    nonzero_err = afc_q[afc_q.abs_err_steps >= 1]
    q_per_step = nonzero_err.abs_q / nonzero_err.abs_err_steps

    db0_sub = afc_q[afc_q.deadband_substate == 0]
    db1_sub = afc_q[afc_q.deadband_substate == 1]
    deadband_empirical = dict(
        n_q_valid_frames=int(len(afc_q)),
        f_q8_gate_values=df.f_q8_gate.value_counts().to_dict(),
        firmware_gate_constant_hex='0x0F00 (3840)',
        q_per_step_quantiles=q_list(q_per_step, (0.05, 0.25, 0.50, 0.75, 0.95), 1),
        db0_max_abs_q=int(db0_sub.abs_q.max()) if len(db0_sub) else None,
        db0_max_abs_steps=int(db0_sub.abs_err_steps.max()) if len(db0_sub) else None,
        db1_min_abs_q=int(db1_sub.abs_q.min()) if len(db1_sub) else None,
        db1_min_abs_steps=int(db1_sub.abs_err_steps.min()) if len(db1_sub) else None,
        gate_0xF00_exact_separation_pct=round(
            100.0 * float(((afc_q.abs_q > 0xF00) == (afc_q.deadband_substate == 1)).mean()), 2
        ),
    )

    # =========================================================================
    # 2. Same-Tripod Bidirectional MF Ground Truth (193NCZ_8, all 293 raw frames)
    # =========================================================================
    g0_raw = all1494[(all1494.exp_group == 'G0_MF_SWEEP_ANCHOR') & all1494.reg_ok].copy()
    g0_raw['hw_n'] = pd.to_numeric(g0_raw.hw_lens_enc, errors='coerce')
    g0_win = g0_raw[g0_raw.hw_n.between(-10960, -10640)].copy()
    g0_win['b4'] = (np.round(g0_win.hw_n / 4.0) * 4).astype(int)

    mf_planes = {}
    for col_n in ('dog_eye128_net', 'dog_eye224_net', 'dog_headrear224_net', 'dog_chest256_net', 'dog_wing256_net'):
        env = g0_win.groupby('b4')[col_n].quantile(0.90).sort_index()
        pk_bin = int(env.idxmax())
        pk_val = float(env.max())
        top85 = g0_win[g0_win[col_n] >= 0.85 * pk_val]
        cent85 = float(np.average(top85.hw_n, weights=top85[col_n])) if len(top85) else float(pk_bin)
        # FWHM on 8-step smoothed envelope
        g0_win['b8'] = (np.round(g0_win.hw_n / 8.0) * 8).astype(int)
        env8 = g0_win.groupby('b8')[col_n].quantile(0.90).sort_index()
        above_half = env8[env8 >= 0.50 * float(env8.max())]
        fwhm = int(above_half.index.max() - above_half.index.min()) if len(above_half) >= 2 else None
        # Directional peaks (far_to_near vs near_to_far)
        dir_peaks = {}
        for sdir in ('far_to_near', 'near_to_far'):
            sd_sub = g0_win[g0_win.sweep_dir == sdir]
            if len(sd_sub) >= 5:
                s_env = sd_sub.groupby('b8')[col_n].quantile(0.90)
                s_top = sd_sub[sd_sub[col_n] >= 0.80 * float(s_env.max())]
                dir_peaks[sdir] = dict(
                    n_core=int(len(sd_sub)),
                    peak_bin8=int(s_env.idxmax()),
                    top80_centroid=round(float(np.average(s_top.hw_n, weights=s_top[col_n])), 1),
                    max_val=round(float(s_env.max()), 2),
                )
        mf_planes[col_n] = dict(
            peak_bin4=pk_bin,
            top85_centroid=round(cent85, 1),
            peak_dog_net=round(pk_val, 2),
            fwhm_steps_approx=fwhm,
            directional=dir_peaks,
        )

    H_EYE_TRUE = float(mf_planes['dog_eye128_net']['peak_bin4'])      # -10812.0
    EYE_MF_MAX = float(mf_planes['dog_eye128_net']['peak_dog_net'])   # 205.5

    # =========================================================================
    # 3. Exact 3-Stage Additive Pipeline Decomposition on Group A (194NCZ_8)
    # =========================================================================
    ga = df[df.exp_group == 'GA_STATIC_3D_BIRD'].copy()
    for c in ('hw_lens_enc', 'h0_at_solver', 't_raw_spatial', 't_avg_temporal', 't_shadow_s2'):
        ga[c] = pd.to_numeric(ga[c], errors='coerce')
    ga['d_total'] = ga.hw_lens_enc - H_EYE_TRUE
    ga['d_spatial'] = ga.t_raw_spatial - H_EYE_TRUE
    ga['d_temporal'] = ga.t_avg_temporal - ga.t_raw_spatial
    ga['d_servo'] = ga.hw_lens_enc - ga.t_avg_temporal
    ga['d_shadow_vs_eye'] = ga.t_shadow_s2 - H_EYE_TRUE
    ga['eye_rel_mf'] = ga.dog_eye128_net / EYE_MF_MAX

    ga_decomp = {}
    for cid, grp in ga.groupby('condition_id', sort=False):
        v = grp.dropna(subset=['t_raw_spatial', 't_avg_temporal', 'hw_lens_enc'])
        tr_iqr = float(v.t_raw_spatial.quantile(0.75) - v.t_raw_spatial.quantile(0.25))
        ta_iqr = float(v.t_avg_temporal.quantile(0.75) - v.t_avg_temporal.quantile(0.25))
        tr_diff_std = float(v.groupby('burst_id').t_raw_spatial.diff().dropna().std())
        ta_diff_std = float(v.groupby('burst_id').t_avg_temporal.diff().dropna().std())
        ga_decomp[cid] = dict(
            bursts=sorted(grp.burst_id.unique().tolist()),
            n_frames=int(len(grp)),
            n_valid_tap1=int(len(v)),
            af_area=str(grp.af_area_name.iloc[0]),
            subject_detect=str(grp.subject_detect.iloc[0]),
            d_total_q05_25_50_75_95=q_list(grp.d_total),
            d_spatial_q05_25_50_75_95=q_list(v.d_spatial),
            d_temporal_q05_25_50_75_95=q_list(v.d_temporal),
            d_servo_q05_25_50_75_95=q_list(v.d_servo),
            d_shadow_q05_25_50_75_95=q_list(grp.d_shadow_vs_eye),
            t_raw_step_diff_std=round(tr_diff_std, 2),
            t_avg_step_diff_std=round(ta_diff_std, 2),
            t_raw_iqr=round(tr_iqr, 2),
            t_avg_iqr=round(ta_iqr, 2),
            grid_override_pct=round(100.0 * float((grp.grid_cell_overridden == 1).mean()), 1),
            win_cap_median=round(float(pd.to_numeric(grp.win_cap, errors='coerce').median()), 1),
            eye128_dog_q10_50_90=q_list(grp.dog_eye128_net, (0.10, 0.50, 0.90)),
            eye128_rel_mf_q10_50_90=q_list(grp.eye_rel_mf, (0.10, 0.50, 0.90), 3),
            chest256_dog_median=round(float(grp.dog_chest256_net.median()), 2),
            headrear224_dog_median=round(float(grp.dog_headrear224_net.median()), 2),
        )

    # =========================================================================
    # 4. Upstream 29x17 Spatial Grid Override Vector Analysis
    # =========================================================================
    grid_summary = {}
    for egrp in ('GA_STATIC_3D_BIRD', 'GB1_DYNAMIC_TRACKING', 'GB2_OCCLUSION_RECOVERY', 'GC_MODEL_AB_COMPARE'):
        sub = df[df.exp_group == egrp].copy()
        for c in ('box_col', 'box_row', 'win_col', 'win_row', 't_raw_spatial', 'h0_at_solver'):
            sub[c] = pd.to_numeric(sub[c], errors='coerce')
        valid_g = sub[(sub.box_col < 31) & (sub.win_col < 31) & (sub.box_row < 31) & (sub.win_row < 31)].copy()
        valid_g['d_col'] = valid_g.win_col - valid_g.box_col
        valid_g['d_row'] = valid_g.win_row - valid_g.box_row
        valid_g['pull'] = valid_g.t_raw_spatial - valid_g.h0_at_solver
        top_pairs = (
            valid_g.assign(pair=valid_g.apply(
                lambda r: f"({int(r.box_col)},{int(r.box_row)})->({int(r.win_col)},{int(r.win_row)})", axis=1
            ))
            .pair.value_counts()
            .head(8)
            .to_dict()
        )
        ov1 = valid_g[valid_g.grid_cell_overridden == 1]
        ov0 = valid_g[valid_g.grid_cell_overridden == 0]
        per_burst_uniq_win = [
            int(len(b[['win_col', 'win_row']].drop_duplicates())) for _, b in valid_g.groupby('burst_id')
        ]
        per_burst_uniq_box = [
            int(len(b[['box_col', 'box_row']].drop_duplicates())) for _, b in valid_g.groupby('burst_id')
        ]
        grid_summary[egrp] = dict(
            n_valid_grid=int(len(valid_g)),
            override_frames=int(len(ov1)),
            override_pct=round(100.0 * len(ov1) / max(1, len(valid_g)), 1),
            per_burst_unique_box_cells=per_burst_uniq_box,
            per_burst_unique_win_cells=per_burst_uniq_win,
            d_col_vc=ov1.d_col.astype(int).value_counts().head(6).to_dict() if len(ov1) else {},
            d_row_vc=ov1.d_row.astype(int).value_counts().head(6).to_dict() if len(ov1) else {},
            top_box_to_win_pairs=top_pairs,
            spatial_sel_vc=valid_g.spatial_sel_name.value_counts().to_dict(),
            cand_path_vc=valid_g.cand_path_name.value_counts().to_dict(),
            bird_latch_pct=round(100.0 * float((valid_g.bird_latch_bit == 1).mean()), 1),
            ov1_pull_median=round(float(ov1.pull.median()), 2) if ov1.pull.notna().any() else None,
            ov0_pull_median=round(float(ov0.pull.median()), 2) if ov0.pull.notna().any() else None,
        )

    # Export audit-gate-compatible view of Phase-3 static AF-C bursts (GA + GC, 425 frames)
    audit_df = static_afc.copy()
    audit_df['frame_phase'] = 'STEADY_VALID'
    audit_df['hw_lens_enc_clean'] = pd.to_numeric(audit_df.hw_lens_enc, errors='coerce')
    audit_df['h'] = audit_df['hw_lens_enc_clean']
    audit_df['frame'] = pd.to_numeric(audit_df.frame_in_burst, errors='coerce')
    audit_df['tg'] = pd.to_numeric(audit_df.dog_eye128_net, errors='coerce')
    audit_df['tg_rel'] = audit_df['tg'] / audit_df.groupby('burst_id')['tg'].transform(lambda s: max(1e-6, float(s.quantile(0.95))))
    audit_view_path = DATA_P3 / 'phase3_v4_static_audit_view.csv'
    audit_df.to_csv(audit_view_path, index=False, encoding='utf-8-sig')

    # Also check directional 4-quadrant harm on Phase-3 static bird bursts (GA + GC)
    dir_moves = []
    for pid, grp in static_afc.groupby('burst_id', sort=False):
        g = grp.sort_values('frame_in_burst').reset_index(drop=True)
        h = pd.to_numeric(g.hw_lens_enc).to_numpy(dtype=float)
        q = pd.to_numeric(g.dog_eye128_net).to_numpy(dtype=float)
        prev_sign = 0
        for i in range(1, len(g)):
            dh = h[i] - h[i - 1]
            dq = q[i] - q[i - 1]
            if abs(dh) >= 3 and np.isfinite(dq):
                sgn = 1 if dh > 0 else -1
                is_rev = (prev_sign != 0 and sgn != prev_sign)
                dir_moves.append(dict(burst_id=pid, dh=dh, dq=dq, dir='near(+)' if sgn > 0 else 'far(-)', rev=is_rev))
                prev_sign = sgn
    dmdf = pd.DataFrame(dir_moves)
    phase3_4quad = {}
    if len(dmdf):
        for (dr, rv), sub in dmdf.groupby(['dir', 'rev']):
            key = f"{dr}_{'reversal' if rv else 'same_dir'}"
            phase3_4quad[key] = dict(
                n=int(len(sub)),
                improve_cnt=int((sub.dq > 0).sum()),
                improve_pct=round(100.0 * float((sub.dq > 0).mean()), 1),
                median_dq=round(float(sub.dq.median()), 2),
            )

    # =========================================================================
    # 5. Shadow-S2 Counterfactual Audit: Static vs Dynamic Tracking vs Occlusion
    # =========================================================================
    # 5a. Static bursts where shadow_s2_held == 1: what happened on the next frame when real camera moved near-ward?
    s2_static_events = []
    for pid, grp in static_afc.groupby('burst_id', sort=False):
        g = grp.sort_values('frame_in_burst').reset_index(drop=True)
        for i in range(len(g)):
            if int(g.shadow_s2_held.iloc[i]) == 1:
                h_cur = float(g.hw_lens_enc.iloc[i])
                q_cur = float(g.dog_eye128_net.iloc[i])
                t_drv = float(pd.to_numeric(g.drive_target_pos.iloc[i], errors='coerce'))
                h0_cur = float(g.h0_at_solver.iloc[i])
                dq_next = float(g.dog_eye128_net.iloc[i + 1] - q_cur) if i + 1 < len(g) else np.nan
                dh_next = float(g.hw_lens_enc.iloc[i + 1] - h0_cur) if i + 1 < len(g) else np.nan
                s2_static_events.append(dict(
                    burst_id=pid, frame=int(g.frame_in_burst.iloc[i]),
                    cmd_near_steps=t_drv - h0_cur, dh_realized=dh_next, dq_realized=dq_next,
                ))
    s2_ev_df = pd.DataFrame(s2_static_events)

    # 5b. Dynamic tracking safety gate (P12-P15: B1a approach, B1b recede, B1c oscillate)
    gb1 = df[df.exp_group == 'GB1_DYNAMIC_TRACKING'].copy()
    dynamic_safety = {}
    for pid, grp in gb1.groupby('burst_id', sort=False):
        g = grp.sort_values('frame_in_burst').reset_index(drop=True)
        hs = pd.to_numeric(g.hw_lens_enc).to_numpy(dtype=float)
        ts = pd.to_numeric(g.epoch_s).to_numpy(dtype=float)
        h0s = pd.to_numeric(g.h0_at_solver).to_numpy(dtype=float)
        tdrv = pd.to_numeric(g.drive_target_pos, errors='coerce').to_numpy(dtype=float)
        tsh = pd.to_numeric(g.t_shadow_s2, errors='coerce').to_numpy(dtype=float)
        held = (pd.to_numeric(g.shadow_s2_held, errors='coerce') == 1).to_numpy()
        sh_m16 = pd.to_numeric(g.shadow_hold_cnt_mod16, errors='coerce').fillna(0).astype(int).to_numpy()
        cum_holds = int(held[0]) + sum((int(sh_m16[i]) - int(sh_m16[i - 1])) & 0xF for i in range(1, len(sh_m16)))

        vel_fps = np.diff(hs) / np.maximum(0.01, np.diff(ts))
        # Effective Nikon target vs Shadow-S2 target on every frame
        t_eff = np.where(np.isfinite(tdrv) & g.deadband_substate.isin([1, 2, 3, 4, 5]), tdrv, h0s)
        s2_lag_steps = t_eff - tsh  # >0 means Shadow-S2 held back a near-ward step by this many steps on that tick
        db_vc = g.deadband_substate_name.value_counts().to_dict()

        dynamic_safety[pid] = dict(
            condition_id=str(g.condition_id.iloc[0]),
            frames=int(len(g)),
            duration_s=round(float(ts[-1] - ts[0]), 2),
            h_start=int(hs[0]),
            h_end=int(hs[-1]),
            h_net_travel=int(hs[-1] - hs[0]),
            h_p2p=int(hs.max() - hs.min()),
            vel_steps_per_s_q10_50_90=q_list(vel_fps, (0.10, 0.50, 0.90), 1),
            deadband_substate_counts=db_vc,
            captured_s2_held_frames=int(held.sum()),
            captured_s2_held_pct=round(100.0 * float(held.mean()), 1),
            cumulative_solver_s2_holds=int(cum_holds),
            s2_single_tick_hold_steps_on_held=q_list(s2_lag_steps[held], (0.25, 0.50, 0.75, 0.95), 1) if held.any() else [],
            max_consecutive_captured_holds=int(
                max((len(list(grp_k)) for k, grp_k in __import__('itertools').groupby(held) if k), default=0)
            ),
            afbox_dog_q10_50_90=q_list(g.dog_afbox_net, (0.10, 0.50, 0.90), 1),
        )

    # 5c. Foreground occlusion & recovery (P16-P19, B2)
    gb2 = df[df.exp_group == 'GB2_OCCLUSION_RECOVERY'].copy()
    occlusion_summary = {}
    for pid, grp in gb2.groupby('burst_id', sort=False):
        g = grp.sort_values('frame_in_burst').reset_index(drop=True)
        hs = pd.to_numeric(g.hw_lens_enc).to_numpy(dtype=float)
        ts = pd.to_numeric(g.epoch_s).to_numpy(dtype=float)
        bw = pd.to_numeric(g.box_w).to_numpy(dtype=float)
        held = (pd.to_numeric(g.shadow_s2_held, errors='coerce') == 1).to_numpy()
        tdrv = pd.to_numeric(g.drive_target_pos, errors='coerce').to_numpy(dtype=float)
        h0s = pd.to_numeric(g.h0_at_solver).to_numpy(dtype=float)

        # Baseline bird focus = median of frames with tight eye box (bw <= 260)
        eye_mask = (bw > 0) & (bw <= 260)
        h_base = float(np.median(hs[eye_mask])) if eye_mask.any() else float(np.median(hs))
        excur_mask = (hs - h_base) > 35.0  # hijacked toward foreground (>+35 steps nearer than bird baseline)

        # Count distinct excursion episodes and recovery duration
        episodes = []
        in_ep = False
        ep_start = 0
        for i in range(len(hs)):
            if excur_mask[i] and not in_ep:
                in_ep = True
                ep_start = i
            elif (not excur_mask[i]) and in_ep:
                in_ep = False
                pk_idx = ep_start + int(np.argmax(hs[ep_start:i]))
                rec_dt_ms = round(1000.0 * float(ts[i] - ts[pk_idx]), 1)
                episodes.append(dict(
                    start_frame=int(ep_start),
                    peak_frame=int(pk_idx),
                    recovered_frame=int(i),
                    excursion_frames=int(i - ep_start),
                    peak_near_jump_steps=round(float(hs[pk_idx] - h_base), 1),
                    peak_to_recovery_ms=rec_dt_ms,
                ))
        if in_ep:
            pk_idx = ep_start + int(np.argmax(hs[ep_start:]))
            episodes.append(dict(
                start_frame=int(ep_start), peak_frame=int(pk_idx), recovered_frame=None,
                excursion_frames=int(len(hs) - ep_start),
                peak_near_jump_steps=round(float(hs[pk_idx] - h_base), 1),
                peak_to_recovery_ms=None,
            ))

        # Check far-ward recovery drives (tdrv - h0s < 0): did Shadow-S2 EVER block a far-ward recovery drive?
        far_drives = np.isfinite(tdrv) & ((tdrv - h0s) < 0)
        far_blocked = int((far_drives & held).sum())

        occlusion_summary[pid] = dict(
            frames=int(len(g)),
            h_bird_baseline=round(h_base, 1),
            max_near_hijack_steps=round(float(hs.max() - h_base), 1),
            hijacked_frames_gt35=int(excur_mask.sum()),
            tight_eye_box_pct=round(100.0 * float(eye_mask.mean()), 1),
            episodes=episodes,
            far_ward_recovery_drives=int(far_drives.sum()),
            far_ward_drives_blocked_by_s2=far_blocked,
            near_ward_s2_holds_captured=int(held.sum()),
            eye128_dog_on_baseline_med=round(float(g.loc[~excur_mask, 'dog_eye128_net'].median()), 2) if (~excur_mask).any() else None,
            eye128_dog_during_hijack_med=round(float(g.loc[excur_mask, 'dog_eye128_net'].median()), 2) if excur_mask.any() else None,
        )

    # =========================================================================
    # 6. Same-Tripod 04.28 (Stock Bird CNN) vs 04.29 (PCNNP744_V3) A/B Analysis
    # =========================================================================
    gc = df[df.exp_group == 'GC_MODEL_AB_COMPARE'].copy()
    for c in ('hw_lens_enc', 'h0_at_solver', 't_raw_spatial', 't_avg_temporal'):
        gc[c] = pd.to_numeric(gc[c], errors='coerce')
    # Within-burst centered H (H - burst_P05_far_floor and H - burst_median)
    gc['h_minus_burst_med'] = gc.hw_lens_enc - gc.groupby('burst_id').hw_lens_enc.transform('median')
    gc['h_minus_burst_p05'] = gc.hw_lens_enc - gc.groupby('burst_id').hw_lens_enc.transform(lambda s: s.quantile(0.05))
    gc['spatial_pull'] = gc.t_raw_spatial - gc.h0_at_solver

    model_ab = {}
    for cid, grp in gc.groupby('condition_id', sort=False):
        bw = pd.to_numeric(grp.box_w)
        eye_lock = (bw > 0) & (bw <= 260)
        # Per-burst dispersion medians
        b_iqrs = [float(b.hw_lens_enc.quantile(0.75) - b.hw_lens_enc.quantile(0.25)) for _, b in grp.groupby('burst_id')]
        b_p2ps = [int(b.hw_lens_enc.max() - b.hw_lens_enc.min()) for _, b in grp.groupby('burst_id')]
        model_ab[cid] = dict(
            firmware=str(grp.firmware.iloc[0]),
            af_area=str(grp.af_area_name.iloc[0]),
            bursts=sorted(grp.burst_id.unique().tolist()),
            n_frames=int(len(grp)),
            tight_eye_box_pct=round(100.0 * float(eye_lock.mean()), 1),
            af_box_wh_median=f"{int(grp.box_w.median())}x{int(grp.box_h.median())}",
            af_x_std_px=round(float(grp.af_x.std()), 1),
            af_y_std_px=round(float(grp.af_y.std()), 1),
            burst_h_iqr_list=[round(x, 1) for x in b_iqrs],
            burst_h_p2p_list=b_p2ps,
            h_above_p05_q50_90_95=q_list(grp.h_minus_burst_p05, (0.50, 0.90, 0.95)),
            spatial_pull_q10_50_90=q_list(grp.spatial_pull, (0.10, 0.50, 0.90)),
            grid_override_pct=round(100.0 * float((grp.grid_cell_overridden == 1).mean()), 1),
            db1_drive_pct=round(100.0 * float((grp.deadband_substate == 1).mean()), 1),
            dog_eye128_q10_50_90=q_list(grp.dog_eye128_net, (0.10, 0.50, 0.90)),
            dog_eye224_q10_50_90=q_list(grp.dog_eye224_net, (0.10, 0.50, 0.90)),
            dog_chest256_median=round(float(grp.dog_chest256_net.median()), 2),
            dog_afbox_q10_50_90=q_list(grp.dog_afbox_net, (0.10, 0.50, 0.90)),
        )

    # Pairwise reboot-invariant optical sharpness comparison (Wide-L: C1 vs C3; Wide-C1: C2 vs C4)
    ab_tests = {}
    for label, c_stock, c_opt in [
        ('WideL_0428_vs_0429', 'C1_0428_StockModel_WideL', 'C3_0429_OptBirdV3_WideL'),
        ('WideC1_0428_vs_0429', 'C2_0428_StockModel_WideC1', 'C4_0429_OptBirdV3_WideC1'),
    ]:
        s_a = gc.loc[gc.condition_id == c_stock, 'dog_eye128_net'].dropna().to_numpy()
        s_b = gc.loc[gc.condition_id == c_opt, 'dog_eye128_net'].dropna().to_numpy()
        u_stat, p_val = stats.mannwhitneyu(s_a, s_b, alternative='two-sided')
        ab_tests[label] = dict(
            n_0428=int(len(s_a)),
            n_0429=int(len(s_b)),
            med_0428=round(float(np.median(s_a)), 2),
            med_0429=round(float(np.median(s_b)), 2),
            diff_0429_minus_0428=round(float(np.median(s_b) - np.median(s_a)), 2),
            pct_diff=round(100.0 * float(np.median(s_b) - np.median(s_a)) / float(np.median(s_a)), 2),
            mannwhitney_p=round(float(p_val), 4),
        )

    # =========================================================================
    # 7. Lomb-Scargle PSD vs AR(1) Red Noise on Phase-3 Static Bursts (n >= 17)
    # =========================================================================
    psd_results = {}
    for pid, grp in static_afc.groupby('burst_id', sort=False):
        g = grp.sort_values('frame_in_burst')
        t = pd.to_numeric(g.epoch_s).to_numpy(dtype=float)
        h = pd.to_numeric(g.hw_lens_enc).to_numpy(dtype=float)
        res_p = lomb_ar1_test(t, h, band=(5.0, 7.0), n_surr=400, seed=100 + len(psd_results))
        if res_p.get('valid'):
            psd_results[pid] = res_p

    sig_5_7 = sum(1 for v in psd_results.values() if v['ar1_p_value'] < 0.05)

    out = dict(
        campaign_inventory=campaign_inventory,
        v4_field_hygiene=hygiene,
        h0_alignment=h0_alignment,
        deadband_empirical=deadband_empirical,
        mf_193_ground_truth=mf_planes,
        group_a_3stage_decomposition=ga_decomp,
        upstream_29x17_grid_override=grid_summary,
        phase3_static_4quadrant_harm=phase3_4quad,
        shadow_s2_static_events=dict(
            total_captured_held_frames=int(len(s2_ev_df)),
            next_frame_degraded_eye_cnt=int((s2_ev_df.dq_realized.dropna() < 0).sum()) if len(s2_ev_df) else 0,
            next_frame_valid_cnt=int(s2_ev_df.dq_realized.notna().sum()) if len(s2_ev_df) else 0,
            next_frame_degraded_eye_pct=round(
                100.0 * float((s2_ev_df.dq_realized.dropna() < 0).mean()), 1
            ) if len(s2_ev_df) and s2_ev_df.dq_realized.notna().any() else None,
            median_cmd_near_steps=round(float(s2_ev_df.cmd_near_steps.median()), 1) if len(s2_ev_df) else None,
            median_realized_dq=round(float(s2_ev_df.dq_realized.median()), 2) if len(s2_ev_df) else None,
        ),
        dynamic_tracking_safety_gb1=dynamic_safety,
        occlusion_recovery_gb2=occlusion_summary,
        model_ab_0428_vs_0429_gc=model_ab,
        model_ab_mannwhitney=ab_tests,
        phase3_static_lomb_ar1=dict(
            tested_bursts=len(psd_results),
            significant_5_7hz_p_lt_005=sig_5_7,
            min_p_value=min((v['ar1_p_value'] for v in psd_results.values()), default=None),
            per_burst=psd_results,
        ),
    )

    out_path = DATA_P3 / 'phase3_v4_comprehensive_summary.json'
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f'[OK] Wrote {out_path} ({out_path.stat().st_size} bytes)')
    print('\n=== Key Highlights ===')
    print('Campaign inventory:', json.dumps(campaign_inventory, ensure_ascii=False))
    print('H0 alignment:', json.dumps(h0_alignment, ensure_ascii=False))
    print('Empirical deadband:', json.dumps(deadband_empirical, ensure_ascii=False))
    print('Group A 3-stage decomposition:')
    for k, v in ga_decomp.items():
        print(f"  {k}: total={v['d_total_q05_25_50_75_95']} | spatial={v['d_spatial_q05_25_50_75_95']} | "
              f"temporal={v['d_temporal_q05_25_50_75_95']} | servo={v['d_servo_q05_25_50_75_95']} | "
              f"grid_ov={v['grid_override_pct']}% | eye_rel_mf={v['eye128_rel_mf_q10_50_90']}")
    print('Grid override summary:')
    for k, v in grid_summary.items():
        print(f"  {k}: ov={v['override_frames']}/{v['n_valid_grid']} ({v['override_pct']}%) d_row={v['d_row_vc']} top={list(v['top_box_to_win_pairs'].items())[:4]}")
    print('Phase-3 4-quadrant harm:', json.dumps(phase3_4quad, ensure_ascii=False))
    print('Shadow-S2 static events:', json.dumps(out['shadow_s2_static_events'], ensure_ascii=False))
    print('Dynamic safety GB1:')
    for k, v in dynamic_safety.items():
        print(f"  {k} ({v['condition_id']}): travel={v['h_net_travel']} vel={v['vel_steps_per_s_q10_50_90']} "
              f"held={v['captured_s2_held_frames']}/{v['frames']} ({v['captured_s2_held_pct']}%) max_consec={v['max_consecutive_captured_holds']} db={v['deadband_substate_counts']}")
    print('Occlusion GB2:')
    for k, v in occlusion_summary.items():
        print(f"  {k}: max_hijack=+{v['max_near_hijack_steps']} far_drives={v['far_ward_recovery_drives']} far_blocked_by_s2={v['far_ward_drives_blocked_by_s2']} eps={len(v['episodes'])}")
    print('Model A/B tests:', json.dumps(ab_tests, ensure_ascii=False))
    print('Lomb-Scargle AR(1):', f"sig_5_7={sig_5_7}/{len(psd_results)}, min_p={out['phase3_static_lomb_ar1']['min_p_value']}")


if __name__ == '__main__':
    main()
