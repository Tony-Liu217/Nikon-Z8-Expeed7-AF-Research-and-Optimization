#!/usr/bin/env python3
"""Organize, clean, and classify the 04.24 official AF telemetry dataset (read-only on raw files).

Produces under data/4.24_official/ (or --out-dir):
  - frames_cleaned.csv    : All 1,651 frames with cleaned telemetry, sharpness, phase tags, and group labels
  - bursts_cleaned.csv    : All 34 bursts with raw & cleaned steady-state metrics and metadata profile
  - cleaning_manifest.json: Reproducible audit log of all cleaning rules and affected frames
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import json
import math
from pathlib import Path
import statistics
import sys

sys.dont_write_bytecode = True

THIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parent
sys.path.insert(0, str(THIS_DIR))
import af_telemetry_decode as dec


CONFIRMED_GROUPS = {
    'B01': ('L0', 'L0_500PF_AFS_StaticBaseline', 'CONFIRMED', 'Fixed_Calib_Target', '500PF+FTZ 固定标靶 AF-S 单点锁焦零点基线 第1组 (三脚架, VR=Normal)'),
    'B02': ('L0', 'L0_500PF_AFS_StaticBaseline', 'CONFIRMED', 'Fixed_Calib_Target', '500PF+FTZ 固定标靶 AF-S 单点锁焦零点基线 第2组 (三脚架, VR=Normal)'),
    'B03': ('L1', 'L1_500PF_AFC_SinglePoint_FixedTarget', 'CONFIRMED', 'Fixed_Calib_Target', '500PF+FTZ 固定标靶 AF-C 单点失焦抓焦 (+2785 -> -94, 三脚架, VR=Normal)'),
    'B04': ('L1', 'L1_500PF_AFC_SinglePoint_FixedTarget', 'CONFIRMED', 'Fixed_Calib_Target', '500PF+FTZ 固定标靶 AF-C 单点失焦抓焦 (+754 -> -86, 三脚架, VR=Normal)'),
    'B05': ('L1', 'L1_500PF_AFC_SinglePoint_FixedTarget', 'CONFIRMED', 'Fixed_Calib_Target', '500PF+FTZ 固定标靶 AF-C 单点反向失焦抓焦 (-1208 -> -93, 三脚架, VR=Normal)'),
    'B06': ('L2', 'L2_500PF_AFC_Birds_Unoccluded', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡干净鸟靶 Wide-C1+Birds a3=2/Erratic 第1组 (VR=Normal)'),
    'B07': ('L2', 'L2_500PF_AFC_Birds_Unoccluded', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡干净鸟靶 Wide-C1+Birds a3=2/Erratic 第2组 (VR=Normal)'),
    'B08': ('L3', 'L3_500PF_AFC_Birds_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡鸟靶 Wide-C1+Birds a3=2/Erratic 第1组 (VR=Normal)'),
    'B09': ('L3', 'L3_500PF_AFC_Birds_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡鸟靶 Wide-C1+Birds a3=2/Erratic 第2组 (中途抢焦至+328, VR=Normal)'),
    'B10': ('L4a', 'L4a_500PF_a3_1_Erratic_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡 Wide-C1+Birds a3=1(Quick)/Erratic 第1组 (VR=Normal)'),
    'B11': ('L4a', 'L4a_500PF_a3_1_Erratic_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡 Wide-C1+Birds a3=1(Quick)/Erratic 第2组 (大框518px, VR=Normal)'),
    'B12': ('L4b', 'L4b_500PF_a3_5_Erratic_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡 Wide-C1+Birds a3=5(Delayed)/Erratic 第1组 (VR=Normal)'),
    'B13': ('L4b', 'L4b_500PF_a3_5_Erratic_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡 Wide-C1+Birds a3=5(Delayed)/Erratic 第2组 (VR=Normal)'),
    'B14': ('L4c', 'L4c_500PF_a3_5_Steady_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡 Wide-C1+Birds a3=5(Delayed)/Steady 第1组 (中途曾跳至+415, VR=Normal)'),
    'B15': ('L4c', 'L4c_500PF_a3_5_Steady_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡 Wide-C1+Birds a3=5(Delayed)/Steady 第2组 (VR=Normal)'),
    'B16': ('L4c', 'L4c_500PF_a3_5_Steady_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡 Wide-C1+Birds a3=5(Delayed)/Steady 第3组 (VR=Normal)'),
    'B17': ('L4d', 'L4d_500PF_3DTracking_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡 3D-Tracking+Birds a3=2/Erratic 第1组 (VR=Normal)'),
    'B18': ('L4d', 'L4d_500PF_3DTracking_Occluded', 'CONFIRMED', 'Foreground_Occluded', '500PF+FTZ 有前景遮挡 3D-Tracking+Birds a3=2/Erratic 第2组 (前6帧未锁框已清洗, VR=Normal)'),
    'B19': ('L5', 'L5_500PF_a1_FocusPriority_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 移除前景干扰 Wide-L+Birds a1=Focus(对焦优先) 第1组 (VR=Normal)'),
    'B20': ('L5', 'L5_500PF_a1_FocusPriority_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 移除前景干扰 Wide-L+Birds a1=Focus(对焦优先) 第2组 (VR=Normal)'),
    'B21': ('L6a-Off', 'L6a_500PF_VR_Off_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡鸟靶 Wide-L+Birds 镜身防抖关闭 VR=OFF 第1组'),
    'B22': ('L6a-Off', 'L6a_500PF_VR_Off_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡鸟靶 Wide-L+Birds 镜身防抖关闭 VR=OFF 第2组'),
    'B23': ('L6a-Sport', 'L6a_500PF_VR_Sport_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡鸟靶 Wide-L+Birds 镜身运动防抖 VR=ON(Sport) 第1组'),
    'B24': ('L6a-Sport', 'L6a_500PF_VR_Sport_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡鸟靶 Wide-L+Birds 镜身运动防抖 VR=ON(Sport) 第2组'),
    'B25': ('L6b-10fps', 'L6b_500PF_CL_10fps_NEF_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡鸟靶 Wide-L+Birds CL 10fps NEF 第1组 (VR=Normal)'),
    'B26': ('L6b-10fps', 'L6b_500PF_CL_10fps_NEF_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡鸟靶 Wide-L+Birds CL 10fps NEF 第2组 (VR=Normal)'),
    'B27': ('L6b-60fps', 'L6b_500PF_C60_60fps_JPG_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡鸟靶 Wide-L+Birds C60 60fps JPG 第1组 (VR=Normal)'),
    'B28': ('L6b-60fps', 'L6b_500PF_C60_60fps_JPG_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡鸟靶 Wide-L+Birds C60 60fps JPG 第2组 (VR=Normal)'),
    'B29': ('L8', 'L8_500PF_FarSmallBox_8.9m_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡远距8.9m小鸟眼框(152px) Wide-L+Birds 第1组 (VR=Normal)'),
    'B30': ('L8', 'L8_500PF_FarSmallBox_8.9m_Clean', 'CONFIRMED', 'Clean_Bird_Target', '500PF+FTZ 无遮挡远距8.9m小鸟眼框(152px) Wide-L+Birds 第2组 (VR=Normal)'),
    'B31': ('L7-Fixed(AFS)', 'L7_Viltrox50Z_FixedTarget_AFS', 'CONFIRMED', 'Fixed_Calib_Target', '副厂 Viltrox 50/2.0 Z 重测L1固定标靶单点 第1组 (注: 机身实际为AF-S锁死态, VR=OFF)'),
    'B32': ('L7-Fixed(AFS)', 'L7_Viltrox50Z_FixedTarget_AFS', 'CONFIRMED', 'Fixed_Calib_Target', '副厂 Viltrox 50/2.0 Z 重测L1固定标靶单点 第2组 (注: 机身实际为AF-S锁死态, VR=OFF)'),
    'B33': ('L7-Birds(AFC)', 'L7_Viltrox50Z_Birds_AFC_Clean', 'CONFIRMED', 'Clean_Bird_Target', '副厂 Viltrox 50/2.0 Z 无遮挡鸟靶 AF-C Wide-L+Birds 第1组 (VR=OFF)'),
    'B34': ('L7-Birds(AFC)', 'L7_Viltrox50Z_Birds_AFC_Clean', 'CONFIRMED', 'Clean_Bird_Target', '副厂 Viltrox 50/2.0 Z 无遮挡鸟靶 AF-C Wide-L+Birds 第2组 (VR=OFF)'),
}


def parse_one(path: Path) -> dict:
    r = dec.parse_photo(path, compute_sharpness=True)
    r['ext'] = path.suffix.upper()
    return r


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--raw-dir', type=Path, default=REPO_ROOT / 'rawdata' / '4.24official-test',
                    help='Directory containing the 04.24 .NEF / .JPG test captures')
    ap.add_argument('--out-dir', type=Path, default=REPO_ROOT / 'data' / '4.24_official',
                    help='Output directory for cleaned CSVs and cleaning_manifest.json')
    ap.add_argument('--workers', type=int, default=8, help='Parallel worker threads (default: 8)')
    args = ap.parse_args()

    raw_dir = args.raw_dir.resolve()
    out_dir = args.out_dir.resolve()
    if not raw_dir.is_dir():
        raise SystemExit(f'Raw capture directory not found: {raw_dir}')
    out_dir.mkdir(parents=True, exist_ok=True)

    all_entries = sorted([p for p in raw_dir.rglob('*') if p.is_file()])
    non_image_files = [p.name for p in all_entries if p.suffix.lower() not in ('.nef', '.jpg', '.jpeg')]
    image_files = [p for p in all_entries if p.suffix.lower() in ('.nef', '.jpg', '.jpeg')]

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows = list(pool.map(parse_one, image_files))

    rows.sort(key=lambda r: (r['shutter_count'] or 0, r['epoch_s'] or 0.0, r['file']))
    bursts = dec.group_into_bursts(rows, gap_seconds=1.2)

    audit_events = {
        'dropped_no_af_box': [],
        'dma_busy_fallback_cleaned': [],
        'leading_pull_in_tagged': [],
        'invalid_pdaf_32767_blanked': 0,
        'shutter_count_gaps': [],
    }

    for i in range(1, len(rows)):
        d_sc = (rows[i]['shutter_count'] or 0) - (rows[i - 1]['shutter_count'] or 0)
        if d_sc != 1:
            audit_events['shutter_count_gaps'].append({
                'before_file': rows[i - 1]['file'],
                'before_sc': rows[i - 1]['shutter_count'],
                'after_file': rows[i]['file'],
                'after_sc': rows[i]['shutter_count'],
                'missing_shots': d_sc - 1,
            })

    burst_summaries = []
    prev_end_t = None

    for idx, bf in enumerate(bursts, start=1):
        bid = f'B{idx:02d}'
        grp_short, grp_code, grp_conf, grp_occ, grp_note = CONFIRMED_GROUPS.get(
            bid, ('TBD', 'UNCLASSIFIED', 'NEEDS_CONFIRM', 'Unknown', '')
        )

        prelim_hw = [
            int(f['hw_lens_enc']) for f in bf
            if f['has_e7at'] == 3 and int(f['lens_pkt_seq']) != 0 and -20000 <= int(f['hw_lens_enc']) <= 20000
        ]
        burst_hw_med = statistics.median(prelim_hw) if prelim_hw else 0.0

        in_leading_pull_in = True
        saw_leading_fres0 = False
        pull_in_count = 0
        no_box_count = 0
        dma_fb_count = 0

        for fi, f in enumerate(bf):
            f['burst_id'] = bid
            f['frame_in_burst'] = fi
            f['group_id'] = grp_short
            f['group_label'] = grp_code
            f['group_status'] = grp_conf
            f['scene_occlusion'] = grp_occ
            f['mount_support'] = 'Tripod'

            if not f['has_e7at']:
                f['frame_phase'] = 'DROP_NO_AF_BOX'
                f['dma_fallback_flag'] = 0
                f['hw_lens_enc_clean'] = ''
                no_box_count += 1
                audit_events['dropped_no_af_box'].append(f['file'])
                continue

            if f['pdaf_final_def'] == '':
                audit_events['invalid_pdaf_32767_blanked'] += 1

            raw_hw = int(f['hw_lens_enc'])
            pkt = int(f['lens_pkt_seq'])
            pad = int(f['lens_pos_at_drive'])

            is_dma_fb = (pkt == 0) and (abs(raw_hw) > 20000 or abs(raw_hw - burst_hw_med) > 500)
            f['dma_fallback_flag'] = 1 if is_dma_fb else 0
            if is_dma_fb:
                dma_fb_count += 1
                if f['focus_mode'] == 'AF-S' and f['drive_opcode'] == 10 and abs(pad - burst_hw_med) <= 50:
                    f['hw_lens_enc_clean'] = pad
                else:
                    f['hw_lens_enc_clean'] = ''
                audit_events['dma_busy_fallback_cleaned'].append({
                    'file': f['file'], 'burst_id': bid, 'raw_hw': raw_hw, 'cleaned': f['hw_lens_enc_clean']
                })
            else:
                f['hw_lens_enc_clean'] = raw_hw

            fres = int(f['focus_result'] or 0)
            fdef_abs = abs(int(f['pdaf_final_def'])) if f['pdaf_final_def'] != '' else 9999
            if in_leading_pull_in:
                if fi == 0 and fres == 0:
                    saw_leading_fres0 = True
                    f['frame_phase'] = 'PULL_IN_ACQ'
                    pull_in_count += 1
                elif saw_leading_fres0 and (fres == 0 or fdef_abs > 200):
                    f['frame_phase'] = 'PULL_IN_ACQ'
                    pull_in_count += 1
                else:
                    in_leading_pull_in = False
                    f['frame_phase'] = 'STEADY_VALID'
            else:
                f['frame_phase'] = 'STEADY_VALID'

        if pull_in_count > 0:
            audit_events['leading_pull_in_tagged'].append({
                'burst_id': bid,
                'frames': pull_in_count,
                'range': f"{bf[0]['file']}..{bf[pull_in_count - 1]['file']}",
            })

        r0, r1 = bf[0], bf[-1]
        dur = (r1['epoch_s'] - r0['epoch_s']) if (len(bf) > 1 and r1['epoch_s'] and r0['epoch_s']) else 0.0
        fps = round((len(bf) - 1) / dur, 1) if dur > 0.05 else 0.0
        gap_prev = round(r0['epoch_s'] - prev_end_t, 1) if (prev_end_t and r0['epoch_s']) else 0.0
        prev_end_t = r1['epoch_s'] or prev_end_t

        steady_frames = [f for f in bf if f['frame_phase'] == 'STEADY_VALID']
        st_hw = [int(f['hw_lens_enc_clean']) for f in steady_frames if f['hw_lens_enc_clean'] != '']
        st_def = [float(f['pdaf_final_def']) for f in steady_frames if f['pdaf_final_def'] != '']
        st_ten = [float(f['box_tenengrad']) for f in steady_frames if f['box_tenengrad'] not in ('', 0, 0.0)]

        st_drv_ev = 0
        for j in range(1, len(steady_frames)):
            pf, cf = steady_frames[j - 1], steady_frames[j]
            is_active_op = int(cf['drive_opcode'] or 0) not in (0, 10)
            slot_chg = is_active_op and (cf['drive_ring_slot'] != pf['drive_ring_slot'])
            age_rst = (int(cf['drive_age_ms']) < 65535 and int(cf['drive_age_ms']) < int(pf['drive_age_ms']))
            if slot_chg or age_rst:
                st_drv_ev += 1

        valid_box_frames = [f for f in steady_frames if int(f['box_w']) > 0]
        bw_med = int(round(statistics.median([int(f['box_w']) for f in valid_box_frames]))) if valid_box_frames else 0
        bh_med = int(round(statistics.median([int(f['box_h']) for f in valid_box_frames]))) if valid_box_frames else 0
        ax_span = (max(int(f['af_x']) for f in valid_box_frames) - min(int(f['af_x']) for f in valid_box_frames)) if valid_box_frames else 0
        ay_span = (max(int(f['af_y']) for f in valid_box_frames) - min(int(f['af_y']) for f in valid_box_frames)) if valid_box_frames else 0

        e7_any = [f for f in bf if f['has_e7at'] == 3]
        mounts = sorted(set(f['mount'] for f in e7_any))
        mount_str = '/'.join(mounts)

        burst_summaries.append({
            'burst_id': bid,
            'group_id': grp_short,
            'group_label': grp_code,
            'group_status': grp_conf,
            'scene_occlusion': grp_occ,
            'mount_support': 'Tripod',
            'group_note': grp_note,
            'ext': r0['ext'],
            'first_file': r0['file'],
            'last_file': r1['file'],
            'time_start': r0['timestamp'],
            'gap_prev_s': gap_prev,
            'duration_s': round(dur, 2),
            'actual_fps': fps,
            'total_frames': len(bf),
            'dropped_no_box': no_box_count,
            'dma_fallback_cleaned': dma_fb_count,
            'pull_in_frames': pull_in_count,
            'steady_frames': len(steady_frames),
            'steady_clean_hw_frames': len(st_hw),
            'lens_model': r0['lens_model'],
            'mount': mount_str,
            'dist_m': r0['lens_reported_m'],
            'focus_mode': r0['focus_mode'],
            'af_area': r0['af_area_name'],
            'subject_detect': r0['subject_detect'],
            'a1': r0['a1'],
            'a3_occ': r0['a3_occlusion'],
            'a3_mot': r0['a3_motion'],
            'vr_actual': r0['vr_actual'],
            'iso': r0['iso'],
            'shutter_s': r0['shutter_s'],
            'fnumber': r0['fnumber'],
            'box_wh': f'{bw_med}x{bh_med}',
            'box_drift_xy': f'{ax_span},{ay_span}',
            'steady_hw_med': int(round(statistics.median(st_hw))) if st_hw else '',
            'steady_hw_p2p': (max(st_hw) - min(st_hw)) if st_hw else '',
            'steady_hw_std': round(statistics.pstdev(st_hw), 2) if len(st_hw) > 1 else 0.0,
            'steady_hw_rev': dec.count_sign_reversals(st_hw, deadband=1) if len(st_hw) > 1 else 0,
            'steady_drv_events': st_drv_ev,
            'steady_def_rms': round(math.sqrt(sum(x * x for x in st_def) / len(st_def)), 2) if st_def else '',
            'steady_tenengrad_med': round(statistics.median(st_ten), 1) if st_ten else '',
            'steady_tenengrad_p10': round(sorted(st_ten)[max(0, int(0.1 * len(st_ten)))], 1) if st_ten else '',
            'steady_tenengrad_p90': round(sorted(st_ten)[min(len(st_ten) - 1, int(0.9 * len(st_ten)))], 1) if st_ten else '',
        })

    lead_cols = [
        'burst_id', 'frame_in_burst', 'group_id', 'group_label', 'group_status',
        'scene_occlusion', 'mount_support', 'frame_phase', 'dma_fallback_flag', 'hw_lens_enc_clean',
    ]
    frame_cols = lead_cols + [k for k in rows[0].keys() if k not in lead_cols]
    with (out_dir / 'frames_cleaned.csv').open('w', newline='', encoding='utf-8-sig') as fp:
        w = csv.DictWriter(fp, fieldnames=frame_cols)
        w.writeheader()
        w.writerows(rows)

    with (out_dir / 'bursts_cleaned.csv').open('w', newline='', encoding='utf-8-sig') as fp:
        w = csv.DictWriter(fp, fieldnames=list(burst_summaries[0].keys()))
        w.writeheader()
        w.writerows(burst_summaries)

    group_counts = {}
    for r in rows:
        gid = r['group_id']
        group_counts[gid] = group_counts.get(gid, 0) + 1

    manifest = {
        'source_dir': raw_dir.name,
        'total_dir_entries': len(all_entries),
        'ignored_non_image_files': non_image_files,
        'total_images_parsed': len(rows),
        'nef_count': sum(1 for r in rows if r['ext'] == '.NEF'),
        'jpg_count': sum(1 for r in rows if r['ext'] == '.JPG'),
        'total_bursts': len(burst_summaries),
        'phase_counts': {
            'STEADY_VALID': sum(1 for r in rows if r['frame_phase'] == 'STEADY_VALID'),
            'PULL_IN_ACQ': sum(1 for r in rows if r['frame_phase'] == 'PULL_IN_ACQ'),
            'DROP_NO_AF_BOX': sum(1 for r in rows if r['frame_phase'] == 'DROP_NO_AF_BOX'),
        },
        'cleaning_summary': {
            'dropped_no_af_box_count': len(audit_events['dropped_no_af_box']),
            'dropped_no_af_box_files': audit_events['dropped_no_af_box'],
            'viltrox_z_dma_busy_fallback_count': len(audit_events['dma_busy_fallback_cleaned']),
            'nikon_500pf_dma_busy_fallback_count': sum(
                1 for x in audit_events['dma_busy_fallback_cleaned'] if x['burst_id'] <= 'B30'
            ),
            'leading_pull_in_bursts': audit_events['leading_pull_in_tagged'],
            'invalid_pdaf_32767_blanked_count': audit_events['invalid_pdaf_32767_blanked'],
            'pre_export_deleted_shutter_gaps': audit_events['shutter_count_gaps'],
        },
        'dataset_status': 'SEALED_ALL_34_BURSTS_USER_CONFIRMED',
        'mount_support': 'Tripod (室内三脚架固定机位，除L6a-Off与L7副厂头外均开启镜身VR)',
        'confirmed_group_counts': group_counts,
    }
    with (out_dir / 'cleaning_manifest.json').open('w', encoding='utf-8') as fp:
        json.dump(manifest, fp, ensure_ascii=False, indent=2)
        fp.write('\n')

    print(json.dumps(manifest['phase_counts'], indent=2))


if __name__ == '__main__':
    main()
