# `E7AT v5.3` (`Ver.04.35`) 只读影子遥测固件构建、仿真校验与解码指南

> [!IMPORTANT]
> **零专有固件文件与 100% 只读安全边界声明**
> 1. 本仓库**不包含、不分发**任何尼康专有固件二进制文件（`.bin` / `.bi`）。使用者须自行从尼康官网下载官方原版 **`Z_8_0311.bin`** 并在本地确定性构建。
> 2. `af_telemetry_v53_build.py` 强制锁定 `--mode stock`（`zero_af_control_mutation: true`），**不改动任何尼康对焦阈值、相位选点结果、时域滤波或镜头马达指令**。全部四个影子策略仅在 MOVZ/MOVK 近邻构址与对齐 64 位字面量两类扫描零命中的 `.bss` 隔离区（`0xA04B88000..0xA04B883FF`，间接或计算寻址未排除；`04.28` 至 `04.35` 多代实机无冲突）空跑试算，并将 `48` 字节遥测快照写入 `.NEF / .JPG` 的 `AFInfo2[12..59]` 恒零空白元数据区。

---

## 一、`E7AT v5.3` (`Ver.04.35`) 的技术定位与升级点

基于对 `Z8 C 3.11` 空间选点子系统 `0x40E0A2C0` / `0x40E0B048` / `0x40E0B280` 的最新完整反汇编（详见 [`global_conclusions/Nikon_Z8_EXPEED7_AF_Logic_Reference.md`](../global_conclusions/Nikon_Z8_EXPEED7_AF_Logic_Reference.md)），`E7AT v5.3`（`schema_version = 8`，`ver = 0x08 / 0x88`）在 `v5.0` 至 `v5.2` 的基础上升级了 Tap 0 纯空间扫描器与四槽位零滞后影子锦标赛 `[全链路指令事实]`：

1. **恢复 `st <= 1` 有效格纳入**：与原厂 `0x40E0A8D4` / `0x40E0B0B0` 保持一致，同时接纳 `status == 0` 与 `status == 1` 的有效测距格（最大缓存 `K_CAP = 32` 格），避免仅采 `st == 0` 时漏掉低对比羽面真值格。
2. **核心横向重叠裁切（Core-Overlap Trimming）**：对 `50%` 交叠的 `2x` 精细 `Grid A` 水平窗施加核心重叠门槛 `ov_x >= min(col_w >> 2, w_box >> 2)`（若全空则自动回退 `ov_x > 0`），过滤 `< 25%` 擦边探出窗，同时在 `+0x2B` 字节忠实记录原厂无裁切 `col_span_tier`（`<=2` / `3..4 MIN` / `5 Pair-Clu` / `>=6 P33-Clu`）与 `clu_rejected_near1` 标志位。
3. **消除 `k == 2` 整数移位中位数塌缩**：偶数有效格时采用 `64` 位精确中点 `(d[a] + d[b]) >> 1`，消除旧版整除取底偏向近侧的离散偏差。
4. **跨卡口镜头极性自适应**：所有相对偏置限幅均在原始离焦量 `d_raw_cal` 经 `/ 1000` 转为 `d_ku` 并调用 `0x40DB76B0` 换算后按相对符号保持一致，已在 AArch64 仿真中验证 `conv_polarity = +1` 与 `-1` 两种斜率符号下的步数空间不变性（`d_raw_cal < 0` 对应光学更近在 `500PF + FTZ` 上已有实测支持 `[受控统计推断]`，在其他原生/副厂卡口上仍属设计假设 `[未标定假说/待证]`）。
5. **四槽位纯空间零滞后影子锦标赛（隔离 `.bss` 只读空跑）**：

| 影子槽位 | 解码字段名 | 算法逻辑（均不引入时域滞后） | 设计目标与待证方向 `[未标定假说/待证]` |
| :--- | :--- | :--- | :--- |
| **Slot A** | `t_v53_nikon_clu` | 复刻尼康 `0x40E0B048` 风格的最近 `>= 2` 格成对共识聚类均值（容差 `max(\|d_i\| >> 2, 0x3200)` 当 `\|d_i\| > 0x12C00`，否则 `0x3200`）；并将原厂在 Grid A 子框主扫描中仅于 `col_span == 5` 启用的“两格抱团”下放至全框宽 | 检验能否在窄眼框（`col_span == 3..4`）下自动剔除孤立单格前景细枝或边缘伪峰 |
| **Slot B** | `t_v53_core_med` | 核心重叠 `st <= 1` 格的无塌缩精确中位数 `P50_exact` | 检验纯中位数在平面/立体静态鸟与多枝环境下的抗离群稳健性 |
| **Slot C** | `t_v53_bimodal_guard` | `k <= 1` 走 Slot A；`spread_tier` 为 `1` 或 `2`（`<= 48` 步）走 `P50_exact`；`spread_tier == 3`（`> 48` 步双峰场景）在单格近刺被剔除（`clu_rejected_near1 == 1`）或 `P33` 漏背景救援时直出成对共识 `Slot A`，其余双峰施加 `<= 32` 步极性不变远侧退让限幅 | 检验能否兼顾前景细枝抑制与远背景防拉穿 |
| **Slot D** | `t_v53_adaptive` | 按识别子框来源与 `#0x23F`（`575`）框宽门控综合：`EYE <= 514` 走 Slot C；`HEAD <= 575` 在 `spread_tier == 1`（`<= 16` 步）走 `P50_exact`、单格突刺或 `P33` 漏背景超 `8` 步时触发 Slot A 救援，其余直通原厂 `T_raw`；`WHOLE / TORSO` 或超宽框直通 `T_raw` | 检验分场景自适应门控在户外多主体、大框与近距特写间的帕累托边界 |

> **实测状态标注**：`E7AT v5.3` 已通过 `295` 条存储指令静态白名单审计、9 场景 AArch64 机器码仿真与解码器往返核验，但**尚未完成真实外拍大样本实测**；四槽位影子算法的真实室外收益仍属 `[未标定假说/待证]`，需通过本只读影子固件实拍验证。

---

## 二、48 字节 `AFInfo2[12..59]` 数据结构摘要 (`schema_version = 8`)

所有字段按小端格式 `<HBB2H2i9h4H6B` 写入 `AFInfo2` 第 `12` 至 `59` 字节（与原生 `AFInfo2[0..11]` 及 `AFInfo2[0x3E..0x4A]` 零重叠）：

| 偏移 | 类型 | 字段含义 |
| :---: | :---: | :--- |
| `+0x00..0x03` | `H, B, B` | `magic = 0x4537` (`'7E'`)；`ver = 0x08`（常规快门）或 `0x88`（预拍 / 缓存路径）；`slot_mount`（`ring_slot[2:0] \| drv_slot[4:3] \| mount[7:5]`） |
| `+0x04..0x07` | `2H` | `photo_seq`（`+0x04`，拍照帧序 `af_seq`）；`solver_seq`（`+0x06`，AF-C 求解周期序号） |
| `+0x08..0x0F` | `2i` | `hw_lens_enc`（`1,000` 槽 DMA 环回读的实时镜头编码器位置 `H`，DMA 采样率属跨核边界未完全追查）；`h0_at_solver`（当拍求解器入口镜头位置 `H0`） |
| `+0x10..0x21` | `9h` | 相对 `H0` 的有符号 `16` 位步数差：`d_traw`、`d_tavg`、`d_tdrv`、`d_cell_eye`、`d_cell_win`、`d_v53_nikon_clu`（Slot A）、`d_v53_core_med`（Slot B）、`d_v53_bimodal_guard`（Slot C）、`d_v53_adaptive`（Slot D） |
| `+0x22..0x29` | `4H` | `+0x22 conf_gate`（`st_eye[1:0] \| st_win[3:2] \| orient_140[5:4] \| spread_tier[7:6] \| strip_ov[8] \| lt_0xc0[9] \| subbox_src[11:10] \| s1_rsn[14:12] \| win_out_box[15]`）；`+0x24 grid_eye_info`（`eye_col[4:0] \| eye_row[9:5] \| pre_mode[12:10] \| f_lt_2d4[13] \| dedup_cnt_mod4[15:14]`）；`+0x26 grid_win_act`（`act_win_col[4:0] \| act_win_row[9:5] \| sp_sel[12:10] \| cand_path[15:13]`）；`+0x28 grid_seed_flg`（`seed_col[4:0] \| seed_row[9:5] \| post_mode[13:10] \| bird_latch[14] \| state_idx[15]`） |
| `+0x2A..0x2F` | `6B` | `+0x2A win_cap_b`（`win_cap[6:0] \| jump_bypass[7]`）；`+0x2B v53_box_byte`（`k_valid_st01[3:0] \| is_fine2x[4] \| col_span_tier[6:5] \| clu_rejected_near1[7]`）；`+0x2C sel_ch`（`locked_channel`）；`+0x2D db_flags`（`deadband_substate[3:0] \| drive_decision_mode[6:4] \| pred_mode[7]`）；`+0x2E op_focus_b`（`drive_opcode[3:0] \| af_focus_status[5:4] \| lock_hold_bit[6] \| dedup_hit_last[7]`）；`+0x2F pkt_seq`（`lens_pkt_seq`） |

完整反汇编探针清单与 9 处挂钩地址（代码洞占用 `6,952 / 8,192` 字节 `@ 0x40BC0000`）已开源归档于纯文本审计文件：
- [`audit/Z_8_0435_manifest.json`](audit/Z_8_0435_manifest.json)
- [`audit/Z_8_0435_disasm_audit.txt`](audit/Z_8_0435_disasm_audit.txt)
- [`audit/SHA256SUMS.txt`](audit/SHA256SUMS.txt)

---

## 三、本地确定性构建步骤（Windows / macOS / Linux）

### 3.1 准备前置材料（均需自行获取，不随本仓库分发）

1. **Python 3.10+** 及依赖 `capstone==5.0.7`（`firmware_telemetry/requirements.txt`）。
2. **尼康官方原版 Z8 固件 `C 3.11` (`Z_8_0311.bin`)**：
   - 文件大小：`99,051,117` 字节
   - 预期 SHA-256：`d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96`
3. **开源解包/打包工具包 [`NikonFirmwarePatch-v0.5.1-toolkit.zip`](https://github.com/XinmiaoZhao/NikonFirmwarePatch/releases/tag/v0.5.1)**（解压至本地目录，例如 `NikonFirmwarePatch-v0.5.1/`）。

### 3.2 安装环境并构建 `Z_8_0435.bin`

```bash
# 1. 创建虚拟环境并安装反汇编依赖 (capstone==5.0.7)
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
python -m pip install -r firmware_telemetry/requirements.txt

# 2. 本地确定性构建 E7AT v5.3 只读影子固件 Z_8_0435.bin (--mode stock)
python firmware_telemetry/af_telemetry_v53_build.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1 \
  --mode stock \
  --version 04.35 \
  --tag t8 \
  --output build/0435
```

构建脚本会自动执行：原版固件指纹核验 -> `0x40BC0000` 8 KB 全零代码洞断言 -> `0xA04B88000` 两类引用模式 `.bss` 扫描 -> 9 处挂钩指令字节核对 -> 重打包 CRC16 校验 -> 独立解码全镜像精确差分范围审计。

### 3.3 校验 SHA-256 指纹

构建完成后，将 `build/0435/Z_8_0435.bin` 的 SHA-256 与 [`audit/SHA256SUMS.txt`](audit/SHA256SUMS.txt) 比对，必须完全一致：

```text
d49f07715cd7fadebf9aad56c669e80fc00c12ff3ef14b5807de59db1a094183  Z_8_0435.bin
```

---

## 四、离线安全审计与 9 场景 AArch64 机器码仿真自检

即使尚未准备官方 `.bin` 固件，也可在克隆仓库并安装 `capstone==5.0.7` 后直接运行静态存储白名单审计（检查全部 `295` 条存储指令零写入尼康控制区）与 9 场景 AArch64 仿真测试：

```bash
# 模式 A：无需原厂 .bin，直接对即时汇编的 6,952 字节代码洞跑全套静态审计 + 9 场景仿真 + 历史版本解码回归
python firmware_telemetry/test_v53_firmware_and_decode.py

# 模式 B：额外对本地构建出的 Z_8_0435.bin 做 SHA-256 与字节级代码洞一致核验
python firmware_telemetry/test_v53_firmware_and_decode.py \
  --built-firmware build/0435/Z_8_0435.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1
```

---

## 五、解码实拍照片中的 `E7AT v5.3` 遥测数据

`af_telemetry_decode.py` 仅使用 Python 3.10+ 标准库，自动兼容 `E7AT v1` 至 `v5.3`（`.NEF` 与 `.JPG` 均可解码）及 `ShotInfo` 精确对焦区域消歧：

```bash
python firmware_telemetry/af_telemetry_decode.py /path/to/DCIM/204NCZ_8 \
  --csv my_v53_frames.csv \
  --summary my_v53_bursts.csv
```

输出的 `my_v53_frames.csv` 将包含原厂三级管线目标（`t_raw_spatial`、`t_avg_temporal`、`drive_target_pos`、`raw_drive_target_pos`、`hw_lens_enc`、`h0_at_solver`）、未池化单格目标（`t_cell_eye`、`t_cell_win`）、扫描诊断位（`col_span_tier`、`clu_rejected_near1`、`k_valid_st01`、`is_fine2x`、`ipu_subbox_src_name`）以及四槽位影子结果（`t_v53_nikon_clu`、`t_v53_core_med`、`t_v53_bimodal_guard`、`t_v53_adaptive`）。

---

## 六、上机刷入与回退原厂安全检查单

1. **画幅复原检查**：若机身此前刷过包含非原厂裁切画幅（如 `4:3`、`65:24`）的第三方修改固件，刷入本纯净观测固件或回退官方 `Z_8_0311.bin` 前，请务必在“照片拍摄菜单 -> 图像区域 -> 选择图像区域”中切回原厂默认 **`FX (36x24)`**。
2. **标准刷机流程**：使用机身格式化的存储卡，确认电池电量 `> 60%`，每次仅在存储卡根目录放置单个 `.bin` 文件（`Z_8_0435.bin`），在机身“设定菜单 -> 固件版本”中执行更新。
3. **测试基准提示**：开展对焦实拍对比时，请保持机身 `AF 微调 = 0`，避免人为引入静态偏置。
4. **随时无损回退**：测试完成后，将官方原版 **`Z_8_0311.bin`** 放入存储卡根目录执行一次标准固件更新，即可 100% 恢复至原厂 `C 3.11`。
5. **免责声明**：本工具集按 GPL-3.0 协议开源，**不提供任何担保（NO WARRANTY）**；刷写非官方固件的风险由使用者自行承担。
