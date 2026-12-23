# Nikon Z8 / EXPEED 7 自动对焦机理研究与只读影子遥测工具集

**简体中文（项目门户与索引）** · [English Overview](README.en.md) · [问题图谱与归因总账 (`v1.4`)](global_conclusions/Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md) · [C 3.11 对焦逻辑拆解手册 (`v1.3`)](global_conclusions/Nikon_Z8_EXPEED7_AF_Logic_Reference.md) · [独立对抗审查 (`v1.0`)](global_conclusions/Nikon_Z8_AF_Adversarial_Review.md) · [边界复核 (`v1.2`)](global_conclusions/Nikon_Z8_AF_Adversarial_Review_v12.md) · [E7AT v5.3 构建与解码指南](firmware_telemetry/README_v53_Build_Guide.md)

---

## 项目简介

使用尼康 Z8 及同代 EXPEED 7 机身拍鸟的摄影师，常会遇到两类令人费解的对焦现象：一是静态栖鸟在高速快门与绿框稳锁鸟眼的情况下，连拍原片放大到 100% 仍每隔几张就出现轻微脱焦，而官方 NX Studio 却将每张都标为“合焦成功”；二是隔着前景细枝拍鸟时，取景器里依然套着鸟眼或鸟头识别框，焦平面却死死咬在树枝上不肯退回鸟身。

本项目在不改动相机任何原厂对焦控制逻辑的前提下，结合 **Z8 官方 `C 3.11` 固件 ARM64 逆向、Track B 定向深挖与两轮独立对抗复核**（`350` 条精确机器字、`3` 条附加断言、`5` 项指针字、`5` 张 `u64` 跳转表、`3` 张 `u32` 映射表与间接引用扫描自动核验，以及 `47` 组 Unicorn 原指令回放）、**多代 100% 只读“对焦黑匣子”影子遥测固件**（`E7AT v3` 至 `v5.3`，仅借用 `.NEF / .JPG` 中恒零空白 `AFInfo2[12..59]` 元数据区），以及横跨室内二维/三维双向手动扫焦（MF）光学真值台与户外野生鸟类/哺乳动物实战的 **七阶段实测数据**（累计原始采集 `19,280` 张、清洗入库约 `17,770` 张 `.NEF / .JPG`），系统拆解了 EXPEED 7 静态拍照自动对焦引擎（`mode == 3`）的真实工作流与核心现象成因。

> [!IMPORTANT]
> **零专有固件声明与证据纪律**
> 1. 本仓库**不包含任何尼康专有固件二进制文件（`.bin` / `.bi`）或原片文件**，仅开源逆向文档、数据表、可视化图谱、统计门禁、解码器及本地确定性构建源码。
> 2. 本仓库全部观测固件均为 **100% 只读零控制篡改（`--mode stock`）**，不发布任何闭环马达控制改写补丁。
> 3. 所有技术结论均严格区分 `[直接观测]`、`[全链路指令事实]`、`[受控统计推断]` 与 `[未标定假说/待证]` 四级证据标签；位移统一以镜头硬件编码器原始整数“步”（`+` 偏近、`-` 偏远）计量，不作未经标定的 `µm / mm / cm / Hz` 或绝对成片率换算。

![野外实拍痛点直视：同一组静态鸟连拍中焦点在鸟眼与周围树干间微漂移](assets/intro_wild_bird_drift_comparison.png)

> **导读图**：同一组静态栖鸟连拍中紧挨着的两张照片。小鸟全程停栖未动，左图（A 帧）焦点落在鸟眼与头羽上，右后方斜向树干自然虚化；仅隔一瞬的右图（B 帧）鸟眼发软，焦平面自行发生了微移，排除了低速快门或手抖导致的全画面模糊 `[直接观测]`。

---

## 核心文档与工具快速入口

本仓库将持续演进的研究沉淀为**两大长期维护核心文档**与**一套最新只读影子遥测工具链**，建议按需直达：

| 入口 | 推荐读者 | 核心内容与看点 |
| :--- | :--- | :--- |
| **[核心文档一：问题现象图谱与归因演进总账 (`v1.4`)](global_conclusions/Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md)** | 尼康摄影师、评测作者、项目维护者 | 以平实语言梳理历代实拍中 **9 大可复现对焦现象（P1 至 P9）** 与 **3 大已证伪常见误判（M1 至 M3）**，附实拍对比图谱、六轮归因推翻与复核演进时间线、经 `C 3.11` Track B 与边界复核更正的通俗解释、可证伪条件表及当下实拍应对手法 |
| **[核心文档二：Z8 / EXPEED 7 (`C 3.11`) 自动对焦逻辑拆解手册 (`v1.3`)](global_conclusions/Nikon_Z8_EXPEED7_AF_Logic_Reference.md)** | 固件逆向工程师、遥测与算法研究者 | 拆解 `C 3.11` 拍照对焦引擎 **11 个子系统** 的 ARM64 控制流、结构体偏移、双层 `29x17` 相位网格（`Grid A / Grid B`）、`col_span` 三档空间选点伪代码与回放对照、两级区域跳表汇流、双路目标换算、时域工作块计数字节 `u8[U+0x1920]` 与条件平均、`u16[P30+2]` 双档死区（`#0x500/#0xF00`）、操作码跳表派发、跨核边界（B1/B2/B3）、第 13 至 15 节[首次对抗审查](global_conclusions/Nikon_Z8_AF_Adversarial_Review.md) / Track B 深挖 / [v1.2 边界复核](global_conclusions/Nikon_Z8_AF_Adversarial_Review_v12.md)处置记录及 `350` 机器字校验 + `47` 组 Unicorn 回放脚本 |
| **[最新工具：`E7AT v5.3` (`Ver.04.35`) 只读影子固件构建与解码指南](firmware_telemetry/README_v53_Build_Guide.md)** | 希望本地构建观测固件、跑仿真或解码自己实拍照片的开发者与鸟友 | 详述最新 `04.35`（`schema_version = 8`，`ver = 0x08/0x88`）四槽位纯空间零滞后影子锦标赛原理、零专有固件本地确定性构建步骤、295 条存储指令静态审计 + 9 场景 AArch64 仿真自检、`.NEF / .JPG` 零依赖解码与无损回退原厂指南 |

---

## 核心发现与四代认知演进速览

![v1.0 历史示意：C 3.11 三档空间选点架构示意图与认知演进路线](global_conclusions/figures/atlas_fig3_mechanism_diagram_and_hypothesis_timeline.png)

> **图注（`v1.1` 复核限定）**：上图保留为 `v1.0` 历史示意。经[独立对抗审查](global_conclusions/Nikon_Z8_AF_Adversarial_Review.md)与 Unicorn 原指令回放复核，三档（`col_span >= 6`）取排序第 `N // 3` 项作种子后从索引 `0` 起对容差 `tol` 内所有格求均值（并非无条件丢弃前 1/3），仅在近侧格不多于 `N // 3` 且超出容差时才被排除；完整更正见手册 `v1.1` 第 2 节与第 13 节。

1. **`col_span` 三档空间选点与窄框极值整流 `[全链路指令事实 + 受控统计推断 + 直接观测]`**  
   反汇编与原指令回放核实 `0x40E0A2C0` 空间聚合器按候选相位列跨度 `col_span` 执行三档分流：`<= 4` 列对通过 `st <= 1` 状态检查的格取有符号最小值 **`MIN`**（在 `500PF + FTZ` 实测中对应最近候选 `[受控统计推断]`）、`== 5` 列走 **`0x40E0B048` 两格成对抱团聚类**、`>= 6` 列走 **`0x40E0B280` `P33` 种子加容差均值**。精细网格（`is_fine2x == 1`）下紧缩鸟眼框（约 `216 px`）因 `50%` 交叠与 `> 0 px` 入选规则扩至 `2.74` 倍水平包络并多落入 `<= 4` 列一档，实测即使在**完全平整的二维 A4 打印鸟照**（`n = 153`）上仍出现系统性单向近飘（`P05 / P50 / P95 = [+3.3, +18.3, +41.7]` 步、极值 `+104.3` 步，`60.8%` 帧偏出 `±15` 步且 `0.0%` 落在 `-15` 步远侧），而同靶 `Single-Point` 单点参考中位仅 `+3.3` 步。
2. **`Single-Point`（单点）与四种主体识别区域的实测差异及软件路径 `[直接观测 + 全链路指令事实 + 未标定假说/待证]`**  
   `[直接观测]` 研究 2.2 五区域受控对照（`197NCZ_8`，`663` 帧）显示，`Wide-L / Wide-C1 / Wide-C2 / Auto-Area` 在鸟眼框锁定后表现一致、均出现单向近飘，而 `Single-Point` 紧贴光学真值。`[全链路指令事实]` 内部区域分派经 `u32` 映射表 `0xA029EB170` 与两级 `u64` 跳表 `0xA029EA880 / 0xA029EA8C8` 路由：`w23 = 3` 常规路径经 `0x40E006C0 -> 0x40E06A58 -> 0x40E06C3C` 汇入 `0x40E09058` 候选主路径（`0x40E026B8` 另有旁路分支）；`w23 = 0` 进入单点路径 `0x40E02028`，读取 `Grid B`、不执行子框多格 `MIN`，且在 `u32[x_opt + 0x10] == 2` 分支（门控位 `u8[0xA037DBF50 + 0xB38]` 打开时）可用更接近 `[0xA037D9650 + 0x0C]`（由 `0x40E175A8` 轨迹投影写入）的邻域聚类均值（成员接受 `st <= 2`）替换中心格。`[未标定假说/待证]` 相机 UI 菜单项到 `[*x20 + 0x1AC / +0x1B0]`（经解包写至 `x_opt + 0x10 / +0x14`）内部编码的逐项映射上游未完全追查。
3. **透明科研自纠：已正式撤回研究 1.0 五项早期误判，并重构“纯鸟胸归因” `[直接观测 + 受控统计推断]`**  
   研究 1.0 曾提出的 `1 步 = 5.14 µm / 18.9 步景深`、`±2.9 步超窄死区`、`零时域滤波`、`5 至 7 Hz 自激极限环` 与 `对称加死区阻尼补丁` 均已在研究 2.0 通过自动化统计门禁（`empirical_audit_gate.py`）与双向 MF 真值正式推翻并撤回；早期将紧缩眼框近飘全归因于“凸出鸟胸”的单一解释，也已在第五阶段纯平二维靶与第七阶段完整 `col_span` 逆向中重构为软件选点、边缘低对比伪峰、闭环失焦方差放大与局部三维景深叠加模型（完整演进见 [问题图谱总账](global_conclusions/Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md)）。
4. **当下实拍即可落地的建议 `[直接观测 + 受控统计推断]`**  
   - **切勿加负值 AF 微调**：双向 MF 标定已证实镜头与转接环无固有前焦，保持 `AF 微调 = 0`。
   - **静态近距栖鸟特写**：把机身 `Fn1 / Fn2` 或镜头 `L-Fn` 设为**按住临时切换 `Single-Point`（单点）**，拍静鸟特写时按住压在鸟眼偏上缘，松手即恢复宽区鸟类识别应对起飞。
   - **隔枝拍鸟防死锁**：若焦点已锁在前景细枝上，先手动拧动对焦环越过树枝预置到鸟侧，再按 `AF-ON` 重抓，可避开细枝高梯度光学捕获盆地。

---

## 最新 `E7AT v5.3` (`Ver.04.35`) 只读影子固件速查

完整字段表、四槽位影子规则与刷机回退注意事项请阅读 [**`firmware_telemetry/README_v53_Build_Guide.md`**](firmware_telemetry/README_v53_Build_Guide.md)。以下为快速本地复现命令（需自备尼康官方 **`Z_8_0311.bin`**，SHA-256 `d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96`，以及开源 [`NikonFirmwarePatch-v0.5.1-toolkit.zip`](https://github.com/XinmiaoZhao/NikonFirmwarePatch/releases/tag/v0.5.1)）：

```bash
# 1. 安装依赖 (仅构建与离线仿真需要 capstone==5.0.7；解码照片仅需 Python 3.10+ 标准库)
python -m pip install -r firmware_telemetry/requirements.txt

# 2. 本地确定性构建 E7AT v5.3 只读影子固件 Z_8_0435.bin (--mode stock，零控制篡改)
python firmware_telemetry/af_telemetry_v53_build.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1 \
  --mode stock \
  --version 04.35 \
  --tag t8 \
  --output build/0435

# 3. 离线运行 295 条存储指令静态审计 + 9 场景 AArch64 机器码仿真与解码回归
#    (不传 --built-firmware 时无需原厂 .bin 即可独立运行)
python firmware_telemetry/test_v53_firmware_and_decode.py \
  --built-firmware build/0435/Z_8_0435.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1

# 4. 解码实拍 .NEF / .JPG 遥测数据（自动兼容 E7AT v1 至 v5.3）
python firmware_telemetry/af_telemetry_decode.py /path/to/DCIM/204NCZ_8 \
  --csv my_v53_frames.csv \
  --summary my_v53_bursts.csv
```

预期确定性输出 SHA-256（完整历代指纹见 [`firmware_telemetry/audit/SHA256SUMS.txt`](firmware_telemetry/audit/SHA256SUMS.txt)）：

```text
d49f07715cd7fadebf9aad56c669e80fc00c12ff3ef14b5807de59db1a094183  Z_8_0435.bin
```

同时，如需独立复核核心文档二（`v1.3`）引用的 `350` 个 `C 3.11` ARM64 机器字、`5` 张 `u64` 跳转表、`3` 张 `u32` 映射表、间接引用扫描与 `47` 组 Unicorn 原指令回放（回放另需 `unicorn==2.1.4`），可运行只读校验脚本：

```bash
python global_conclusions/scripts/verify_nikon_z8_af_architecture.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1

# [可选] Unicorn 原指令回放 47 组合成用例
python -B global_conclusions/scripts/replay_z8_af311.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1
```

> **刷机与回退提示**：本工具集按 GPL-3.0 协议开源（**NO WARRANTY**）。刷入任何只读观测固件或回退官方 `Z_8_0311.bin` 前，若机身曾启用非原厂裁切画幅请先恢复 **`FX (36x24)`**；测试结束后随时刷入尼康官方 `Z_8_0311.bin` 即可 100% 恢复原厂 `C 3.11`。

---

## 仓库目录结构与历史版本归档

```text
.
├── README.md                                  # 项目门户与核心入口索引（本文件）
├── README.en.md                               # English Project Portal & Quick-Start Index
├── global_conclusions/                        # [长期维护中枢] 两大核心文档、两轮对抗审查、图谱与 350 字校验/47 例回放套件
│   ├── Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md   # 核心文档一：问题现象图谱与归因演进总账 (v1.4)
│   ├── Nikon_Z8_EXPEED7_AF_Logic_Reference.md            # 核心文档二：C 3.11 自动对焦逻辑技术参考手册 (v1.3)
│   ├── Nikon_Z8_AF_Adversarial_Review.md                 # 针对 v1.0 的独立对抗审查与反证记录 (处置见手册第 13 节)
│   ├── Nikon_Z8_AF_Adversarial_Review_v12.md             # 针对 v1.2 的独立边界复核意见 (处置见手册第 15 节)
│   ├── figures/                                          # atlas_fig1..3 全局机理与实证对比图谱 (fig3 仅作 v1.0 示意)
│   ├── data/                                             # 10,311 条 Capstone 反汇编文本 (125 窗口)、350 字摘要、47 组回放与门禁报告
│   └── scripts/                                          # verify_nikon_z8_af_architecture.py 与 replay_z8_af311.py
├── firmware_telemetry/                        # 历代与最新只读遥测固件构建器、解码器、仿真测试与纯文本审计清单
│   ├── README_v53_Build_Guide.md              # 最新 E7AT v5.3 (04.35) 构建、仿真与解码完整说明
│   ├── af_telemetry_v53_build.py              # [最新] Z8 C 3.11 -> 04.35 (E7AT v5.3 四槽位影子锦标赛)
│   ├── test_v53_firmware_and_decode.py        # [最新] 295 条存储静态审计 + 9 场景 AArch64 仿真自检套件
│   ├── af_telemetry_decode.py                 # .NEF / .JPG 遥测解码器（兼容 E7AT v1 至 v5.3）
│   ├── af_telemetry_v5_build.py / v4 / build  # 历代 04.32 / 04.28 / 04.24 只读观测固件构建器
│   ├── empirical_audit_gate.py                # G1-G6 统计反循环、回归残差、红噪声频谱与方向伤害门禁
│   └── audit/                                 # SHA256SUMS.txt 与 04.24/04.28/04.29/04.32/04.35 纯文本审计清单
├── reports/                                   # 历代阶段深度技术专报（研究 2.0、研究 2.2 与空间网格逆向专报）
├── data/                                      # 开源清洗遥测与配准清晰度 CSV 数据集（数据集 I 至 IV）
├── assets/                                    # 导读图、实拍切片与历代核心实证图表
└── archive/                                   # 历代首页完整历史快照（保持全链路可追溯）
    ├── study_2.2_20261216/                    # 研究 2.2 归档首页（10,172 张基线 + E7AT v5）
    ├── study_2.0_20261213/                    # 研究 2.0 归档首页（7,918 张基线 + E7AT v4）
    └── study_1.0_20261212/                    # 研究 1.0 原始快照归档（含五项正式撤回声明）
```

### 历代技术专报与归档快照直达

- **阶段技术专报**：[研究 2.2 技术专报（单格相位、Shadow-S1 与双稳态遮挡）](reports/Z8_EXPEED7_BirdAF_Study2.2_Technical_Report.md) · [空间相位网格三点逆向专报](reports/Z8_EXPEED7_BirdAF_Study2.2_Track1_Spatial_PDAF_RE_Report.md) · [研究 2.0 完整技术报告（三级管线与鸟模 A/B）](reports/Z8_EXPEED7_BirdAF_Study2_Technical_Report.md)
- **历史首页归档**：[研究 2.2 归档 (`2026-12-16`)](archive/study_2.2_20261216/README_Study2.2_Archived.md) · [研究 2.0 归档 (`2026-12-13`)](archive/study_2.0_20261213/README_Study2.0_Archived.md) · [研究 1.0 归档与撤回说明 (`2026-12-12`)](archive/study_1.0_20261212/README_Study1.0_Archived.md)
