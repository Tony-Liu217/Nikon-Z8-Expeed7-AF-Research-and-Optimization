# `global_conclusions` 全局核心结论与动态知识库

本目录是 `Nikon Z8 / EXPEED 7` 自动对焦研究项目的**长期动态维护中枢**，将历代室内外七阶段测试与固件逆向复核中的核心发现沉淀为持续演进的主文档，并完整保留独立对抗审查记录与可复现原指令回放证据，避免关键逆向事实被淹没或旧结论回流。

[独立对抗审查（v1.0）](Nikon_Z8_AF_Adversarial_Review.md)记录了对手册 `v1.0` 的独立审查意见、28 组原指令回放用例与复现方法（处置详见手册第 13 节）；[独立边界复核意见（v1.2）](Nikon_Z8_AF_Adversarial_Review_v12.md)记录了 Track B 定向深挖后针对手册 `v1.2` 的 3 项边界复核意见（处置详见手册 `v1.3` 第 15 节）。`figures/atlas_fig3_mechanism_diagram_and_hypothesis_timeline.png` 仅保留作为 `v1.0` 历史示意。

## 目录内容

| 文件 / 子目录 | 定位与受众 | 核心内容 |
| :--- | :--- | :--- |
| [`Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md`](Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md) | 面向摄影师与维护者的**问题图谱与归因总账（`v1.4`）** | 9 大可复现对焦现象（P1 至 P9）、3 大已证伪常见误判（M1 至 M3）、六轮认知演进与修订台账、经 `C 3.11` Track B 与边界复核更正的通俗解释、可证伪条件表、待证队列（Q1 至 Q7）与版本日志 |
| [`Nikon_Z8_EXPEED7_AF_Logic_Reference.md`](Nikon_Z8_EXPEED7_AF_Logic_Reference.md) | 面向固件逆向与遥测开发的**对焦逻辑技术参考手册（`v1.3`）** | `Z8 C 3.11` 11 个对焦子系统的 ARM64 控制流、结构体偏移、`col_span` 三档选点伪代码与回放对照、操作码跳表派发、跨核边界（B1/B2/B3）及第 13 至 15 节历次独立对抗审查与 Track B 深挖处置记录 |
| [`Nikon_Z8_AF_Adversarial_Review.md`](Nikon_Z8_AF_Adversarial_Review.md) | 独立对抗审查原文（针对 `v1.0`） | 针对手册 `v1.0` 的独立反汇编与 Unicorn 回放反证记录、T3/T10 统计口径核对与复现命令（处置见手册第 13 节） |
| [`Nikon_Z8_AF_Adversarial_Review_v12.md`](Nikon_Z8_AF_Adversarial_Review_v12.md) | 独立边界复核原文归档（针对 `v1.2`） | 按逐字节原文归档的外部边界复核意见（`u8[U+0x1920]`、Bank-1 7 档真实初始化、`0x40DB76B0..0x40DB7804` 写回点与双栈槽预清零；处置见手册第 15 节）。原文末尾保留审稿人本地工作区路径与临时探针命令，本公开仓库已将全部 3 项补测合入下方公开复现脚本（`350` 字校验与 `47` 例回放） |
| [`scripts/verify_nikon_z8_af_architecture.py`](scripts/verify_nikon_z8_af_architecture.py) | 固件逆向静态校验脚本 | 在只读 `Z_8_0311.bin` 上验证 `350` 条精确 ARM64 机器字、`3` 条附加断言、`5` 项指针字、`5` 张 `u64` 跳转表、`3` 张 `u32` 映射表及五类引用模式扫描（直接 `B / BL`、`ADR`、`ADRP + ADD`、`MOVZ / MOVK`、对齐 `64` 位字面量），导出 `data/nikon_z8_af_disasm_proof.txt` 与 `data/nikon_z8_af_re_digest.json` |
| [`scripts/replay_z8_af311.py`](scripts/replay_z8_af311.py) | 原指令回放脚本 | 使用 `unicorn==2.1.4` 在未修改的 `C 3.11` 机器码上回放 `47` 组合成用例（P33 种子与均值、眼头仲裁、两级区域跳表、单点轨迹投影、Grid B 空间池化、Bank-1 真实初始化 7 档分箱、双路换算栈槽写回、`u8[U+0x1920]` 写入与回填、派发跳表、EXIF 双布局等），结果归档于 `data/af311_cases.json` |
| [`data/nikon_z8_af_disasm_proof.txt`](data/nikon_z8_af_disasm_proof.txt) | 纯文本 Capstone 反汇编证据 | `10,311` 条覆盖 11 个对焦子系统、Track B 深挖与历次对抗审查窗口（`125` 个窗口）的 ARM64 指令清单与跳转表（零专有二进制） |
| [`data/nikon_z8_af_re_digest.json`](data/nikon_z8_af_re_digest.json) | 结构化逆向核验摘要 | `350` 条已核实精确机器字、段边界、`5` 张 `u64` 跳转表、`3` 张 `u32` 映射表、间接引用扫描结果与跨核黑盒边界 JSON |
| [`data/af311_cases.json`](data/af311_cases.json) / [`data/af311_gate.txt`](data/af311_gate.txt) | 回放与门禁输出封存 | `47` 组 Unicorn 原指令回放输出与 `04.24` 数据集 `G1-G6` 自动化门禁报告 |
| `figures/` | 面向现象总账的精炼可视化图谱 | `atlas_fig1_flat_vs_3d_drift_and_area_convergence.png`、`atlas_fig2_wire_bistability_and_outdoor_regimes.png`、`atlas_fig3_mechanism_diagram_and_hypothesis_timeline.png`（`atlas_fig3` 仅作 `v1.0` 历史示意） |

## 本地只读复现逆向校验与回放命令

需自备尼康官方原版 `Z_8_0311.bin`（SHA-256 `d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96`）与开源 `NikonFirmwarePatch-v0.5.1` 工具包（静态校验需 `capstone==5.0.7`，原指令回放另需 `unicorn==2.1.4`）：

```bash
# 1. 静态核验 350 个精确 ARM64 机器字、5 张跳转表、3 张映射表与引用模式扫描（只读）
python global_conclusions/scripts/verify_nikon_z8_af_architecture.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1

# 2. [可选] Unicorn 原指令回放 47 组合成用例（只读）
python -B global_conclusions/scripts/replay_z8_af311.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1
```

## 动态维护纪律

1. 每完成一轮新固件逆向、只读影子实拍或独立复核，须同步评估并修订本目录主文档。
2. 若新证据修正或推翻了旧解释，严禁静默覆盖删除历史，必须在 [`Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md`](Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md) 与 [`Nikon_Z8_EXPEED7_AF_Logic_Reference.md`](Nikon_Z8_EXPEED7_AF_Logic_Reference.md) 的修订日志中完整保留“旧解释 -> 证伪证据 -> 新解释”。
3. 所有新增结论均恪守四级证据标注（`[直接观测]`、`[全链路指令事实]`、`[受控统计推断]`、`[未标定假说/待证]`），未经独立真值与干净上下文对抗复核前不得升格为定论。
