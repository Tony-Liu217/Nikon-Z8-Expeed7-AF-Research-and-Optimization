# `global_conclusions` 全局核心结论与动态知识库

本目录是 `Nikon Z8 / EXPEED 7` 自动对焦研究项目的**长期动态维护中枢**，将历代室内外七阶段测试与固件三点逆向中的核心发现沉淀为两份持续演进的主文档，避免关键逆向事实与可复现现象被淹没在阶段报告目录中。

## 目录内容

| 文件 / 子目录 | 定位与受众 | 核心内容 |
| :--- | :--- | :--- |
| [`Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md`](Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md) | 面向摄影师与维护者的**问题图谱与归因总账** | 9 大可复现对焦现象（P1 至 P9）、3 大已证伪常见误判（M1 至 M3）、四代认知推翻与重构时间线、基于最新固件逻辑的通俗解释、待证队列与版本日志 |
| [`Nikon_Z8_EXPEED7_AF_Logic_Reference.md`](Nikon_Z8_EXPEED7_AF_Logic_Reference.md) | 面向固件逆向与遥测开发的**对焦逻辑技术参考手册** | `Z8 C 3.11` 11 个对焦子系统的 ARM64 控制流、结构体偏移、`col_span` 三档选点伪代码、跨核黑盒边界（B1/B2/B3）与三点闭环状态表 |
| [`scripts/verify_nikon_z8_af_architecture.py`](scripts/verify_nikon_z8_af_architecture.py) | 固件逆向可复现校验脚本 | 在只读 `Z_8_0311.bin` 上验证 `198` 条精确 ARM64 机器码与 `3` 条附加断言，导出 `data/nikon_z8_af_disasm_proof.txt` 与 `data/nikon_z8_af_re_digest.json` |
| [`data/nikon_z8_af_disasm_proof.txt`](data/nikon_z8_af_disasm_proof.txt) | 纯文本 Capstone 反汇编证据 | `2,365` 条覆盖 11 个对焦子系统关键窗口的 ARM64 指令清单（零专有二进制） |
| [`data/nikon_z8_af_re_digest.json`](data/nikon_z8_af_re_digest.json) | 结构化逆向核验摘要 | `198` 条已核实精确机器码、段边界、常量表与跨核黑盒边界 JSON |
| `figures/` | 面向现象总账的精炼可视化图谱 | `atlas_fig1_flat_vs_3d_drift_and_area_convergence.png`、`atlas_fig2_wire_bistability_and_outdoor_regimes.png`、`atlas_fig3_mechanism_diagram_and_hypothesis_timeline.png` |

## 本地只读复现逆向核验命令

需自备尼康官方原版 `Z_8_0311.bin`（SHA-256 `d67413c2ede6b9ce8887175f20700bd9fbad2a973a4820968c45503d15d80d96`）与开源 `NikonFirmwarePatch-v0.5.1` 工具包，以及 `capstone==5.0.7`：

```bash
python global_conclusions/scripts/verify_nikon_z8_af_architecture.py \
  --firmware /path/to/Z_8_0311.bin \
  --toolkit /path/to/NikonFirmwarePatch-v0.5.1
```

## 动态维护纪律

1. 每完成一轮新固件逆向、只读影子实拍或独立复核，须同步评估并修订本目录两份主文档。
2. 若新证据修正或推翻了旧解释，严禁静默覆盖删除历史，必须在 [`Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md`](Nikon_Z8_AF_Phenomena_and_Attribution_Ledger.md) 的演进总账与修订日志中完整保留“旧解释 -> 证伪证据 -> 新解释”。
3. 所有新增结论均恪守四级证据标注（`[直接观测]`、`[全链路指令事实]`、`[受控统计推断]`、`[未标定假说/待证]`），未经独立真值与干净上下文对抗复核前不得升格为定论。
