# CovFuzzAgent

**简体中文** | [English](README.en.md)

CovFuzzAgent 是一个面向 C 语言解析库的《软件测试》课程项目，研究结合执行诊断与覆盖率反馈的闭环模糊测试生成方法。实验在 `libxml2` 与 `libarchive` 两个项目上各比较六种配置，完整记录每轮候选是否通过冒烟检查、最终保留套件及其耗时与模型用量。

**最优配置因被测项目而异。** 在 `libxml2` 上，`Full` 首轮即达到 49.65% 的目标模块行覆盖率；在 `libarchive` 上，`Full` 经三轮迭代升至 44.91%，仍低于单轮配置 `A1` 的 53.56%。以上结果均来自单次独立会话，未估计多次运行间的波动。

## 快速核对论文结果

仓库已包含全部冻结实验记录。**查阅与校验已保存结果无需课程源码包、编译工具链、模型服务或 API 密钥。**

| 论文位置 | 对应证据文件 | 核对要点 |
| --- | --- | --- |
| 图 2–图 3 | [冻结源码快照（`c7a5b28`）](https://github.com/Finger-von-Frings/covfuzz-agent/tree/c7a5b281f1c0c3fd8a4a410211189b7d21cfaa2b/covfuzz_agent) | 论文代码片段与实验归档版本一致 |
| 表 3、图 4 | [覆盖率汇总表](results/ablation/ablation_summary.csv) | 12 组保留套件的覆盖率分子分母、总耗时与 Token 用量 |
| 第 5.1–5.2 节 | [逐轮轨迹汇总](results/ablation/ablation_summary.json) | 各会话独立基线、逐轮结果、分文件统计与最终择优 |
| 图 5 | [libarchive Full 轨迹](results/ablation/libarchive/05_full_deepseek/trajectory.json) | 起始套件及三轮迭代的行覆盖率变化 |
| 图 6 | [人工条件评测明细](results/fault_eval/fault_eval_results.csv) | 5 组配置 × 6 项预设条件，共 30 条记录 |
| 第 5.6 节 | [libarchive A2 轨迹](results/ablation/libarchive/03_harness_only_deepseek/trajectory.json) | 前两轮编译失败、第 3 轮低于起始覆盖而回退基线 |

论文报告的实现与实验数据均严格对应 [提交 `c7a5b28`](https://github.com/Finger-von-Frings/covfuzz-agent/tree/c7a5b281f1c0c3fd8a4a410211189b7d21cfaa2b)。后续追加的文件保护机制、回归自检与文档/注释同步均未重新运行实验，也不据此主张性能变化。部分较长执行日志在归档中为节选，JSON 文件完整保留了逐轮记录结果。

### 免环境一键校验归档证据

在未改写文件字节的 Git 检出目录下运行以下命令即可执行全部 12 项只读校验（仅依赖 Git 与 Python 标准库）：

```bash
python3 -B -m unittest discover -s tests -v
```

- [归档证据校验（`tests/test_archive.py`）](tests/test_archive.py)：核验 `results/ablation/` 与 `results/fault_eval/` 下全部 **1,229 个受版本控制文件** 的排序 SHA-256 清单摘要、12 组会话汇总、24 轮计数与成本、两轮归档产物一致性以及 30 条条件评测记录。（若检出时自动转换了换行符，字节比对可能失败。）
- [文件保护校验（`tests/test_file_safety.py`）](tests/test_file_safety.py)：基于临时夹具验证防覆盖输出守卫，以及正常返回或抛出 Python 异常时的自动恢复逻辑。

上述测试为事后补充的回归校验，原实验开发阶段未包含该测试集；这些校验不会执行生成的模糊测试驱动，也不验证大模型生成行为。

## 实验设计

覆盖率统计范围严格限定在 `libxml2 2.15.4` 的 `xmlreader.c`，以及 `libarchive 3.8.11` 的 `archive_read.c` 与 `archive_read_support_format_tar.c`（不能据此推算整个项目的覆盖率）。在 `libarchive` 上，起始套件覆盖读取框架 559/1,160 行（48.19%）与 TAR 解析文件 489/2,496 行（19.59%），两文件按行数加权合计为 1,048/3,656 行（28.67%）。

| 组别 | 生成轮数 | 配置差异 |
| --- | ---: | --- |
| `B0` | 0 | 课程起始驱动、语料与字典（官方基线） |
| `P0` | 2 | 早期原型：直接输出文本样本，简化诊断反馈 |
| `A2` | 3 | 仅修改驱动，固定起始语料与字典 |
| `A1` | 1 | 单轮联合生成驱动、种子脚本与字典，不注入基线覆盖缺口 |
| `Full` | 3 | 完整闭环：联合生成三类产物，提供基线与后续覆盖反馈及诊断修复 |
| `ModelComp` | 3 | 沿用 `Full` 流程，切换为本地 `Qwen3-4B` 模型 |

已归档会话对每次**正式评估**统一设置 15,000 次执行预算与随机种子 17，且每次会话均独立评估各自的起始套件。各组的生成轮数、修复次数与实际完成的评估次数不同；报告的耗时为整个会话的起止时间（例如 `libarchive B0` 耗时 33.73 秒，包含一次性构建准备，无法单独拆出构建时间）。部分模型用量记录可能不完整，且不同模型后端的分词与计费口径不可直接等价折算。

## 覆盖率结果总表

[套件择优规则（`c7a5b28` `agent_loop.py#L419-L430`）](https://github.com/Finger-von-Frings/covfuzz-agent/blob/c7a5b281f1c0c3fd8a4a410211189b7d21cfaa2b/covfuzz_agent/agent_loop.py#L419-L430) 对符合条件的候选按覆盖行数优先、覆盖分支数次之择优，两项相等时允许替换当前套件。在各组 `trajectory.json` 中，最后一个 `kept_as_best: true` 的轮次对应最终保留套件；若没有任何生成候选胜出，则该行保留该会话的起始套件。

**†** 标示全部候选均未替换起始套件的 5 组配置。`libxml2` 各会话独立起始行覆盖率在 21.48%～21.66% 之间波动。加粗行为各项目行覆盖率最高配置。

| 项目 | 配置 | 模型 | 行覆盖率 | 函数覆盖率 | 分支覆盖率 | 区域覆盖率 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| libxml2 | `B0` | — | 21.66% (742/3426) | 19.01% (23/121) | 19.15% (430/2246) | 24.45% |
| libxml2 | `P0`† | `deepseek-chat` | 21.51% (737/3426) | 19.01% (23/121) | 18.97% (426/2246) | 24.31% |
| libxml2 | `A2` | `deepseek-chat` | 42.06% (1441/3426) | 66.94% (81/121) | 33.75% (758/2246) | 44.87% |
| libxml2 | `A1` | `deepseek-chat` | 48.37% (1657/3426) | 66.94% (81/121) | 43.19% (970/2246) | 53.77% |
| **libxml2** | `Full` | **`deepseek-chat`** | **49.65% (1701/3426)** | **68.60% (83/121)** | **44.92% (1009/2246)** | **54.96%** |
| libxml2 | `ModelComp`† | `qwen3:4b-instruct` | 21.48% (736/3426) | 19.01% (23/121) | 18.79% (422/2246) | 24.24% |
| libarchive | `B0` | — | 28.67% (1048/3656) | 46.85% (52/111) | 21.20% (388/1830) | 26.63% |
| libarchive | `P0`† | `deepseek-chat` | 28.67% (1048/3656) | 46.85% (52/111) | 21.20% (388/1830) | 26.63% |
| libarchive | `A2`† | `deepseek-chat` | 28.67% (1048/3656) | 46.85% (52/111) | 21.20% (388/1830) | 26.63% |
| **libarchive** | `A1` | **`deepseek-chat`** | **53.56% (1958/3656)** | **73.87% (82/111)** | **45.30% (829/1830)** | **54.60%** |
| libarchive | `Full` | `deepseek-chat` | 44.91% (1642/3656) | 68.47% (76/111) | 34.70% (635/1830) | 43.04% |
| libarchive | `ModelComp`† | `qwen3:4b-instruct` | 28.67% (1048/3656) | 46.85% (52/111) | 21.20% (388/1830) | 26.63% |

## 逐轮记录要点

两个项目共执行 24 轮生成，其中 12 轮最终通过冒烟检查（6 轮首次通过，6 轮经修订后通过），8 轮替换了当时保留的套件（同一轮内的修复重试不单独计入生成轮次）。

- **libxml2**：[Full](results/ablation/libxml2/05_full_deepseek/trajectory.json) 比 [A1](results/ablation/libxml2/02_oneshot_deepseek/trajectory.json) 多覆盖 44 行（+1.28 个百分点），但 Token 用量为 193,791（耗时 180.0 秒），`A1` 为 10,777 Token（耗时 23.5 秒）；其中第 2、3 轮消耗了 167,962 Token。由于两组首轮提示已不同且 `Full` 最终保留首轮产物，该对比不能将 1.28 个百分点的差异单独归因于后续反馈。
- **libarchive**：`Full` 从起始 28.67% 依次提升至 41.93%、44.61% 与 44.91%，第 3 轮仅在 TAR 文件上多覆盖 11 行、框架行数不变；且第 2、3 轮归档的驱动、脚本、字典与语料文件集合（每轮 106 个文件）内容完全相同，新增覆盖不能归因于新生成套件。[A1](results/ablation/libarchive/02_oneshot_deepseek/trajectory.json) 比 `Full` 多覆盖 316 行，且耗时更短（24.8 秒对 87.9 秒）。
- **回退情形**：`libarchive A2` 前两轮编译失败，第 3 轮行覆盖率仅 21.14%，故保留 28.67% 起始套件；`P0` 在两项目上均保留起始套件；`ModelComp` 在两项目均无候选通过冒烟检查。逐轮记录能够清晰区分“未通过基本检查”与“通过检查但未超过基线”。

## 人工触发条件评测

六个插桩条件在满足预设程序状态时输出唯一标记并主动中止，评测脚本以该标记是否出现判定命中。所列 CWE 标签仅说明模拟场景；命中表明对应触发条件可达，不能独立证明相应内存错误真实发生。

| 配置 | XML 条件 | TAR 条件 | 合计 |
| --- | ---: | ---: | ---: |
| `B0` | 0/3 | 0/3 | 0/6 |
| `A2` | 0/3 | 0/3 | 0/6 |
| `A1` | 3/3 | 3/3 | 6/6 |
| `Full` | 1/3 | 3/3 | 4/6 |
| `ModelComp` | 0/3 | 0/3 | 0/6 |

`0` 表示未记录到目标标记。已归档条件评测未保存退出码与实际完成执行次数，仅凭 `libxml2 A2` 较短的运行时间不足以单独确认其提前中止或完整跑满。`P0` 未参与该项评测；其余五组各评测六项，共 30 条记录，可在 [fault_eval_results.csv](results/fault_eval/fault_eval_results.csv) 中按配置统计 `detected` 为真的数量。在 `libxml2` 上，行覆盖率最高的 `Full` 命中的预设条件反而少于 `A1`。

原始 CSV 中的 `runs_to_crash` 仅取日志中最后一条可解析进度（无匹配时默认填 1），无法代表精确首次命中执行次数或加速倍数。探索过程中另保存的一份 AddressSanitizer 异常观察（[results/real_vulnerability/](results/real_vulnerability/)）不属于上述 30 条受控评测，本研究不据此主张上游归属、首次发现或跨组比较结论。

## 仓库结构与环境说明

- [智能体核心模块（`covfuzz_agent/`）](covfuzz_agent/)：包含上下文抽取、模型客户端、编译执行、覆盖率分析、候选择优与文件保护逻辑。
- [批量实验脚本（`scripts/`）](scripts/)：定义消融与条件评测流程；[目标规格（`targets/`）](targets/) 与 [人工条件清单（`fault_benchmarks/faults_manifest.json`）](fault_benchmarks/faults_manifest.json) 记录实验范围。
- **区分查阅归档与重新实验**：
  - 查阅已保存实验证据及运行 `tests/` 校验**不需要**外部源码或模型服务。
  - 若需重新运行实验，须自行准备课程目标代码包或已有工作区（本仓库不分发课程压缩包；若两者均不存在，[targets/setup_targets.sh](targets/setup_targets.sh) 会直接退出）。默认情况下，`targets/setup_targets.sh` 在 `./workspaces` 下初始化工作区，批量实验脚本预期工作区位于仓库上一级目录 `../workspaces`。
  - 完整对比实验同时使用了在线 DeepSeek 接口与本地 Ollama 模型；重新运行会产生模型调用开销，输出默认写入 `local-runs/`，与已冻结的 `results/` 目录隔离。

### 重新运行实验所需的环境依赖

- **操作系统**：Ubuntu 22.04 / 24.04 LTS（或 WSL2）
- **工具链**：`clang-18`、`clang++-18`、`llvm-profdata-18`、`llvm-cov-18`、`cmake >= 3.22`、`ninja`、`python3 >= 3.10`
- **大模型后端**（按需任选或同时配置）：
  1. **在线 OpenAI 兼容 API**（如 DeepSeek `deepseek-chat`）：
     ```bash
     export DEEPSEEK_API_KEY="sk-your-api-key"
     export DEEPSEEK_BASE_URL="https://api.deepseek.com/v1"
     ```
  2. **本地离线 Ollama**（无需 API Key）：
     ```bash
     ollama serve &
     ollama pull qwen3:4b-instruct
     ```

## 文件保护机制

批量实验输出与补丁副本默认隔离保存在 `local-runs/`，程序不会自动清空已存在的输出目录；会话输出守卫也会拒绝写入归档目录 `results/` 内部，准备脚本同样拒绝覆盖已存在且未初始化的项目目录。

文件守卫会在正常返回或 Python 异常退出时恢复会话前的原始驱动与临时改动的源文件，但不覆盖操作系统崩溃、强杀进程或并发编辑场景，重要工作请自行做好备份。
