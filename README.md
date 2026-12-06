# CovFuzzAgent: Closed-Loop Coverage & Sanitizer Guided Fuzzing Agent

**CovFuzzAgent** is an automated white-box fuzzing AI agent for enterprise C/C++ software projects, built for the SYSU *Software Testing* Final Research Paper (Topic 1: *Building a Software Testing Agent*).

Given a target C library, public header files, and an initial starter harness, **CovFuzzAgent** closes the loop across:
1. **Static Symbol-Grounded Context Extraction**: Parses public C headers (`xmlreader.h`, `archive.h`, `archive_entry.h`) and cross-filters declarations against compiled static archive symbol tables (`nm --defined-only`) to eliminate `#ifdef` dead-symbol hallucinations.
2. **Tri-Artifact Co-Generation (`driver.c` + `gen_seeds.py` + `target.dict`)**: Synthesizes multi-path C11 LibFuzzer drivers alongside programmatic Python binary seed generators (capable of computing valid 512-byte TAR octal header checksums, PAX extended records, GNU longname blocks, and namespaced XML trees) and lexical fuzzer dictionaries.
3. **Incremental Compilation & Sanitizer Stack-Frame Triage**: Compiles candidates incrementally with `Clang-18` (`-fsanitize=fuzzer,address` + `LeakSanitizer` + `-fprofile-instr-generate -fcoverage-mapping`), runs a 300-exec smoke check, attributes LSan/ASan failures between **harness bugs** (e.g., unfreed `xmlChar*` return values vs. borrowed `Const` pointers) and **target library crashes**, and drives automated self-repair.
4. **Fine-Grained `llvm-cov` Feedback Evolution**: Executes controlled fixed-budget LibFuzzer campaigns (`-runs=15000 -seed=17`), extracts uncovered public APIs, uncovered internal static parser functions, and partially-covered branch hotspots from `llvm-cov export` JSON, and iteratively evolves the test suite.

---

## Repository Structure

```text
covfuzz-agent/
├── covfuzz_agent/
│   ├── cli.py                  # Unified CLI entry point
│   ├── agent_loop.py           # Closed-loop state machine, monotonic selection & trajectory logger
│   ├── context_extractor.py    # Tool 1: Header parser + static library nm symbol cross-filter
│   ├── executor.py             # Tools 2 & 3: Incremental CMake/Ninja builder, seed runner & Sanitizer triage
│   ├── coverage_analyzer.py    # Tool 4: llvm-profdata/llvm-cov JSON hotspot & gap extractor
│   ├── prompts.py              # Grounded system, repair, and coverage-evolution prompt templates
│   └── llm_client.py           # Dependency-free OpenAI/DeepSeek & local Ollama HTTP client
├── targets/
│   ├── setup_targets.sh        # Automated workspace builder for libxml2 2.15.4 & libarchive 3.8.11
│   ├── libxml2_spec.json       # Target specification & API ownership rules for libxml2
│   └── libarchive_spec.json    # Target specification & format rules for libarchive
├── fault_benchmarks/
│   ├── faults_manifest.json    # 6 stratified realistic C defects (CWE-125/476/416/190/122/787)
│   └── *.patch                 # Standard unified diff patches for fault-injection verification
├── scripts/
│   ├── run_ablation_experiments.py  # Controlled 6-mode ablation & cross-model benchmark runner
│   └── run_fault_evaluation.py      # Automated fault detection rate & runs-to-crash evaluator
├── results/                    # Preserved real experiment trajectories, generated drivers, seeds & coverage
├── requirements.txt            # Zero third-party deps required for core agent execution
└── run_all_experiments.sh      # One-click full reproduction script
```

---

## Prerequisites & Environment Setup

- **OS**: Ubuntu 22.04 / 24.04 LTS (or WSL2)
- **Toolchain**: `clang-18`, `clang++-18`, `llvm-profdata-18`, `llvm-cov-18`, `cmake >= 3.22`, `ninja`, `python3 >= 3.10`
- **LLM Backend** (choose either or both):
  1. **Online OpenAI-Compatible API** (e.g., DeepSeek `deepseek-chat`):
     ```bash
     export DEEPSEEK_API_KEY="sk-your-api-key"
     export DEEPSEEK_BASE_URL="https://api.deepseek.com/v1"
     ```
  2. **Local Offline Ollama** (zero API key required):
     ```bash
     ollama serve &
     ollama pull qwen3:4b-instruct
     ```

---

## Quick Start

### 1. Run a Single Closed-Loop Agent Task

```bash
# Prepare target workspaces
bash targets/setup_targets.sh ./workspaces

# Run Full CovFuzzAgent (3 feedback iterations) on libxml2 with DeepSeek-Chat
CC=clang-18 CXX=clang++-18 LLVM_PROFDATA=llvm-profdata-18 LLVM_COV=llvm-cov-18 \
python3 -m covfuzz_agent.cli \
  --target libxml2 \
  --mode full \
  --provider deepseek \
  --workspace-root ./workspaces \
  --output-dir ./results/demo_libxml2 \
  --iterations 3 \
  --runs 15000 \
  --seed 17

# Or run offline with local Ollama (qwen3:4b-instruct)
CC=clang-18 CXX=clang++-18 LLVM_PROFDATA=llvm-profdata-18 LLVM_COV=llvm-cov-18 \
python3 -m covfuzz_agent.cli \
  --target libarchive \
  --mode full \
  --provider ollama \
  --model qwen3:4b-instruct \
  --workspace-root ./workspaces \
  --output-dir ./results/demo_libarchive
```

### 2. One-Click Full Experiment Reproduction

```bash
chmod +x run_all_experiments.sh
./run_all_experiments.sh
```

All generated C harnesses (`driver.c`), programmatic seed generators (`gen_seeds.py`), dictionaries (`target.dict`), Sanitizer repair logs, `llvm-cov` reports (`coverage.txt`), and JSON trajectories (`trajectory.json`) are saved under `results/`.

---

## Key Experimental Results (`-runs=15000 -seed=17`, Clang/LLVM 18)

### 1. Coverage & Ablation Benchmark (`libxml2 2.15.4` & `libarchive 3.8.11`)

| Target | Configuration | Model | Line Cov | Func Cov | Branch Cov | Region Cov |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **libxml2** | `B0`: Course Starter Baseline | — | 21.66% (742/3426) | 19.01% (23/121) | 19.15% (430/2246) | 24.45% |
| **libxml2** | `P0`: Naive Prototype (Raw Seeds / No Triage) | `deepseek-chat` | 21.51% (737/3426) | 19.01% (23/121) | 18.97% (426/2246) | 24.31% |
| **libxml2** | `A2`: Iterative Harness-Only (No Seed/Dict) | `deepseek-chat` | 42.06% (1441/3426) | 66.94% (81/121) | 33.75% (758/2246) | 44.87% |
| **libxml2** | `A1`: One-Shot Co-Gen (No Cov Feedback) | `deepseek-chat` | 48.37% (1657/3426) | 66.94% (81/121) | 43.19% (970/2246) | 53.77% |
| **libxml2** | **`Full`: CovFuzzAgent (Closed-Loop)** | **`deepseek-chat`** | **49.65% (1701/3426)** | **68.60% (83/121)** | **44.92% (1009/2246)** | **54.96%** |
| **libxml2** | `ModelComp`: Local Small Model | `qwen3:4b-instruct` | 21.48% (736/3426) | 19.01% (23/121) | 18.79% (422/2246) | 24.24% |
| **libarchive** | `B0`: Course Starter Baseline | — | 28.67% (1048/3656) | 46.85% (52/111) | 21.20% (388/1830) | 26.63% |
| **libarchive** | `P0`: Naive Prototype (Raw Seeds / No Triage) | `deepseek-chat` | 28.67% (1048/3656) | 46.85% (52/111) | 21.20% (388/1830) | 26.63% |
| **libarchive** | `A2`: Iterative Harness-Only (No Seed/Dict) | `deepseek-chat` | 28.67% (1048/3656) | 46.85% (52/111) | 21.20% (388/1830) | 26.63% |
| **libarchive** | **`A1`: One-Shot Co-Gen (Programmatic TAR)** | **`deepseek-chat`** | **53.56% (1958/3656)** | **73.87% (82/111)** | **45.30% (829/1830)** | **54.60%** |
| **libarchive** | `Full`: CovFuzzAgent (3-Iter Monotonic) | `deepseek-chat` | 44.91% (1642/3656) | 68.47% (76/111) | 34.70% (635/1830) | 43.04% |
| **libarchive** | `ModelComp`: Local Small Model | `qwen3:4b-instruct` | 28.67% (1048/3656) | 46.85% (52/111) | 21.20% (388/1830) | 26.63% |

### 2. Fault-Injection Vulnerability Detection (`fault_benchmarks/`) & Real Upstream Bug Discovery

- **Real Upstream Bug Discovered in `libxml2 2.15.4`**: During unconstrained exploration, `CovFuzzAgent` autonomously discovered a real **Heap-Use-After-Free (`CWE-416`)** in `libxml2/xmlreader.c:2451` (`xmlTextReaderGetRemainder` freeing `reader->ctxt->myDoc` while `reader->faketext->doc` remains dangling into `xmlTextReaderClose -> xmlFreeNode` at `tree.c:3444`). Standalone reproducer and 128-byte PoC are archived in [`results/real_vulnerability/`](./results/real_vulnerability/).
- **6-Fault Seeded Benchmark (`XML-F1..F3`, `TAR-F1..F3`)**:
  - `B0 (Starter Baseline)`, `A2 (Harness-Only)`, and `Qwen3-4B`: **0 / 6** faults detected.
  - `CovFuzzAgent (DeepSeek)`: Detects **all 3 checksum-gated TAR faults (`TAR-F1..F3`)** on initial seed replay (`runs=1`) and exposes `XML-F2` **11,228× faster** (`runs=1` in `Full` vs. `runs=11,228` in `A1`), while revealing state-interference trade-offs (`MoveToAttributeNo` cursor mutation before `GetAttributeNo` in `XML-F1`).

