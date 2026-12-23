# CovFuzzAgent

[简体中文](README.md) | **English**

CovFuzzAgent is a software testing course project on feedback-guided test generation for two C libraries. The study compares six configurations per library. It records which candidates passed initial checks, which suites were retained, and how much time and model usage each session required.

**The best configuration depended on the project.** Full reached 49.65% line coverage on libxml2 in its first round. On libarchive, Full improved across three rounds but finished at 44.91%, below the one-round configuration A1 at 53.56%. These are individual sessions, with no estimate of run-to-run variability.

## Check the reported results

The following records are included in the repository. Reviewing them requires no course archive, build toolchain, model service, or API key.

| Paper | Evidence | What to check |
| --- | --- | --- |
| Figures 2–3 | [Frozen source snapshot (`c7a5b28`)](https://github.com/Finger-von-Frings/covfuzz-agent/tree/c7a5b281f1c0c3fd8a4a410211189b7d21cfaa2b/covfuzz_agent) | Source excerpts correspond to the archived version |
| Table 3 and Figure 4 | [Coverage summary](results/ablation/ablation_summary.csv) | Twelve retained suites, coverage denominators, elapsed seconds and token counts |
| Sections 5.1–5.2 | [Session and round records](results/ablation/ablation_summary.json) | Session-specific baseline, round outcomes, per-file counts and final selection |
| Figure 5 | [libarchive Full trajectory](results/ablation/libarchive/05_full_deepseek/trajectory.json) | Coverage at the start and after each of three rounds |
| Figure 6 | [Condition evaluation](results/fault_eval/fault_eval_results.csv) | Thirty observations across five configurations and six conditions |
| Section 5.6 | [libarchive A2 trajectory](results/ablation/libarchive/03_harness_only_deepseek/trajectory.json) | Two compilation failures followed by a candidate below the starting coverage |

The paper reports the implementation and data from [commit c7a5b28](https://github.com/Finger-von-Frings/covfuzz-agent/tree/c7a5b281f1c0c3fd8a4a410211189b7d21cfaa2b). Subsequent file protection checks, regression tests, and documentation/comment alignments were not used in these experiments. No experiment was repeated for this revision. Some long execution logs are excerpts. The JSON files retain the recorded round outcomes.

### Verify the archive without running experiments

From a Git checkout with unchanged file bytes, run `python3 -B -m unittest discover -s tests -v`. These checks need only Git and the Python standard library.

- [Evidence tests](tests/test_archive.py) verify the digest of a sorted SHA-256 manifest for 1,229 tracked files, 12 session summaries, round totals, two sets of archived artifacts, and 30 condition records. A checkout that rewrites line endings can fail the byte comparison.
- [File protection tests](tests/test_file_safety.py) use temporary fixtures for output refusal and restoration after normal and exceptional exits.

These are new regression checks. The original development tests were not included in the archived checkout. The checks do not execute generated files or validate model behavior.

## Study design

The evaluated scope is `xmlreader.c` in libxml2 2.15.4 and two files, `archive_read.c` and `archive_read_support_format_tar.c`, in libarchive 3.8.11. Coverage percentages apply only to these modules. For libarchive, the baseline covered 559 of 1,160 framework lines and 489 of 2,496 TAR lines (19.59%). The pooled result was 1,048 of 3,656 lines (28.67%).

| ID | Generation rounds | Configuration |
| --- | ---: | --- |
| B0 | 0 | Course starter suite |
| P0 | 2 | Early prototype with text samples and limited diagnostic feedback |
| A2 | 3 | Driver changes only, with the starter corpus and dictionary held fixed |
| A1 | 1 | Joint generation without baseline coverage information |
| Full | 3 | Joint generation with baseline and subsequent coverage feedback |
| ModelComp | 3 | Full workflow with local Qwen3-4B |

The archived runs set a budget of 15,000 executions **per formal evaluation** and a seed of 17. Each session also evaluated its own starting suite. Generation rounds, retries and completed evaluations varied. The reported time includes the entire session. The libarchive B0 session took 33.73 seconds, including setup. Separate build timing is unavailable. Some model usage records may be incomplete, and counts across providers are not directly comparable.

## Reading the coverage table

The [selection rule (`c7a5b28` `agent_loop.py#L419-L430`)](https://github.com/Finger-von-Frings/covfuzz-agent/blob/c7a5b281f1c0c3fd8a4a410211189b7d21cfaa2b/covfuzz_agent/agent_loop.py#L419-L430) compares eligible candidates by covered lines, then covered branches to break ties. Equal pairs can replace the current suite. In each trajectory, the last round with `kept_as_best: true` identifies the retained candidate. If no generated candidate was retained, the row reports that session's starting suite.

**†** marks the five generated configurations that retained their starter suite. Baseline coverage varied between 21.48% and 21.66% across libxml2 sessions. Bold rows have the highest line coverage within each project.

| Target | Configuration | Model | Line Cov | Func Cov | Branch Cov | Region Cov |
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

## What the round records show

Across the two projects, 12 of 24 generation rounds passed the smoke check (6 on the first try and 6 after repairs). Eight rounds replaced the current suite. A repair attempt within a round does not count as another round.

- **libxml2.** [Full](results/ablation/libxml2/05_full_deepseek/trajectory.json) covered 44 more lines than [A1](results/ablation/libxml2/02_oneshot_deepseek/trajectory.json), a difference of 1.28 percentage points. Full used 193,791 tokens and 180.0 seconds, compared with 10,777 tokens and 23.5 seconds for A1. Rounds two and three accounted for 167,962 of the 193,791 recorded tokens. The first prompts differed, and Full retained its first candidate. The comparison cannot isolate the effect of later feedback.
- **libarchive.** Full progressed from 28.67% to 41.93%, 44.61% and 44.91%. The last round covered 11 additional TAR lines and the same number of framework lines. The archived drivers, scripts, dictionaries and corpus files from rounds two and three have identical content multisets (106 files per round). The difference cannot be attributed to a newly generated suite. [A1](results/ablation/libarchive/02_oneshot_deepseek/trajectory.json) covered 316 more lines than Full and took 24.8 seconds versus 87.9 seconds.
- **Fallbacks.** The first two libarchive A2 candidates failed to compile. The third covered 21.14%, so the session retained its 28.67% starting suite. P0 retained its starter on both projects. ModelComp had no candidate pass the smoke check on either project. These outcomes distinguish a failed check from a valid candidate that did not improve coverage.

## Artificial condition evaluation

Each of six instrumented conditions emits a unique marker and stops execution when reached. The evaluator records a hit when that marker appears. The CWE labels describe the scenarios being simulated. A hit establishes that a condition was reached, without independently confirming an instance of the named memory error.

| Configuration | XML conditions | TAR conditions | Total |
| --- | ---: | ---: | ---: |
| B0 | 0/3 | 0/3 | 0/6 |
| A2 | 0/3 | 0/3 | 0/6 |
| A1 | 3/3 | 3/3 | 6/6 |
| Full | 1/3 | 3/3 | 4/6 |
| ModelComp | 0/3 | 0/3 | 0/6 |

A zero means no marker was recorded. Exit codes and completed execution counts are unavailable for the archived condition evaluations. The short XML A2 elapsed times alone cannot establish early termination or completion. P0 was omitted from this evaluation. The five groups contributed six rows each. Count `detected` values by configuration in the [CSV](results/fault_eval/fault_eval_results.csv). For libxml2, the configuration with the most covered lines reached fewer of the three conditions than A1.

The archived `runs_to_crash` value comes from the last matching progress message and defaults to 1 if none was found. It cannot establish an exact first-hit count or a speedup factor. A separate sanitizer observation from exploratory testing ([results/real_vulnerability/](results/real_vulnerability/)) falls outside these 30 records. The study does not establish upstream attribution, novelty or a group-level comparison for that observation.

## Repository and environment

- [Agent modules](covfuzz_agent/) contain the context, model, execution, coverage and selection logic.
- [Study scripts](scripts/) define the groups and save the results. The [target specifications](targets/) and [condition descriptions](fault_benchmarks/faults_manifest.json) document the experimental scope.
- **Reviewing records vs. repeating experiments:** Inspecting archived records and running `tests/` require no external packages or model backends. Repeating the original study requires course-provided packages or an existing course workspace (not distributed here; [targets/setup_targets.sh](targets/setup_targets.sh) exits if neither is available). By default, `targets/setup_targets.sh` prepares `./workspaces` while the batch study scripts read `../workspaces` relative to the repository root.
- The full comparison used both an online DeepSeek backend and a local Ollama backend. A new run can incur model charges. New outputs write to `local-runs/` and remain separate from archived files under `results/`.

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

## File protection

Batch outputs and generated patch copies are local to `local-runs/`. An existing output directory is never cleared automatically. The session output guard also rejects paths inside the archived results tree. The setup script refuses to replace an existing, unprepared project directory.

The file guards restore the pre-session driver and any temporarily changed source file after a normal return or Python exception. They do not cover an operating system crash, a forced process kill or concurrent editing. Keep separate backups of work in progress.
