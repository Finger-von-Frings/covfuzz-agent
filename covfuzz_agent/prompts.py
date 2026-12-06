"""Structured prompt templates and response parser for CovFuzzAgent."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import List, Optional

from .context_extractor import TargetContext
from .coverage_analyzer import CoverageReport


@dataclass
class ParsedAgentArtifacts:
    driver_c: Optional[str] = None
    seed_script_py: Optional[str] = None
    raw_seeds: List[str] = field(default_factory=list)
    dict_text: Optional[str] = None


def parse_agent_response(text: str) -> ParsedAgentArtifacts:
    """Extract ```c, ```python, ```json (raw seeds), and ```dict code blocks from LLM response."""
    out = ParsedAgentArtifacts()

    c_blocks = re.findall(r"```(?:c|cpp|C)\s*\n(.*?)```", text, flags=re.DOTALL)
    if c_blocks:
        # Pick the block containing LLVMFuzzerTestOneInput if multiple exist
        for blk in c_blocks:
            if "LLVMFuzzerTestOneInput" in blk:
                out.driver_c = blk.strip() + "\n"
                break
        if not out.driver_c:
            out.driver_c = c_blocks[0].strip() + "\n"

    py_blocks = re.findall(r"```(?:python|py)\s*\n(.*?)```", text, flags=re.DOTALL)
    if py_blocks:
        out.seed_script_py = py_blocks[0].strip() + "\n"

    dict_blocks = re.findall(r"```(?:dict|txt|text)\s*\n(.*?)```", text, flags=re.DOTALL)
    if dict_blocks:
        out.dict_text = dict_blocks[0].strip() + "\n"

    json_blocks = re.findall(r"```json\s*\n(.*?)```", text, flags=re.DOTALL)
    for jb in json_blocks:
        try:
            parsed = json.loads(jb)
            if isinstance(parsed, list):
                out.raw_seeds = [str(x) for x in parsed if isinstance(x, str)]
                break
            if isinstance(parsed, dict) and isinstance(parsed.get("seeds"), list):
                out.raw_seeds = [str(x) for x in parsed["seeds"] if isinstance(x, str)]
                break
        except Exception:
            continue

    return out


def build_system_prompt(
    ctx: TargetContext,
    allow_seed_script: bool = True,
    allow_raw_seeds: bool = False,
    enable_ownership_hints: bool = True,
) -> str:
    rules = [
        "You are CovFuzzAgent, an expert white-box C/C++ fuzzing agent specializing in LibFuzzer + AddressSanitizer/LeakSanitizer + LLVM source coverage.",
        "CRITICAL LANGUAGE RULE: `driver.c` is compiled strictly as ISO C11 (`-std=c11`), NOT C++. Do NOT use `extern \"C\"`, C++ classes, templates, `nullptr`, or `<fuzzer/FuzzedDataProvider.h>`. Instead, slice the first 2-6 bytes of `data` as control flags/selectors in pure C11 and pass the remaining buffer `(data + offset, size - offset)` (and/or the full buffer) to the target library.",
        f"CRITICAL INPUT BOUND: Reject empty or oversized inputs (`if (size < 4 || size > {ctx.max_len}) return 0;`), and bound every loop inside `LLVMFuzzerTestOneInput` (e.g. max 128 iterations) so no single input hangs.",
        "CRITICAL SYMBOL RULE: ONLY call target library functions listed in the Grounded Public API Catalog below. Never invent internal/static functions or uncompiled optional compression/schema APIs.",
        "ZERO LEAK / ZERO HARNESS BUG RULE: Your driver runs under AddressSanitizer + LeakSanitizer (`detect_leaks=1`). Every allocated object or heap string returned by a target API MUST be freed before returning, and borrowed `Const` pointers must NEVER be freed.",
    ]
    if enable_ownership_hints and ctx.memory_ownership_hints:
        rules.append("TARGET-SPECIFIC MEMORY & FORMAT RULES:\n- " + "\n- ".join(ctx.memory_ownership_hints))

    output_spec = [
        "OUTPUT FORMAT REQUIREMENTS (strictly emit these fenced code blocks):",
        "1. Complete standalone C11 fuzz harness inside a ```c ... ``` block implementing `int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)`.",
    ]
    if allow_seed_script:
        output_spec.append(
            f"2. Complete standalone Python 3 seed generator script inside a ```python ... ``` block (`gen_seeds.py`). "
            f"It must read `out_dir = sys.argv[1]`, create `out_dir` if needed, and write 20 to 35 diverse, structurally valid binary seed files "
            f"(each <= {ctx.max_len} bytes, prefixed with appropriate 4-byte control headers if your driver slices control bytes, AND also raw unprefixed or dual-path handling in `driver.c` so both raw corpus files and control-prefixed inputs parse cleanly!). Use ONLY Python standard library modules (`os`, `sys`, `io`, `struct`, `tarfile`, ` pathlib`)."
        )
        output_spec.append(
            "3. LibFuzzer dictionary entries inside a ```dict ... ``` block (one double-quoted ASCII/hex token per line, e.g. `\"xmlns:\"` or `\"\\x75\\x73\\x74\\x61\\x72\\x00\"`)."
        )
    elif allow_raw_seeds:
        output_spec.append(
            "2. Raw seed strings as a JSON array of strings inside a ```json ... ``` block (e.g. `[\"seed1\", \"seed2\"]`)."
        )

    return "\n\n".join(rules + output_spec)


def build_initial_user_prompt(
    ctx: TargetContext,
    baseline_cov: Optional[CoverageReport],
    allow_seed_script: bool = True,
    allow_raw_seeds: bool = False,
) -> str:
    api_block = "\n".join(f"  {a}" for a in ctx.public_apis[:95])
    enum_block = "\n".join(ctx.enums_and_macros[:8])

    cov_section = ""
    if baseline_cov:
        cov_section = (
            f"\n### Starter Baseline Coverage (15,000 runs)\n"
            f"- Line coverage: {baseline_cov.lines_covered}/{baseline_cov.lines_total} ({baseline_cov.line_pct}%)\n"
            f"- Function coverage: {baseline_cov.functions_covered}/{baseline_cov.functions_total} ({baseline_cov.function_pct}%)\n"
            f"- Branch coverage: {baseline_cov.branches_covered}/{baseline_cov.branches_total} ({baseline_cov.branch_pct}%)\n"
            f"- Top Uncovered Public APIs:\n  - "
            + "\n  - ".join(baseline_cov.uncovered_public_apis[:20])
            + "\n- Top Uncovered Internal Parser Functions:\n  - "
            + "\n  - ".join(baseline_cov.uncovered_internal_functions[:10])
        )

    seed_task = ""
    if allow_seed_script:
        seed_task = (
            "\nAlso provide `gen_seeds.py` (```python```) and dictionary tokens (```dict```). "
            "IMPORTANT DUAL-COMPATIBILITY TIP: Make `driver.c` test BOTH direct buffer parsing (or detect magic header bytes like `<` / `ustar` vs control-header mode) AND control-byte driven multi-API exploration so every generated seed immediately reaches deep parser states!"
        )
    elif allow_raw_seeds:
        seed_task = "\nAlso provide 10 raw seed strings in a ```json``` array."

    return f"""## Target Project: {ctx.name} ({ctx.version})
{ctx.description}
Target Coverage Source Files: {", ".join(ctx.coverage_files)}
Required C Includes: {", ".join(ctx.required_includes)}

### Official Starter `driver.c`
```c
{ctx.starter_driver.strip()}
```

### Key Enums & Macros
```c
{enum_block}
```

### Grounded Public API Catalog ({len(ctx.public_apis)} compiled symbols)
```c
{api_block}
```
{cov_section}

### Task
Design a comprehensive, multi-path C11 `driver.c` that exercises a rich variety of reader/entry/attribute/cursor/skip/seek/options/format APIs across valid and malformed inputs while strictly avoiding memory leaks or invalid frees.{seed_task}
"""


def build_repair_prompt(
    failure_kind: str,
    diagnostics: str,
    prev_driver: str,
    prev_seed_script: Optional[str],
    allow_seed_script: bool,
) -> str:
    seed_reminder = (
        "\nIf `gen_seeds.py` failed or needs adjustment, emit the fixed ```python``` block as well; otherwise you may emit only the fixed ```c``` block (and ```python``` if needed)."
        if allow_seed_script
        else "\nEmit the complete fixed ```c``` block for `driver.c`."
    )
    script_snippet = ""
    if failure_kind == "SEED_SCRIPT_ERROR" and prev_seed_script:
        script_snippet = f"\n### Previous `gen_seeds.py`\n```python\n{prev_seed_script.strip()}\n```\n"

    return f"""## Self-Repair Required: `{failure_kind}`
Your previous candidate failed during build/smoke verification.

### Exact Diagnostics
```text
{diagnostics.strip()}
```

### Previous `driver.c`
```c
{prev_driver.strip()}
```
{script_snippet}
### Repair Instructions
1. Carefully trace the exact compiler error, LeakSanitizer leak allocation call, or crash stack frame above.
2. Remember `driver.c` is pure C11 (`-std=c11`), every heap-allocated return value must be freed (e.g. `xmlFree`), borrowed `Const` pointers must NOT be freed, and only symbols from the Grounded Public API Catalog may be called.
{seed_reminder}
"""


def build_feedback_evolution_prompt(
    iteration: int,
    ctx: TargetContext,
    current_cov: CoverageReport,
    prev_cov: CoverageReport,
    current_driver: str,
    current_seed_script: Optional[str],
    allow_seed_script: bool = True,
) -> str:
    delta_line = round(current_cov.line_pct - prev_cov.line_pct, 2)
    delta_fn = current_cov.functions_covered - prev_cov.functions_covered
    delta_br = round(current_cov.branch_pct - prev_cov.branch_pct, 2)

    per_file_lines = "\n".join(
        f"  - {f.filename}: Lines {f.lines_covered}/{f.lines_total} ({f.line_pct}%), "
        f"Functions {f.functions_covered}/{f.functions_total} ({f.function_pct}%), "
        f"Branches {f.branches_covered}/{f.branches_total} ({f.branch_pct}%)"
        for f in current_cov.per_file
    )

    uncov_pub = "\n  - ".join(current_cov.uncovered_public_apis[:22]) or "None"
    uncov_int = "\n  - ".join(current_cov.uncovered_internal_functions[:14]) or "None"
    hotspots = "\n  - ".join(current_cov.partially_covered_hotspots[:10]) or "None"

    seed_part = ""
    if allow_seed_script:
        seed_part = f"""
### Current `gen_seeds.py`
```python
{(current_seed_script or "# None yet").strip()}
```

### Co-Evolution Instructions (Iteration {iteration})
1. **Expand `driver.c` (```c```)**: Keep all working paths from the current driver (do NOT drop existing API calls that already give coverage!) and ADD new branches/sub-paths calling the **Uncovered Public APIs** and triggering the **Uncovered Internal Functions** above. Ensure zero memory leaks!
2. **Upgrade `gen_seeds.py` (```python```)**: Keep generating previous seed varieties and ADD new structurally valid binary seeds specifically crafted to hit the uncovered internal parser functions & partially-covered branch hotspots (e.g., special XML constructs like DTD `<!DOCTYPE ...>`, internal entities, namespaces, xml:lang/xml:base/xml:space, processing instructions, CDATA, comments, deep nested trees; or for TAR: PAX extended headers `x`/`g` with custom/sparse/linkpath/uname/mtime keys, GNU longname `L` / longlink `K`, GNU sparse headers, ustar prefix paths, hardlinks/symlinks/char/block/fifo entries, truncated/padded blocks with valid TAR octal header checksums!).
3. Optionally output updated ```dict``` entries for newly targeted syntax tokens.
"""
    else:
        seed_part = f"""
### Harness-Only Evolution Instructions (Iteration {iteration})
Keep all working API paths from the current `driver.c` (do NOT drop existing coverage!) and ADD new API call sequences, option combinations, and cursor/read modes in ```c``` to cover as many **Uncovered Public APIs** and **Uncovered Internal Functions** above as possible without modifying external seeds. Ensure zero memory leaks!
"""

    return f"""## Coverage Feedback — Iteration {iteration}
### Latest Execution Coverage (15,000 runs)
- Aggregate Lines: {current_cov.lines_covered}/{current_cov.lines_total} ({current_cov.line_pct}%, Δ = {delta_line:+.2f}%)
- Aggregate Functions: {current_cov.functions_covered}/{current_cov.functions_total} ({current_cov.function_pct}%, Δ = {delta_fn:+d} funcs)
- Aggregate Branches: {current_cov.branches_covered}/{current_cov.branches_total} ({current_cov.branch_pct}%, Δ = {delta_br:+.2f}%)
- Per-File Breakdown:
{per_file_lines}

### Remaining Uncovered Public APIs (0 executions — call these in `driver.c`!)
  - {uncov_pub}

### Remaining Uncovered Internal Functions (0 executions — craft APIs/inputs to reach!)
  - {uncov_int}

### Partially-Covered Complex Function Hotspots
  - {hotspots}

### Current Best `driver.c`
```c
{current_driver.strip()}
```
{seed_part}
"""
