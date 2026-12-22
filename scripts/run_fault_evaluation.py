#!/usr/bin/env python3
"""Evaluate seeded fault-detection effectiveness (Bug Detection Rate & Runs-to-Crash) across methods."""

from __future__ import annotations

import csv
import difflib
import json
import os
import re
import shutil
import subprocess
import time
import sys
import tempfile
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(REPO_ROOT))
from covfuzz_agent.file_safety import new_output, preserve_file  # noqa: E402

METHODS_TO_EVAL = [
    ("01_baseline", "B0: Starter Baseline"),
    ("02_oneshot_deepseek", "A1: One-Shot LLM"),
    ("03_harness_only_deepseek", "A2: Harness-Only (3 iters)"),
    ("05_full_deepseek", "Full: CovFuzzAgent (DeepSeek)"),
    ("06_full_qwen3_4b", "ModelComp: CovFuzzAgent (Qwen3-4B)"),
]


def parse_runs_from_libfuzzer_log(log_text: str) -> int:
    """Extract the last execution count (#N) reported by LibFuzzer prior to crash."""
    nums = [int(m) for m in re.findall(r"^#(\d+)\s+(?:INITED|pulse|NEW|REDUCE|cov:)", log_text, flags=re.MULTILINE)]
    if nums:
        return nums[-1]
    # If crashed on the very first seed during initialization before #N INITED
    if "Running:" in log_text:
        return 1
    return 1


def ensure_stdio_stdlib_headers(src_text: str) -> str:
    prefix = "#include <stdio.h>\n#include <stdlib.h>\n"
    if "[FAULT_TRIGGERED:" in src_text and prefix not in src_text:
        return prefix + src_text
    return src_text


def main() -> None:
    manifest_path = REPO_ROOT / "fault_benchmarks" / "faults_manifest.json"
    faults: List[Dict[str, str]] = json.loads(manifest_path.read_text(encoding="utf-8"))
    ws_root = REPO_ROOT.parent / "workspaces"
    ablation_root = REPO_ROOT / "local-runs" / "ablation"
    if not (ablation_root / "ablation_summary.json").is_file():
        raise FileNotFoundError("Missing local results. The frozen archive is read-only.")
    out_root = new_output(REPO_ROOT / "local-runs" / "fault_eval")

    cc = os.environ.get("CC", "clang-18")
    cxx = os.environ.get("CXX", "clang++-18")

    results: List[Dict[str, object]] = []

    for fault in faults:
        fid = fault["fault_id"]
        target = fault["target"]
        ws_dir = ws_root / target
        src_path = ws_dir / fault["file"]
        orig_src = src_path.read_text(encoding="utf-8")

        if fault["target_code"] not in orig_src:
            raise RuntimeError(f"Target snippet not found for {fid} in {src_path}")

        patched_src = ensure_stdio_stdlib_headers(
            orig_src.replace(fault["target_code"], fault["injected_code"], 1)
        )

        # Save unified diff patch in fault_benchmarks/ for repository reproducibility
        diff_lines = difflib.unified_diff(
            orig_src.splitlines(keepends=True),
            patched_src.splitlines(keepends=True),
            fromfile=f"a/{fault['file']}",
            tofile=f"b/{fault['file']}",
        )
        (out_root / f"{fid}.patch").write_text("".join(diff_lines), encoding="utf-8")

        print(f"\n=== Evaluating Fault {fid} ({target}: {fault['function']}) ===", flush=True)
        build_dir = ws_dir / "agent_build_cache" / "build"
        bin_path = ws_dir / "agent_build_cache" / "bin" / f"{target}-fuzz"

        try:
            with preserve_file(src_path), preserve_file(ws_dir / "fuzz" / "driver.c"):
                src_path.write_text(patched_src, encoding="utf-8")
                for exp_id, label in METHODS_TO_EVAL:
                    suite_dir = ablation_root / target / exp_id / "best_suite"
                    if not suite_dir.is_dir():
                        suite_dir = ablation_root / target / exp_id / "iter_00_baseline"
                    if not suite_dir.is_dir():
                        print(f"  [skip] {exp_id} suite not found at {suite_dir}")
                        continue

                    driver_c = (suite_dir / "driver.c").read_text(encoding="utf-8")
                    (ws_dir / "fuzz" / "driver.c").write_text(driver_c, encoding="utf-8")

                    # Incremental rebuild (recompiles only the 1 patched C file + driver.c)
                    subprocess.run(
                        ["cmake", "--build", str(build_dir), "--target", "fuzz_driver", "--parallel", "16"],
                        check=True,
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )

                    run_tmp = Path(tempfile.mkdtemp(prefix="course-eval-"))
                    shutil.copytree(suite_dir / "corpus", run_tmp / "corpus")
                    shutil.copy2(suite_dir / "target.dict", run_tmp / "target.dict")

                    env = os.environ.copy()
                    env["LLVM_PROFILE_FILE"] = "/dev/null"
                    env["ASAN_OPTIONS"] = "detect_leaks=0:symbolize=1"

                    t0 = time.monotonic()
                    proc = subprocess.run(
                        [
                            str(bin_path),
                            "-runs=15000",
                            "-seed=17",
                            "-max_len=4096",
                            "-timeout=5",
                            f"-artifact_prefix={run_tmp}/",
                            f"-dict={run_tmp / 'target.dict'}",
                            str(run_tmp / "corpus"),
                        ],
                        cwd=str(run_tmp),
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=120,
                    )
                    dt = round(time.monotonic() - t0, 3)
                    log_out = (proc.stdout or "") + "\n" + (proc.stderr or "")

                    marker = f"[FAULT_TRIGGERED:{fid}]"
                    detected = marker in log_out
                    runs_to_crash = parse_runs_from_libfuzzer_log(log_out) if detected else -1

                    rec = {
                        "fault_id": fid,
                        "target": target,
                        "function": fault["function"],
                        "cwe": fault["cwe"],
                        "difficulty": fault["difficulty"],
                        "exp_id": exp_id,
                        "label": label,
                        "detected": detected,
                        "runs_to_crash": runs_to_crash,
                        "time_sec": dt,
                    }
                    results.append(rec)
                    status_str = f"DETECTED (runs={runs_to_crash}, {dt}s)" if detected else f"NO MARKER (completion unknown, {dt}s)"
                    print(f"  {exp_id:26s} -> {status_str}", flush=True)
                    shutil.rmtree(run_tmp, ignore_errors=True)
        finally:
            subprocess.run(
                ["cmake", "--build", str(build_dir), "--target", "fuzz_driver", "--parallel", "16"],
                check=False,
                capture_output=True,
                text=True,
                timeout=120,
            )

    (out_root / "fault_eval_results.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    with (out_root / "fault_eval_results.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["fault_id", "target", "function", "cwe", "difficulty", "exp_id", "label", "detected", "runs_to_crash", "time_sec"])
        for r in results:
            writer.writerow([
                r["fault_id"], r["target"], r["function"], r["cwe"], r["difficulty"],
                r["exp_id"], r["label"], r["detected"], r["runs_to_crash"], r["time_sec"],
            ])
    print(f"\nSaved fault evaluation results to {out_root / 'fault_eval_results.csv'}")


if __name__ == "__main__":
    main()
