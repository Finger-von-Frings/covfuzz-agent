#!/usr/bin/env python3
"""Run controlled baseline, ablation, prototype-failure, and cross-model experiments."""

from __future__ import annotations

import csv
import json
import sys
from dataclasses import asdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from covfuzz_agent.file_safety import new_output  # noqa: E402
from covfuzz_agent.agent_loop import run_agent_session  # noqa: E402


EXPERIMENTS = [
    # (exp_id, label, mode, provider, model, iterations)
    ("01_baseline", "B0: Course Starter Baseline", "baseline", "deepseek", None, 0),
    ("02_oneshot_deepseek", "A1: One-Shot LLM (No Cov Feedback)", "oneshot", "deepseek", "deepseek-chat", 1),
    ("03_harness_only_deepseek", "A2: Iterative Harness-Only (No Seed/Dict Gen)", "harness_only", "deepseek", "deepseek-chat", 3),
    ("04_naive_proto_deepseek", "P0: Pre-Improvement Naive Agent (Raw Seeds / No Triage)", "naive_agent", "deepseek", "deepseek-chat", 2),
    ("05_full_deepseek", "Full: CovFuzzAgent (DeepSeek-Chat)", "full", "deepseek", "deepseek-chat", 3),
    ("06_full_qwen3_4b", "ModelComp: CovFuzzAgent (Local Qwen3-4B)", "full", "ollama", "qwen3:4b-instruct", 3),
]


def main() -> None:
    ws_root = REPO_ROOT.parent / "workspaces"
    results_root = new_output(REPO_ROOT / "local-runs" / "ablation")

    all_rows = []
    for target in ("libxml2", "libarchive"):
        spec_path = REPO_ROOT / "targets" / f"{target}_spec.json"
        ws_dir = ws_root / target
        for exp_id, label, mode, provider, model, iters in EXPERIMENTS:
            out_dir = results_root / target / exp_id
            summary_file = out_dir / "trajectory.json"
            print(f"\n>>> [{target}] Running {exp_id} ({label}) ...", flush=True)
            summary = run_agent_session(
                spec_path=spec_path,
                workspace_dir=ws_dir,
                output_dir=out_dir,
                mode=mode,
                provider=provider,
                model=model,
                max_iterations=iters,
                max_repairs=3,
                runs_per_eval=15000,
                seed=17,
            )
            d = asdict(summary)
            d["exp_id"] = exp_id
            d["label"] = label
            all_rows.append(d)
            print(
                f"    Done {target}/{exp_id}: Line={summary.final_line_pct}% "
                f"({summary.final_lines_covered}/{summary.final_lines_total}), "
                f"Func={summary.final_function_pct}%, Branch={summary.final_branch_pct}%, "
                f"Wall={summary.total_wall_sec}s, Tokens={summary.total_llm_tokens}",
                flush=True,
            )

    (results_root / "ablation_summary.json").write_text(
        json.dumps(all_rows, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    csv_path = results_root / "ablation_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "target", "exp_id", "label", "mode", "model",
            "lines_covered", "lines_total", "line_pct",
            "functions_covered", "functions_total", "function_pct",
            "branches_covered", "branches_total", "branch_pct",
            "region_pct", "total_llm_tokens", "total_wall_sec",
        ])
        for r in all_rows:
            writer.writerow([
                r["target"], r["exp_id"], r["label"], r["mode"], r["model"],
                r["final_lines_covered"], r["final_lines_total"], r["final_line_pct"],
                r["final_functions_covered"], r["final_functions_total"], r["final_function_pct"],
                r["final_branches_covered"], r["final_branches_total"], r["final_branch_pct"],
                r["final_region_pct"], r["total_llm_tokens"], r["total_wall_sec"],
            ])
    print(f"\nSaved complete ablation summary to {csv_path}")


if __name__ == "__main__":
    main()
