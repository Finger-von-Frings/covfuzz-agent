"""CLI entry point for CovFuzzAgent."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from .agent_loop import run_agent_session


def main() -> None:
    parser = argparse.ArgumentParser(description="CovFuzzAgent: Closed-Loop Fuzzing Agent")
    parser.add_argument("--target", required=True, choices=["libxml2", "libarchive"], help="Target C library")
    parser.add_argument(
        "--mode",
        default="full",
        choices=["baseline", "oneshot", "harness_only", "naive_agent", "full"],
        help="Experiment / ablation mode",
    )
    parser.add_argument("--provider", default="deepseek", choices=["deepseek", "ollama"], help="LLM backend")
    parser.add_argument("--model", default=None, help="Override LLM model name")
    parser.add_argument("--workspace-root", type=Path, default=None, help="Root folder containing target workspaces")
    parser.add_argument("--output-dir", type=Path, required=True, help="Directory to store artifacts and trajectory")
    parser.add_argument("--iterations", type=int, default=3, help="Max coverage-feedback iterations")
    parser.add_argument("--repairs", type=int, default=3, help="Max compiler/sanitizer self-repair attempts per iter")
    parser.add_argument("--runs", type=int, default=15000, help="LibFuzzer -runs budget per evaluation")
    parser.add_argument("--seed", type=int, default=17, help="LibFuzzer deterministic -seed")

    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[1]
    ws_root = args.workspace_root or (repo_root.parent / "workspaces")
    spec_path = repo_root / "targets" / f"{args.target}_spec.json"
    ws_dir = ws_root / args.target

    summary = run_agent_session(
        spec_path=spec_path,
        workspace_dir=ws_dir,
        output_dir=args.output_dir,
        mode=args.mode,
        provider=args.provider,
        model=args.model,
        max_iterations=args.iterations,
        max_repairs=args.repairs,
        runs_per_eval=args.runs,
        seed=args.seed,
    )
    print(json.dumps(asdict(summary), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
