#!/usr/bin/env bash
# One-click reproducibility pipeline for CovFuzzAgent experiments.
set -euo pipefail

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
cd "$REPO_ROOT"

export CC=${CC:-clang-18}
export CXX=${CXX:-clang++-18}
export LLVM_PROFDATA=${LLVM_PROFDATA:-llvm-profdata-18}
export LLVM_COV=${LLVM_COV:-llvm-cov-18}

echo "=== [1/3] Preparing target workspaces (libxml2 2.15.4 & libarchive 3.8.11) ==="
bash targets/setup_targets.sh "${WORKSPACE_ROOT:-$REPO_ROOT/../workspaces}"

echo "=== [2/3] Running Baseline, Ablation, Prototype-Failure & Model-Comparison Suite ==="
python3 -u scripts/run_ablation_experiments.py

echo "=== [3/3] Running 6-Fault Seeded Vulnerability Effectiveness Evaluation ==="
python3 -u scripts/run_fault_evaluation.py

echo "=== All experiments complete! Results saved under local-runs/ ==="
