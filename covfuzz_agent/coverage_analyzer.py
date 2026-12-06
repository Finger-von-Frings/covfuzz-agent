"""Tool 4: Run llvm-profdata / llvm-cov and extract fine-grained uncovered function & branch feedback."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Set


@dataclass
class FileMetric:
    filename: str
    lines_total: int
    lines_covered: int
    line_pct: float
    functions_total: int
    functions_covered: int
    function_pct: float
    regions_total: int
    regions_covered: int
    region_pct: float
    branches_total: int
    branches_covered: int
    branch_pct: float


@dataclass
class CoverageReport:
    lines_total: int
    lines_covered: int
    line_pct: float
    functions_total: int
    functions_covered: int
    function_pct: float
    regions_total: int
    regions_covered: int
    region_pct: float
    branches_total: int
    branches_covered: int
    branch_pct: float
    per_file: List[FileMetric] = field(default_factory=list)
    uncovered_public_apis: List[str] = field(default_factory=list)
    uncovered_internal_functions: List[str] = field(default_factory=list)
    partially_covered_hotspots: List[str] = field(default_factory=list)
    report_table: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _clean_symbol_name(raw_name: str) -> str:
    """Strip file prefix placed by llvm-cov on static functions (e.g., 'xmlreader.c:foo')."""
    if ":" in raw_name:
        return raw_name.split(":", 1)[1]
    return raw_name


def _extract_source_hint(source_lines: List[str], start_line: int, max_lines: int = 4) -> str:
    idx = max(0, start_line - 1)
    snippet = source_lines[idx : idx + max_lines]
    compact = " ".join(s.strip() for s in snippet if s.strip())
    return compact[:180]


def analyze_coverage(
    workspace_dir: Path,
    binary_path: Path,
    profraw_path: Path,
    coverage_files: List[str],
    public_api_names: Set[str],
    output_dir: Path,
) -> CoverageReport:
    """Merge profraw and inspect function/line/branch coverage + uncovered targets via llvm-cov."""
    llvm_profdata = os.environ.get("LLVM_PROFDATA", "llvm-profdata-18")
    llvm_cov = os.environ.get("LLVM_COV", "llvm-cov-18")

    profdata_path = output_dir / "fuzz.profdata"
    subprocess.run(
        [llvm_profdata, "merge", "-sparse", str(profraw_path), "-o", str(profdata_path)],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )

    abs_sources = [str(workspace_dir / rel) for rel in coverage_files]

    # 1. Human-readable report table
    rep_proc = subprocess.run(
        [
            llvm_cov,
            "report",
            str(binary_path),
            f"-instr-profile={profdata_path}",
            f"-compilation-dir={workspace_dir}",
            *abs_sources,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    report_table = rep_proc.stdout
    (output_dir / "coverage.txt").write_text(report_table, encoding="utf-8")

    # 2. Structured JSON export with per-function regions
    exp_proc = subprocess.run(
        [
            llvm_cov,
            "export",
            str(binary_path),
            f"-instr-profile={profdata_path}",
            f"-compilation-dir={workspace_dir}",
            *abs_sources,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    cov_json = json.loads(exp_proc.stdout)
    data0 = cov_json["data"][0]
    totals = data0["totals"]

    per_file: List[FileMetric] = []
    source_cache: Dict[str, List[str]] = {}
    for fentry in data0.get("files", []):
        fname = fentry["filename"]
        s = fentry["summary"]
        per_file.append(
            FileMetric(
                filename=Path(fname).name,
                lines_total=int(s["lines"]["count"]),
                lines_covered=int(s["lines"]["covered"]),
                line_pct=round(float(s["lines"]["percent"]), 2),
                functions_total=int(s["functions"]["count"]),
                functions_covered=int(s["functions"]["covered"]),
                function_pct=round(float(s["functions"]["percent"]), 2),
                regions_total=int(s["regions"]["count"]),
                regions_covered=int(s["regions"]["covered"]),
                region_pct=round(float(s["regions"]["percent"]), 2),
                branches_total=int(s["branches"]["count"]),
                branches_covered=int(s["branches"]["covered"]),
                branch_pct=round(float(s["branches"]["percent"]), 2),
            )
        )
        fpath = Path(fname)
        if not fpath.is_file():
            fpath = workspace_dir / fname
        if fpath.is_file():
            source_cache[str(fentry["filename"])] = fpath.read_text(
                encoding="utf-8", errors="ignore"
            ).splitlines()

    uncovered_pub: List[tuple[int, str]] = []
    uncovered_int: List[tuple[int, str]] = []
    partial_hotspots: List[tuple[int, str]] = []

    for fn in data0.get("functions", []):
        raw_name = str(fn["name"])
        clean_name = _clean_symbol_name(raw_name)
        exec_count = int(fn["count"])
        regions = fn.get("regions", [])
        fnames = fn.get("filenames", [])
        src_lines = source_cache.get(fnames[0], []) if fnames else []
        start_line = int(regions[0][0]) if regions else 1
        end_line = max((int(r[2]) for r in regions), default=start_line)
        span_lines = max(1, end_line - start_line + 1)

        if exec_count == 0:
            if clean_name in public_api_names:
                uncovered_pub.append((span_lines, f"{clean_name} (~{span_lines} lines)"))
            else:
                hint = _extract_source_hint(src_lines, start_line, max_lines=3)
                short_file = Path(fnames[0]).name if fnames else ""
                uncovered_int.append(
                    (span_lines, f"{short_file}:{start_line} {clean_name} (~{span_lines} lines) -> {hint}")
                )
        else:
            # Count uncovered regions (r[4] == 0 for code regions where r[7] == 0)
            missed_regs = [r for r in regions if int(r[4]) == 0]
            if len(missed_regs) >= 4:
                sample_lines = []
                for mr in missed_regs[:2]:
                    mline = int(mr[0])
                    if 1 <= mline <= len(src_lines):
                        sample_lines.append(f"L{mline}: {src_lines[mline - 1].strip()[:70]}")
                short_file = Path(fnames[0]).name if fnames else ""
                desc = f"{short_file} {clean_name} (missed {len(missed_regs)}/{len(regions)} regions; e.g. {'; '.join(sample_lines)})"
                partial_hotspots.append((len(missed_regs), desc))

    uncovered_pub.sort(key=lambda x: x[0], reverse=True)
    uncovered_int.sort(key=lambda x: x[0], reverse=True)
    partial_hotspots.sort(key=lambda x: x[0], reverse=True)

    return CoverageReport(
        lines_total=int(totals["lines"]["count"]),
        lines_covered=int(totals["lines"]["covered"]),
        line_pct=round(float(totals["lines"]["percent"]), 2),
        functions_total=int(totals["functions"]["count"]),
        functions_covered=int(totals["functions"]["covered"]),
        function_pct=round(float(totals["functions"]["percent"]), 2),
        regions_total=int(totals["regions"]["count"]),
        regions_covered=int(totals["regions"]["covered"]),
        region_pct=round(float(totals["regions"]["percent"]), 2),
        branches_total=int(totals["branches"]["count"]),
        branches_covered=int(totals["branches"]["covered"]),
        branch_pct=round(float(totals["branches"]["percent"]), 2),
        per_file=per_file,
        uncovered_public_apis=[x[1] for x in uncovered_pub[:25]],
        uncovered_internal_functions=[x[1] for x in uncovered_int[:15]],
        partially_covered_hotspots=[x[1] for x in partial_hotspots[:12]],
        report_table=report_table,
    )
