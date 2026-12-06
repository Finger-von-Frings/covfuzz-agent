"""Tools 2 & 3: Incremental CMake/Clang-18 builder, seed synthesizer, Sanitizer triage, and LibFuzzer runner."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Set

from .coverage_analyzer import CoverageReport, analyze_coverage


@dataclass
class SmokeCheckResult:
    ok: bool
    failure_kind: str = "NONE"  # NONE | COMPILE_ERROR | SEED_SCRIPT_ERROR | HARNESS_LEAK | HARNESS_CRASH | TARGET_CRASH
    diagnostics: str = ""
    generated_seeds: int = 0
    smoke_cov_edges: int = 0
    compile_sec: float = 0.0


@dataclass
class FuzzEvalResult:
    ok: bool
    runs: int
    wall_sec: float
    max_cov_edges: int
    corpus_count: int
    crashed: bool
    crash_kind: str = "NONE"
    crash_summary: str = ""
    coverage: Optional[CoverageReport] = None
    output_dir: Optional[Path] = None
    extra_notes: List[str] = field(default_factory=list)


def sanitize_libfuzzer_dict(raw_dict: str) -> str:
    """Keep only valid LibFuzzer dictionary entries and escape raw non-ASCII bytes safely."""
    valid_lines: List[str] = []
    seen: Set[str] = set()
    pattern = re.compile(r'^(?:[A-Za-z0-9_]+\s*=\s*)?"((?:\\x[0-9a-fA-F]{2}|\\["\\]|[\x20-\x21\x23-\x5b\x5d-\x7e])+)"$')

    for raw_line in raw_dict.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Convert common \n \r \t escapes inside quotes to \x0a \x0d \x09 for LibFuzzer strictness
        if '"' in line:
            first_q = line.find('"')
            last_q = line.rfind('"')
            if last_q > first_q:
                prefix = line[:first_q]
                inner = line[first_q + 1 : last_q]
                inner = inner.replace("\\n", "\\x0a").replace("\\r", "\\x0d").replace("\\t", "\\x09").replace("\\0", "\\x00")
                # Escape any non-printable / non-ASCII chars as \xHH
                out_chars: List[str] = []
                i = 0
                raw_bytes_mode = False
                while i < len(inner):
                    ch = inner[i]
                    if ord(ch) < 0x20 or ord(ch) > 0x7E:
                        for b in ch.encode("utf-8"):
                            out_chars.append(f"\\x{b:02x}")
                        raw_bytes_mode = True
                    else:
                        out_chars.append(ch)
                    i += 1
                candidate = f'{prefix}"{"".join(out_chars)}"'
                if pattern.match(candidate) and candidate not in seen:
                    seen.add(candidate)
                    valid_lines.append(candidate)
                    continue
        if pattern.match(line) and line not in seen:
            seen.add(line)
            valid_lines.append(line)
    return "\n".join(valid_lines) + ("\n" if valid_lines else "")


class TargetExecutor:
    """Manages fast incremental builds, seed generation, sanitizer triage, and fuzzing runs."""

    def __init__(self, workspace_dir: Path, project_name: str, max_len: int = 4096) -> None:
        self.workspace_dir = workspace_dir.resolve()
        self.project_name = project_name
        self.max_len = max_len
        self.cc = os.environ.get("CC", "clang-18")
        self.cxx = os.environ.get("CXX", "clang++-18")
        self.cache_dir = self.workspace_dir / "agent_build_cache"
        self.build_dir = self.cache_dir / "build"
        self.binary_path = self.cache_dir / "bin" / f"{self.project_name}-fuzz"

    def ensure_build_cache(self) -> None:
        """Configure and build upstream instrumented static library once."""
        if self.binary_path.is_file():
            return
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        starter_driver = self.workspace_dir / "starter_backup" / "driver.c"
        if starter_driver.is_file():
            shutil.copy2(starter_driver, self.workspace_dir / "fuzz" / "driver.c")
        subprocess.run(
            [
                "cmake",
                "-S",
                str(self.workspace_dir / "fuzz"),
                "-B",
                str(self.build_dir),
                "-G",
                "Ninja",
                f"-DFUZZ_PROJECT={self.project_name}",
                f"-DCMAKE_C_COMPILER={self.cc}",
                f"-DCMAKE_CXX_COMPILER={self.cxx}",
                "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=180,
        )
        subprocess.run(
            ["cmake", "--build", str(self.build_dir), "--target", "fuzz_driver", "--parallel", "16"],
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )

    def restore_starter(self) -> None:
        starter_driver = self.workspace_dir / "starter_backup" / "driver.c"
        if starter_driver.is_file():
            shutil.copy2(starter_driver, self.workspace_dir / "fuzz" / "driver.c")

    def prepare_corpus_and_dict(
        self,
        stage_dir: Path,
        seed_script_code: Optional[str],
        raw_text_seeds: Optional[List[str]],
        dict_content: Optional[str],
        use_starter_only: bool = False,
    ) -> tuple[bool, str, int]:
        """Populate stage_dir/corpus and stage_dir/target.dict."""
        corpus_dir = stage_dir / "corpus"
        if corpus_dir.exists():
            shutil.rmtree(corpus_dir)
        starter_corpus = self.workspace_dir / "starter_backup" / "corpus"
        shutil.copytree(starter_corpus, corpus_dir)

        starter_dict = (self.workspace_dir / "starter_backup" / "target.dict").read_text(encoding="utf-8")
        if use_starter_only:
            (stage_dir / "target.dict").write_text(starter_dict, encoding="utf-8")
            return True, "", 0

        merged_dict = sanitize_libfuzzer_dict(starter_dict + "\n" + (dict_content or ""))
        (stage_dir / "target.dict").write_text(merged_dict, encoding="utf-8")

        added = 0
        if seed_script_code and seed_script_code.strip():
            gen_dir = stage_dir / "generated_seeds"
            gen_dir.mkdir(parents=True, exist_ok=True)
            script_path = stage_dir / "gen_seeds.py"
            script_path.write_text(seed_script_code, encoding="utf-8")
            proc = subprocess.run(
                ["python3", str(script_path), str(gen_dir)],
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            if proc.returncode != 0:
                err_msg = (proc.stderr or proc.stdout)[-1200:]
                return False, f"gen_seeds.py failed (exit {proc.returncode}):\n{err_msg}", 0
            for idx, fpath in enumerate(sorted(gen_dir.glob("*"))):
                if fpath.is_file():
                    data = fpath.read_bytes()
                    if 0 < len(data) <= self.max_len and idx < 50:
                        shutil.copy2(fpath, corpus_dir / f"agent_seed_{idx:02d}_{fpath.name}")
                        added += 1

        if raw_text_seeds:
            for idx, txt in enumerate(raw_text_seeds[:20]):
                b = txt.encode("utf-8", errors="ignore")[: self.max_len]
                if b:
                    (corpus_dir / f"raw_seed_{idx:02d}.bin").write_bytes(b)
                    added += 1

        return True, "", added

    def compile_driver(self, driver_code: str, out_bin_dir: Path) -> tuple[bool, str, float]:
        """Compile candidate driver.c incrementally and copy instrumented binary to out_bin_dir."""
        self.ensure_build_cache()
        (self.workspace_dir / "fuzz" / "driver.c").write_text(driver_code, encoding="utf-8")
        t0 = time.monotonic()
        proc = subprocess.run(
            ["cmake", "--build", str(self.build_dir), "--target", "fuzz_driver", "--parallel", "16"],
            capture_output=True,
            text=True,
            check=False,
            timeout=90,
        )
        dt = round(time.monotonic() - t0, 3)
        if proc.returncode != 0:
            combined = (proc.stdout + "\n" + proc.stderr).strip()
            # Keep compiler diagnostics concise
            err_lines = [
                ln for ln in combined.splitlines()
                if any(k in ln for k in ("error:", "warning:", "undefined reference", "driver.c:"))
            ]
            diag = "\n".join(err_lines[:35]) if err_lines else combined[-1500:]
            return False, diag, dt

        out_bin_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.binary_path, out_bin_dir / self.binary_path.name)
        return True, "", dt

    @staticmethod
    def triage_sanitizer_log(log_text: str, enable_triage: bool = True) -> tuple[str, str]:
        """Distinguish harness-induced leaks/crashes from target library crashes."""
        if "LeakSanitizer: detected memory leaks" in log_text:
            if not enable_triage:
                return "TARGET_OR_UNKNOWN_CRASH", log_text[-1500:]
            # Extract allocation stack frames involving driver.c
            leak_blocks = re.findall(
                r"(?:Direct|Indirect) leak of \d+ byte\(s\).*?(?=\n\n|\Z)", log_text, flags=re.DOTALL
            )
            summary_lines = ["LeakSanitizer detected unfreed heap memory allocated via your fuzz driver:"]
            for blk in leak_blocks[:4]:
                summary_lines.append(blk.strip()[:500])
            summary_lines.append(
                "HINT: Check every non-const pointer returned by target APIs in driver.c "
                "(e.g., xmlChar* from xmlTextReaderGetAttribute/ReadInnerXml/ReadOuterXml/ReadString/Name/Value -> must call xmlFree(ptr); "
                "or archive_entry_new/clone -> must call archive_entry_free)."
            )
            return "HARNESS_LEAK", "\n".join(summary_lines)

        if "AddressSanitizer: attempting free on address which was not malloc()-ed" in log_text or (
            "free" in log_text and "Const" in log_text
        ):
            return (
                "HARNESS_CRASH",
                "AddressSanitizer invalid free in driver.c (likely freeing a borrowed 'Const' pointer or stack/internal struct):\n"
                + log_text[-1400:],
            )

        # Check top stack frames #0..#2
        top_frames = re.findall(r"#([0-3])\s+0x[0-9a-f]+\s+in\s+([^\n]+)", log_text)
        if top_frames and any("LLVMFuzzerTestOneInput" in f[1] or "driver.c" in f[1] for f in top_frames[:2]):
            return "HARNESS_CRASH", "Crash directly inside driver.c (LLVMFuzzerTestOneInput):\n" + log_text[-1400:]

        return "TARGET_CRASH", log_text[-1600:]

    @staticmethod
    def _extract_max_cov_edges(fuzz_log: str) -> int:
        covs = [int(m) for m in re.findall(r"\bcov:\s*(\d+)", fuzz_log)]
        return max(covs) if covs else 0

    def compile_and_smoke_test(
        self,
        stage_dir: Path,
        driver_code: str,
        seed_script_code: Optional[str] = None,
        raw_text_seeds: Optional[List[str]] = None,
        dict_content: Optional[str] = None,
        use_starter_only: bool = False,
        enable_sanitizer_triage: bool = True,
        smoke_runs: int = 300,
    ) -> SmokeCheckResult:
        """Run seed generation -> incremental Clang build -> 300-iteration ASan/LSan smoke test."""
        stage_dir.mkdir(parents=True, exist_ok=True)
        (stage_dir / "driver.c").write_text(driver_code, encoding="utf-8")

        seeds_ok, seed_err, gen_count = self.prepare_corpus_and_dict(
            stage_dir=stage_dir,
            seed_script_code=seed_script_code,
            raw_text_seeds=raw_text_seeds,
            dict_content=dict_content,
            use_starter_only=use_starter_only,
        )
        if not seeds_ok:
            return SmokeCheckResult(ok=False, failure_kind="SEED_SCRIPT_ERROR", diagnostics=seed_err)

        comp_ok, comp_diag, comp_sec = self.compile_driver(driver_code, stage_dir / "bin")
        if not comp_ok:
            return SmokeCheckResult(
                ok=False,
                failure_kind="COMPILE_ERROR",
                diagnostics=comp_diag,
                generated_seeds=gen_count,
                compile_sec=comp_sec,
            )

        smoke_corpus = stage_dir / "smoke_corpus"
        if smoke_corpus.exists():
            shutil.rmtree(smoke_corpus)
        shutil.copytree(stage_dir / "corpus", smoke_corpus)

        env = os.environ.copy()
        env["LLVM_PROFILE_FILE"] = str(stage_dir / "smoke.profraw")
        env["ASAN_OPTIONS"] = "detect_leaks=1:symbolize=1:abort_on_error=0"

        bin_exe = stage_dir / "bin" / f"{self.project_name}-fuzz"
        proc = subprocess.run(
            [
                str(bin_exe),
                f"-runs={smoke_runs}",
                "-seed=17",
                f"-max_len={self.max_len}",
                "-timeout=5",
                f"-dict={stage_dir / 'target.dict'}",
                str(smoke_corpus),
            ],
            cwd=str(stage_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        fuzz_log = (proc.stdout or "") + "\n" + (proc.stderr or "")
        (stage_dir / "smoke.log").write_text(fuzz_log, encoding="utf-8")
        edges = self._extract_max_cov_edges(fuzz_log)

        if proc.returncode != 0:
            kind, diag = self.triage_sanitizer_log(fuzz_log, enable_triage=enable_sanitizer_triage)
            return SmokeCheckResult(
                ok=False,
                failure_kind=kind,
                diagnostics=diag,
                generated_seeds=gen_count,
                smoke_cov_edges=edges,
                compile_sec=comp_sec,
            )

        return SmokeCheckResult(
            ok=True,
            failure_kind="NONE",
            generated_seeds=gen_count,
            smoke_cov_edges=edges,
            compile_sec=comp_sec,
        )

    def run_controlled_fuzz_eval(
        self,
        eval_dir: Path,
        coverage_files: List[str],
        public_api_names: Set[str],
        runs: int = 15000,
        seed: int = 17,
    ) -> FuzzEvalResult:
        """Execute fixed-budget LibFuzzer run and collect llvm-cov coverage report."""
        bin_exe = eval_dir / "bin" / f"{self.project_name}-fuzz"
        eval_corpus = eval_dir / "eval_corpus"
        if eval_corpus.exists():
            shutil.rmtree(eval_corpus)
        shutil.copytree(eval_dir / "corpus", eval_corpus)
        crash_dir = eval_dir / "crashes"
        crash_dir.mkdir(parents=True, exist_ok=True)

        profraw = eval_dir / "fuzz.profraw"
        if profraw.exists():
            profraw.unlink()

        env = os.environ.copy()
        env["LLVM_PROFILE_FILE"] = str(profraw)
        env["ASAN_OPTIONS"] = "detect_leaks=1:symbolize=1:abort_on_error=0"

        t0 = time.monotonic()
        proc = subprocess.run(
            [
                str(bin_exe),
                f"-runs={runs}",
                f"-seed={seed}",
                f"-max_len={self.max_len}",
                "-timeout=5",
                f"-artifact_prefix={crash_dir}/",
                f"-dict={eval_dir / 'target.dict'}",
                str(eval_corpus),
            ],
            cwd=str(eval_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=240,
        )
        wall_sec = round(time.monotonic() - t0, 3)
        fuzz_log = (proc.stdout or "") + "\n" + (proc.stderr or "")
        (eval_dir / "fuzz.log").write_text(fuzz_log, encoding="utf-8")

        crashed = proc.returncode != 0
        crash_kind = "NONE"
        crash_summary = ""
        if crashed:
            crash_kind, crash_summary = self.triage_sanitizer_log(fuzz_log, enable_triage=True)
            # If a real target crash halted LibFuzzer before flushing profraw, run crash-resilient fork pass for coverage
            if crash_kind == "TARGET_CRASH" and (not profraw.is_file() or profraw.stat().st_size == 0):
                fork_env = env.copy()
                fork_env["LLVM_PROFILE_FILE"] = str(eval_dir / "fork_%p.profraw")
                fork_env["ASAN_OPTIONS"] = "detect_leaks=0:symbolize=1:abort_on_error=0"
                subprocess.run(
                    [
                        str(bin_exe),
                        "-fork=4",
                        "-ignore_crashes=1",
                        f"-runs={runs}",
                        f"-seed={seed}",
                        f"-max_len={self.max_len}",
                        "-timeout=5",
                        f"-artifact_prefix={crash_dir}/",
                        f"-dict={eval_dir / 'target.dict'}",
                        str(eval_corpus),
                    ],
                    cwd=str(eval_dir),
                    env=fork_env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=120,
                )
                fork_profs = [str(p) for p in eval_dir.glob("fork_*.profraw") if p.stat().st_size > 0]
                if fork_profs:
                    llvm_profdata = os.environ.get("LLVM_PROFDATA", "llvm-profdata-18")
                    subprocess.run(
                        [llvm_profdata, "merge", "-sparse", *fork_profs, "-o", str(profraw)],
                        check=False,
                        capture_output=True,
                        timeout=30,
                    )
                    for fp in fork_profs:
                        Path(fp).unlink(missing_ok=True)

        cov_report: Optional[CoverageReport] = None
        if profraw.is_file() and profraw.stat().st_size > 0:
            cov_report = analyze_coverage(
                workspace_dir=self.workspace_dir,
                binary_path=bin_exe,
                profraw_path=profraw,
                coverage_files=coverage_files,
                public_api_names=public_api_names,
                output_dir=eval_dir,
            )

        corpus_files = [p for p in eval_corpus.iterdir() if p.is_file()]
        return FuzzEvalResult(
            ok=not crashed,
            runs=runs,
            wall_sec=wall_sec,
            max_cov_edges=self._extract_max_cov_edges(fuzz_log),
            corpus_count=len(corpus_files),
            crashed=crashed,
            crash_kind=crash_kind,
            crash_summary=crash_summary,
            coverage=cov_report,
            output_dir=eval_dir,
        )
