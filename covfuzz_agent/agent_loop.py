"""Closed-loop state machine orchestrating CovFuzzAgent modes and trajectory logging."""

from __future__ import annotations

import json
import shutil
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .context_extractor import TargetContext, build_target_context
from .executor import FuzzEvalResult, TargetExecutor
from .llm_client import LLMClient
from .prompts import (
    build_feedback_evolution_prompt,
    build_initial_user_prompt,
    build_repair_prompt,
    build_system_prompt,
    parse_agent_response,
)


@dataclass
class RepairAttemptLog:
    attempt: int
    failure_kind: str
    diagnostics_excerpt: str
    compile_sec: float
    llm_tokens: int
    llm_latency_sec: float


@dataclass
class IterationRecord:
    iteration: int
    compile_first_try_ok: bool
    final_smoke_ok: bool
    repair_attempts: List[RepairAttemptLog] = field(default_factory=list)
    generated_seeds: int = 0
    llm_prompt_tokens: int = 0
    llm_completion_tokens: int = 0
    llm_latency_sec: float = 0.0
    fuzz_wall_sec: float = 0.0
    max_cov_edges: int = 0
    line_pct: float = 0.0
    lines_covered: int = 0
    lines_total: int = 0
    function_pct: float = 0.0
    functions_covered: int = 0
    functions_total: int = 0
    region_pct: float = 0.0
    branch_pct: float = 0.0
    branches_covered: int = 0
    branches_total: int = 0
    per_file: List[Dict[str, object]] = field(default_factory=list)
    kept_as_best: bool = False
    notes: str = ""


@dataclass
class AgentRunSummary:
    target: str
    mode: str
    provider: str
    model: str
    runs_per_eval: int
    seed: int
    max_iterations: int
    total_wall_sec: float
    total_llm_tokens: int
    baseline_line_pct: float
    baseline_function_pct: float
    baseline_branch_pct: float
    final_line_pct: float
    final_lines_covered: int
    final_lines_total: int
    final_function_pct: float
    final_functions_covered: int
    final_functions_total: int
    final_region_pct: float
    final_branch_pct: float
    final_branches_covered: int
    final_branches_total: int
    final_per_file: List[Dict[str, object]]
    best_artifact_dir: str
    iterations: List[IterationRecord] = field(default_factory=list)


def run_agent_session(
    spec_path: Path,
    workspace_dir: Path,
    output_dir: Path,
    mode: str = "full",  # baseline | oneshot | harness_only | naive_agent | full
    provider: str = "deepseek",
    model: Optional[str] = None,
    max_iterations: int = 3,
    max_repairs: int = 3,
    runs_per_eval: int = 15000,
    seed: int = 17,
) -> AgentRunSummary:
    """Execute a complete CovFuzzAgent session and persist artifacts + trajectory.json."""
    t_start = time.monotonic()
    output_dir = output_dir.resolve()
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    ctx: TargetContext = build_target_context(spec_path, workspace_dir)
    executor = TargetExecutor(workspace_dir=workspace_dir, project_name=ctx.name, max_len=ctx.max_len)
    executor.ensure_build_cache()

    # Always evaluate or load starter baseline first so iterations have an exact reference anchor
    b0_dir = output_dir / "iter_00_baseline"
    b0_smoke = executor.compile_and_smoke_test(
        stage_dir=b0_dir,
        driver_code=ctx.starter_driver,
        use_starter_only=True,
        smoke_runs=50,
    )
    if not b0_smoke.ok:
        raise RuntimeError(f"Starter baseline failed sanity check: {b0_smoke.diagnostics}")
    b0_eval: FuzzEvalResult = executor.run_controlled_fuzz_eval(
        eval_dir=b0_dir,
        coverage_files=ctx.coverage_files,
        public_api_names=ctx.public_api_names,
        runs=runs_per_eval,
        seed=seed,
    )
    assert b0_eval.coverage is not None
    baseline_cov = b0_eval.coverage

    if mode == "baseline":
        executor.restore_starter()
        summary = AgentRunSummary(
            target=ctx.name,
            mode=mode,
            provider="none",
            model="starter-baseline",
            runs_per_eval=runs_per_eval,
            seed=seed,
            max_iterations=0,
            total_wall_sec=round(time.monotonic() - t_start, 2),
            total_llm_tokens=0,
            baseline_line_pct=baseline_cov.line_pct,
            baseline_function_pct=baseline_cov.function_pct,
            baseline_branch_pct=baseline_cov.branch_pct,
            final_line_pct=baseline_cov.line_pct,
            final_lines_covered=baseline_cov.lines_covered,
            final_lines_total=baseline_cov.lines_total,
            final_function_pct=baseline_cov.function_pct,
            final_functions_covered=baseline_cov.functions_covered,
            final_functions_total=baseline_cov.functions_total,
            final_region_pct=baseline_cov.region_pct,
            final_branch_pct=baseline_cov.branch_pct,
            final_branches_covered=baseline_cov.branches_covered,
            final_branches_total=baseline_cov.branches_total,
            final_per_file=[asdict(f) for f in baseline_cov.per_file],
            best_artifact_dir=str(b0_dir),
            iterations=[],
        )
        (output_dir / "trajectory.json").write_text(
            json.dumps(asdict(summary), indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return summary

    # Configure mode capabilities
    allow_seed_script = mode in {"oneshot", "full"}
    allow_raw_seeds = mode == "naive_agent"
    use_starter_only = mode == "harness_only"
    enable_triage_and_hints = mode != "naive_agent"
    effective_iters = 1 if mode == "oneshot" else max_iterations
    effective_repairs = 1 if mode == "naive_agent" else max_repairs

    llm = LLMClient(provider=provider, model=model)
    sys_prompt = build_system_prompt(
        ctx=ctx,
        allow_seed_script=allow_seed_script,
        allow_raw_seeds=allow_raw_seeds,
        enable_ownership_hints=enable_triage_and_hints,
    )

    best_eval: FuzzEvalResult = b0_eval
    best_cov = baseline_cov
    best_dir = b0_dir
    best_driver = ctx.starter_driver
    best_seed_script: Optional[str] = None
    best_dict: Optional[str] = ctx.starter_dict

    total_tokens = 0
    iter_records: List[IterationRecord] = []

    for it in range(1, effective_iters + 1):
        iter_dir = output_dir / f"iter_{it:02d}"
        iter_dir.mkdir(parents=True, exist_ok=True)

        if it == 1:
            user_prompt = build_initial_user_prompt(
                ctx=ctx,
                baseline_cov=baseline_cov if mode != "oneshot" else None,
                allow_seed_script=allow_seed_script,
                allow_raw_seeds=allow_raw_seeds,
            )
        else:
            prev_anchor = baseline_cov if it == 2 and best_dir == b0_dir else baseline_cov
            user_prompt = build_feedback_evolution_prompt(
                iteration=it,
                ctx=ctx,
                current_cov=best_cov,
                prev_cov=prev_anchor,
                current_driver=best_driver,
                current_seed_script=best_seed_script,
                allow_seed_script=allow_seed_script,
            )

        (iter_dir / "prompt.txt").write_text(user_prompt, encoding="utf-8")
        resp = llm.chat(
            [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": user_prompt},
            ]
        )
        (iter_dir / "response_0.md").write_text(resp.content, encoding="utf-8")

        rec = IterationRecord(
            iteration=it,
            compile_first_try_ok=False,
            final_smoke_ok=False,
            llm_prompt_tokens=resp.prompt_tokens,
            llm_completion_tokens=resp.completion_tokens,
            llm_latency_sec=resp.latency_sec,
        )
        total_tokens += resp.total_tokens

        parsed = parse_agent_response(resp.content)
        cand_driver = parsed.driver_c or best_driver
        cand_seed_script = parsed.seed_script_py if parsed.seed_script_py else best_seed_script
        cand_raw_seeds = parsed.raw_seeds
        cand_dict = (best_dict or "") + "\n" + (parsed.dict_text or "")

        smoke = executor.compile_and_smoke_test(
            stage_dir=iter_dir,
            driver_code=cand_driver,
            seed_script_code=cand_seed_script if allow_seed_script else None,
            raw_text_seeds=cand_raw_seeds if allow_raw_seeds else None,
            dict_content=cand_dict,
            use_starter_only=use_starter_only,
            enable_sanitizer_triage=enable_triage_and_hints,
            smoke_runs=300,
        )
        rec.compile_first_try_ok = smoke.ok
        rec.generated_seeds = smoke.generated_seeds

        # Self-repair sub-loop if compile / seed script / sanitizer check failed
        attempt = 0
        while not smoke.ok and attempt < effective_repairs:
            attempt += 1
            # In naive_agent without triage, if a non-compile crash occurs, it misattributes and stops
            if not enable_triage_and_hints and smoke.failure_kind not in {"COMPILE_ERROR", "SEED_SCRIPT_ERROR"}:
                rec.notes = f"Naive agent stopped on untriaged sanitizer exit: {smoke.failure_kind}"
                break

            rep_prompt = build_repair_prompt(
                failure_kind=smoke.failure_kind,
                diagnostics=smoke.diagnostics,
                prev_driver=cand_driver,
                prev_seed_script=cand_seed_script,
                allow_seed_script=allow_seed_script,
            )
            rep_resp = llm.chat(
                [
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": user_prompt},
                    {"role": "assistant", "content": resp.content[-3000:]},
                    {"role": "user", "content": rep_prompt},
                ],
                temperature=0.1,
            )
            (iter_dir / f"repair_prompt_{attempt}.txt").write_text(rep_prompt, encoding="utf-8")
            (iter_dir / f"repair_response_{attempt}.md").write_text(rep_resp.content, encoding="utf-8")

            total_tokens += rep_resp.total_tokens
            rec.llm_prompt_tokens += rep_resp.prompt_tokens
            rec.llm_completion_tokens += rep_resp.completion_tokens
            rec.llm_latency_sec = round(rec.llm_latency_sec + rep_resp.latency_sec, 3)

            rep_parsed = parse_agent_response(rep_resp.content)
            if rep_parsed.driver_c:
                cand_driver = rep_parsed.driver_c
            if allow_seed_script and rep_parsed.seed_script_py:
                cand_seed_script = rep_parsed.seed_script_py
            if rep_parsed.dict_text:
                cand_dict = (cand_dict or "") + "\n" + rep_parsed.dict_text

            prev_kind = smoke.failure_kind
            prev_diag = smoke.diagnostics[:400]
            prev_comp_sec = smoke.compile_sec

            smoke = executor.compile_and_smoke_test(
                stage_dir=iter_dir,
                driver_code=cand_driver,
                seed_script_code=cand_seed_script if allow_seed_script else None,
                raw_text_seeds=cand_raw_seeds if allow_raw_seeds else None,
                dict_content=cand_dict,
                use_starter_only=use_starter_only,
                enable_sanitizer_triage=enable_triage_and_hints,
                smoke_runs=300,
            )
            rec.generated_seeds = smoke.generated_seeds
            rec.repair_attempts.append(
                RepairAttemptLog(
                    attempt=attempt,
                    failure_kind=prev_kind,
                    diagnostics_excerpt=prev_diag,
                    compile_sec=prev_comp_sec,
                    llm_tokens=rep_resp.total_tokens,
                    llm_latency_sec=rep_resp.latency_sec,
                )
            )
            resp = rep_resp

        rec.final_smoke_ok = smoke.ok
        if smoke.ok:
            # Carry forward previously accumulated agent seeds so seed diversity monotonically grows
            if allow_seed_script and best_dir != b0_dir and (best_dir / "corpus").is_dir():
                for prev_seed in (best_dir / "corpus").glob("agent_seed_*"):
                    dst = iter_dir / "corpus" / f"prev_{prev_seed.name}"
                    if not dst.exists():
                        shutil.copy2(prev_seed, dst)

            eval_res = executor.run_controlled_fuzz_eval(
                eval_dir=iter_dir,
                coverage_files=ctx.coverage_files,
                public_api_names=ctx.public_api_names,
                runs=runs_per_eval,
                seed=seed,
            )
            # If a late-stage harness leak/crash surfaced only during the 15k run, run 1 targeted repair
            if (
                eval_res.crashed
                and enable_triage_and_hints
                and eval_res.crash_kind in {"HARNESS_LEAK", "HARNESS_CRASH"}
                and attempt < effective_repairs
            ):
                attempt += 1
                rep_prompt = build_repair_prompt(
                    failure_kind=eval_res.crash_kind,
                    diagnostics=eval_res.crash_summary,
                    prev_driver=cand_driver,
                    prev_seed_script=cand_seed_script,
                    allow_seed_script=allow_seed_script,
                )
                rep_resp = llm.chat(
                    [
                        {"role": "system", "content": sys_prompt},
                        {"role": "user", "content": rep_prompt},
                    ],
                    temperature=0.1,
                )
                (iter_dir / f"late_repair_prompt_{attempt}.txt").write_text(rep_prompt, encoding="utf-8")
                (iter_dir / f"late_repair_response_{attempt}.md").write_text(rep_resp.content, encoding="utf-8")
                total_tokens += rep_resp.total_tokens
                rec.llm_prompt_tokens += rep_resp.prompt_tokens
                rec.llm_completion_tokens += rep_resp.completion_tokens
                rec.llm_latency_sec = round(rec.llm_latency_sec + rep_resp.latency_sec, 3)
                rep_parsed = parse_agent_response(rep_resp.content)
                if rep_parsed.driver_c:
                    cand_driver = rep_parsed.driver_c
                rec.repair_attempts.append(
                    RepairAttemptLog(
                        attempt=attempt,
                        failure_kind=f"LATE_{eval_res.crash_kind}",
                        diagnostics_excerpt=eval_res.crash_summary[:400],
                        compile_sec=0.0,
                        llm_tokens=rep_resp.total_tokens,
                        llm_latency_sec=rep_resp.latency_sec,
                    )
                )
                re_smoke = executor.compile_and_smoke_test(
                    stage_dir=iter_dir,
                    driver_code=cand_driver,
                    seed_script_code=cand_seed_script if allow_seed_script else None,
                    raw_text_seeds=cand_raw_seeds if allow_raw_seeds else None,
                    dict_content=cand_dict,
                    use_starter_only=use_starter_only,
                    enable_sanitizer_triage=enable_triage_and_hints,
                    smoke_runs=300,
                )
                if re_smoke.ok:
                    if allow_seed_script and best_dir != b0_dir and (best_dir / "corpus").is_dir():
                        for prev_seed in (best_dir / "corpus").glob("agent_seed_*"):
                            dst = iter_dir / "corpus" / f"prev_{prev_seed.name}"
                            if not dst.exists():
                                shutil.copy2(prev_seed, dst)
                    eval_res = executor.run_controlled_fuzz_eval(
                        eval_dir=iter_dir,
                        coverage_files=ctx.coverage_files,
                        public_api_names=ctx.public_api_names,
                        runs=runs_per_eval,
                        seed=seed,
                    )
            rec.fuzz_wall_sec = eval_res.wall_sec
            rec.max_cov_edges = eval_res.max_cov_edges
            if eval_res.coverage is not None:
                c = eval_res.coverage
                rec.line_pct = c.line_pct
                rec.lines_covered = c.lines_covered
                rec.lines_total = c.lines_total
                rec.function_pct = c.function_pct
                rec.functions_covered = c.functions_covered
                rec.functions_total = c.functions_total
                rec.region_pct = c.region_pct
                rec.branch_pct = c.branch_pct
                rec.branches_covered = c.branches_covered
                rec.branches_total = c.branches_total
                rec.per_file = [asdict(f) for f in c.per_file]

                # Monotonic selection if clean (or target crash rather than harness leak) and improves coverage
                acceptable_run = (not eval_res.crashed) or (eval_res.crash_kind == "TARGET_CRASH")
                if acceptable_run and (c.lines_covered, c.branches_covered) >= (
                    best_cov.lines_covered,
                    best_cov.branches_covered,
                ):
                    best_eval = eval_res
                    best_cov = c
                    best_dir = iter_dir
                    best_driver = cand_driver
                    best_seed_script = cand_seed_script
                    best_dict = cand_dict
                    rec.kept_as_best = True
                    if eval_res.crashed:
                        rec.notes = f"Discovered {eval_res.crash_kind} while improving coverage!"
                elif eval_res.crashed:
                    rec.notes = f"Full run hit {eval_res.crash_kind}; retained previous clean best."
        else:
            if not rec.notes:
                rec.notes = f"Failed after {attempt} repair attempts ({smoke.failure_kind})."

        iter_records.append(rec)

    # Save winning suite into output_dir/best_suite for easy downstream fault evaluation & inspection
    best_suite = output_dir / "best_suite"
    if best_suite.exists():
        shutil.rmtree(best_suite)
    shutil.copytree(best_dir, best_suite)
    executor.restore_starter()

    # Clean heavy ELF binaries and raw profraw/profdata files from results tree to keep Git repo lightweight
    for sub in output_dir.rglob("*"):
        if sub.is_file() and (
            sub.suffix in {".profraw", ".profdata"} or sub.name.endswith("-fuzz")
        ):
            sub.unlink(missing_ok=True)
    for dname in ("bin", "smoke_corpus", "eval_corpus", "generated_seeds"):
        for sub_d in list(output_dir.rglob(dname)):
            if sub_d.is_dir():
                shutil.rmtree(sub_d, ignore_errors=True)
    for flog in output_dir.rglob("fuzz.log"):
        lines = flog.read_text(encoding="utf-8", errors="ignore").splitlines()
        if len(lines) > 120:
            kept = lines[:25] + [f"... ({len(lines) - 85} lines omitted) ..."] + lines[-60:]
            flog.write_text("\n".join(kept) + "\n", encoding="utf-8")

    summary = AgentRunSummary(
        target=ctx.name,
        mode=mode,
        provider=provider,
        model=llm.model,
        runs_per_eval=runs_per_eval,
        seed=seed,
        max_iterations=effective_iters,
        total_wall_sec=round(time.monotonic() - t_start, 2),
        total_llm_tokens=total_tokens,
        baseline_line_pct=baseline_cov.line_pct,
        baseline_function_pct=baseline_cov.function_pct,
        baseline_branch_pct=baseline_cov.branch_pct,
        final_line_pct=best_cov.line_pct,
        final_lines_covered=best_cov.lines_covered,
        final_lines_total=best_cov.lines_total,
        final_function_pct=best_cov.function_pct,
        final_functions_covered=best_cov.functions_covered,
        final_functions_total=best_cov.functions_total,
        final_region_pct=best_cov.region_pct,
        final_branch_pct=best_cov.branch_pct,
        final_branches_covered=best_cov.branches_covered,
        final_branches_total=best_cov.branches_total,
        final_per_file=[asdict(f) for f in best_cov.per_file],
        best_artifact_dir=str(best_suite),
        iterations=iter_records,
    )
    (output_dir / "trajectory.json").write_text(
        json.dumps(asdict(summary), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return summary
