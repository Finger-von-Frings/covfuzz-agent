"""Read-only evidence checks for the c7a5b28 course report. No agents or builds."""
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
STUDY = ROOT / "results" / "ablation"
EVAL = ROOT / "results" / "fault_eval"


def rows(path):
    with path.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


class ArchiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sessions = json.loads((STUDY / "ablation_summary.json").read_bytes())

    def test_frozen_bytes(self):
        # The sorted sha256sum manifest of all 1,229 tracked files at c7a5b28.
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--", "results/ablation", "results/fault_eval"],
            cwd=ROOT,
        ).decode().split("\0")
        files = sorted(filter(None, paths))
        self.assertEqual(len(files), 1229)
        digest = sha256()
        for name in files:
            path = ROOT / name
            self.assertFalse(path.is_symlink())
            digest.update(f"{sha256(path.read_bytes()).hexdigest()}  {name}\n".encode())
        self.assertEqual(digest.hexdigest(),
                         "3d7ba68fe980a4662cef2dab910507766fa48824454015f4d329a6651f7709aa")

    def test_session_summaries(self):
        grouped = rows(STUDY / "ablation_summary.csv")
        self.assertEqual(len(grouped), 12)
        mapping = {(r["target"], r["exp_id"]): r for r in grouped}
        self.assertEqual(len(mapping), 12)
        for s in self.sessions:
            key = s["target"], s["exp_id"]
            raw = json.loads((STUDY.joinpath(*key) / "trajectory.json").read_bytes())
            self.assertEqual({k: s[k] for k in raw}, raw)
            csv_row = mapping.pop(key)
            for name in ("line_pct", "function_pct", "branch_pct", "region_pct",
                         "lines_covered", "lines_total", "functions_covered", "functions_total",
                         "branches_covered", "branches_total"):
                self.assertEqual(float(csv_row[name]), s["final_" + name])
            for name in ("total_wall_sec", "total_llm_tokens"):
                self.assertEqual(float(csv_row[name]), s[name])
        self.assertFalse(mapping)

    def test_round_counts_and_costs(self):
        rounds = [it for s in self.sessions for it in s["iterations"]]
        self.assertEqual(len(rounds), 24)
        self.assertEqual(sum(it["final_smoke_ok"] for it in rounds), 12)
        self.assertEqual(sum(it["kept_as_best"] for it in rounds), 8)
        fallback = {(s["target"], s["exp_id"][:2]) for s in self.sessions
                    if s["iterations"] and not any(i["kept_as_best"] for i in s["iterations"])}
        self.assertEqual(fallback, {("libxml2","04"), ("libxml2","06"), ("libarchive","03"),
                                    ("libarchive","04"), ("libarchive","06")})
        for s in self.sessions:
            tokens = [r["llm_prompt_tokens"] + r["llm_completion_tokens"] for r in s["iterations"]]
            self.assertEqual(sum(tokens), s["total_llm_tokens"])
            if s["target"] == "libxml2" and s["exp_id"].startswith("05"):
                self.assertEqual((tokens[0], sum(tokens[1:])), (25829, 167962))

    def test_round_content_identity(self):
        def fingerprint(folder):
            files = [folder / n for n in ("driver.c", "gen_seeds.py", "target.dict")]
            files.extend(p for p in (folder / "corpus").rglob("*") if p.is_file())
            self.assertEqual(len(files), 106)
            return Counter(sha256(p.read_bytes()).digest() for p in files)
        case = STUDY / "libarchive" / "05_full_deepseek"
        self.assertEqual(fingerprint(case / "iter_02"), fingerprint(case / "iter_03"))

    def test_condition_counts(self):
        observed = rows(EVAL / "fault_eval_results.csv")
        self.assertEqual(len(observed), 30)
        keys = {(r["exp_id"][:2], r["fault_id"]) for r in observed}
        groups = ["01","02","03","05","06"]
        self.assertEqual(keys, {(g, f"{t}-F{i}") for g in groups
                                for t in ("XML", "TAR") for i in range(1,4)})
        self.assertTrue(all(r["detected"] in ("True", "False") for r in observed))
        self.assertEqual(Counter(r["exp_id"][:2] for r in observed if r["detected"] == "True"),
                         Counter({"02": 6, "05": 4}))
        raw = json.loads((EVAL / "fault_eval_results.json").read_bytes())
        self.assertEqual([(x["fault_id"], x["exp_id"], x["detected"]) for x in raw],
                         [(x["fault_id"], x["exp_id"], x["detected"] == "True") for x in observed])
