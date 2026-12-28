#!/usr/bin/env python3
from __future__ import annotations

import io
import json
import re
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
SKILL_ROOT = SCRIPTS.parent
REPO_ROOT = SKILL_ROOT.parents[2]
sys.path.insert(0, str(SCRIPTS))

import check_legacy_coverage as legacy_cov


def _entry(covered: int, statements: int = 100) -> dict:
    return {
        "summary": {
            "covered_lines": covered,
            "num_statements": statements,
        }
    }


def _payload(overrides: dict[str, tuple[int, int]] | None = None) -> dict:
    entries = {module: (80, 100) for module in legacy_cov.LEGACY_WRAPPERS}
    entries[legacy_cov.PENTX_COMMON] = (80, 100)
    if overrides:
        entries.update(overrides)
    return {
        "files": {
            module: _entry(covered, statements)
            for module, (covered, statements) in entries.items()
        }
    }


class LegacyCoverageEvaluationTests(unittest.TestCase):
    def test_exact_contract_floors_pass(self):
        wrappers = {
            "lib/phase_recon.py": (60, 100),
            "lib/phase_scan.py": (72, 100),
            "lib/phase_vuln.py": (72, 100),
            "lib/phase_exploit.py": (72, 100),
            "lib/owscan_wrapper.py": (72, 100),
            "lib/tool_manager.py": (72, 100),
        }
        evaluation = legacy_cov.evaluate_report(
            _payload({**wrappers, "lib/pentx_common.py": (75, 100)})
        )

        self.assertTrue(evaluation.ok)
        self.assertEqual(evaluation.aggregate.percent, 70.0)
        self.assertEqual(evaluation.common.percent, 75.0)
        report = evaluation.markdown_report()
        for module in legacy_cov.LEGACY_WRAPPERS:
            self.assertIn(f"`{module}`", report)
        self.assertIn("Six legacy wrappers aggregate", report)
        self.assertIn("`lib/pentx_common.py` (separate report)", report)
        self.assertIn("Result: **PASS**", report)

    def test_wrapper_aggregate_floor_fails_below_70(self):
        overrides = {module: (69, 100) for module in legacy_cov.LEGACY_WRAPPERS}
        evaluation = legacy_cov.evaluate_report(_payload(overrides))

        self.assertFalse(evaluation.ok)
        failures = evaluation.failures()
        self.assertEqual(len(failures), 1)
        self.assertIn("six legacy wrappers aggregate", failures[0])
        self.assertIn("70% aggregate floor", failures[0])

    def test_wrapper_per_module_floor_fails_even_when_aggregate_passes(self):
        overrides = {module: (100, 100) for module in legacy_cov.LEGACY_WRAPPERS}
        overrides["lib/phase_recon.py"] = (59, 100)
        evaluation = legacy_cov.evaluate_report(_payload(overrides))

        self.assertFalse(evaluation.ok)
        failures = evaluation.failures()
        self.assertEqual(len(failures), 1)
        self.assertIn("lib/phase_recon.py", failures[0])
        self.assertIn("60% per-module floor", failures[0])

    def test_pentx_common_floor_is_separate(self):
        overrides = {module: (100, 100) for module in legacy_cov.LEGACY_WRAPPERS}
        overrides["lib/pentx_common.py"] = (74, 100)
        evaluation = legacy_cov.evaluate_report(_payload(overrides))

        self.assertFalse(evaluation.ok)
        failures = evaluation.failures()
        self.assertEqual(len(failures), 1)
        self.assertIn("lib/pentx_common.py", failures[0])
        self.assertIn("75% separate floor", failures[0])

    def test_missing_module_fails_closed(self):
        payload = _payload()
        del payload["files"]["lib/phase_vuln.py"]

        with self.assertRaises(legacy_cov.CoverageReportError):
            legacy_cov.evaluate_report(payload)

    def test_zero_statements_fail_closed(self):
        with self.assertRaises(legacy_cov.CoverageReportError):
            legacy_cov.evaluate_report(_payload({"lib/tool_manager.py": (0, 0)}))

    def test_cli_writes_markdown_and_returns_status_codes(self):
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            passing = root / "passing.json"
            passing.write_text(json.dumps(_payload()), encoding="utf-8")
            markdown = root / "coverage-legacy.md"
            with redirect_stdout(io.StringIO()):
                rc = legacy_cov.run_cli(
                    [str(passing), "--markdown", str(markdown)]
                )
            self.assertEqual(rc, 0)
            self.assertIn("# D3c legacy coverage report", markdown.read_text())

            failing = root / "failing.json"
            failing.write_text(
                json.dumps(_payload({"lib/owscan_wrapper.py": (59, 100)})),
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                rc = legacy_cov.run_cli([str(failing)])
            self.assertEqual(rc, 1)
            self.assertIn("D3c coverage floors failed", stderr.getvalue())

            missing = root / "missing.json"
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                rc = legacy_cov.run_cli([str(missing)])
            self.assertEqual(rc, 2)
            self.assertIn("cannot read", stderr.getvalue())


class LegacyCoverageContractTests(unittest.TestCase):
    def test_dedicated_job_runs_on_python_311_through_314(self):
        workflow = (REPO_ROOT / ".github" / "workflows" / "tests.yml").read_text(
            encoding="utf-8"
        )
        match = re.search(
            r"(?ms)^  coverage-legacy:\n(.*?)(?=^  \S|\Z)", workflow
        )
        self.assertIsNotNone(match, "coverage-legacy job is missing")
        job = match.group(1)
        self.assertIn(
            'python-version: ["3.11", "3.12", "3.13", "3.14"]', job
        )
        self.assertIn("coverage-legacy.toml", job)
        self.assertIn("check_legacy_coverage.py", job)
        self.assertIn("coverage-legacy.json", job)
        self.assertIn("requirements-dev.txt", job)

    def test_dedicated_config_measures_excluded_perimeter(self):
        dedicated = tomllib.loads(
            (SCRIPTS / "coverage-legacy.toml").read_text(encoding="utf-8")
        )
        pyproject = tomllib.loads(
            (SCRIPTS / "pyproject.toml").read_text(encoding="utf-8")
        )
        core = pyproject["tool"]["coverage"]

        self.assertEqual(dedicated["run"]["source"], ["lib"])
        self.assertEqual(dedicated["run"]["omit"], [])
        self.assertEqual(
            dedicated["report"]["exclude_lines"],
            core["report"]["exclude_lines"],
        )
        self.assertEqual(
            core["run"]["omit"],
            [
                "lib/phase_vuln.py",
            ],
        )
        self.assertNotIn("lib/phase_exploit.py", core["run"]["omit"])
        self.assertNotIn("lib/phase_recon.py", core["run"]["omit"])
        self.assertNotIn("lib/phase_scan.py", core["run"]["omit"])
        self.assertNotIn("lib/owscan_wrapper.py", core["run"]["omit"])
        self.assertNotIn("lib/tool_manager.py", core["run"]["omit"])
        self.assertNotIn("lib/pentx_common.py", core["run"]["omit"])
        self.assertIn("lib/owscan_wrapper.py", legacy_cov.LEGACY_WRAPPERS)
        self.assertIn("lib/tool_manager.py", legacy_cov.LEGACY_WRAPPERS)
        self.assertEqual(legacy_cov.PENTX_COMMON, "lib/pentx_common.py")
        self.assertGreaterEqual(core["report"]["fail_under"], 85)
        self.assertEqual(
            len(legacy_cov.LEGACY_WRAPPERS),
            6,
        )
        self.assertEqual(legacy_cov.WRAPPER_AGGREGATE_FLOOR, 70)
        self.assertEqual(legacy_cov.WRAPPER_MODULE_FLOOR, 60)
        self.assertEqual(legacy_cov.PENTX_COMMON_FLOOR, 75)

    def test_core_and_safety_thresholds_remain_enforced(self):
        workflow = (REPO_ROOT / ".github" / "workflows" / "tests.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("coverage report --fail-under=85", workflow)
        self.assertIn("--fail-under=90", workflow)
        self.assertIn("coverage run --source=lib -m unittest discover -s tests -q", workflow)


if __name__ == "__main__":
    unittest.main()
