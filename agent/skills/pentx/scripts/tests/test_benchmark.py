#!/usr/bin/env python3
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from benchmark import (
    BenchmarkRunner,
    BenchmarkScenario,
    _confirmed_finding,
    default_scenarios,
)


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.runner = BenchmarkRunner()

    def test_default_report_contains_both_modes(self):
        report = self.runner.compare()
        self.assertEqual(
            [run.mode for run in report.runs],
            ["linear", "coverage", "linear", "coverage", "linear", "coverage"],
        )
        self.assertEqual(report.scenarios, ["fresh-web", "resume-covered", "confirmed-sqli"])
        summary = report.summary()
        self.assertEqual(summary["linear"]["runs"], 3)
        self.assertEqual(summary["coverage"]["runs"], 3)
        self.assertGreaterEqual(summary["saved_actions"], 2)

    def test_coverage_skips_already_covered_actions(self):
        scenario = BenchmarkScenario(
            name="resume-covered",
            covered_actions=("recon.surface", "scan.discovery"),
        )
        linear = self.runner.run(scenario, "linear")
        coverage = self.runner.run(scenario, "coverage")

        self.assertEqual(linear.steps[:2], ["recon.surface", "scan.discovery"])
        self.assertEqual(linear.redundant_covered, 2)
        self.assertEqual(
            coverage.steps,
            ["vuln.assess", "exploit.validate", "report.generate"],
        )
        self.assertEqual(coverage.redundant_covered, 0)
        self.assertTrue(coverage.terminal)

    def test_confirmed_finding_unlocks_exploitation(self):
        scenario = BenchmarkScenario(
            name="confirmed",
            findings=(_confirmed_finding(),),
        )
        linear = self.runner.run(scenario, "linear")
        coverage = self.runner.run(scenario, "coverage")

        self.assertIn("exploit.validate", linear.steps)
        self.assertIn("exploit.validate", coverage.steps)
        self.assertTrue(linear.terminal)
        self.assertTrue(coverage.terminal)
        self.assertEqual(linear.coverage_percent, 100.0)
        self.assertEqual(coverage.coverage_percent, 100.0)

    def test_fresh_scenario_leaves_exploitation_uncovered(self):
        scenario = default_scenarios()[0]
        coverage = self.runner.run(scenario, "coverage")

        self.assertEqual(
            coverage.steps,
            ["recon.surface", "scan.discovery", "vuln.assess", "report.generate"],
        )
        self.assertTrue(coverage.terminal)
        self.assertEqual(coverage.coverage_percent, 80.0)

    def test_benchmark_is_deterministic_and_serializable(self):
        first = self.runner.compare()
        second = self.runner.compare()

        self.assertEqual(first.to_dict(), second.to_dict())
        encoded = json.dumps(first.to_dict(), sort_keys=True)
        self.assertIn('"saved_actions"', encoded)
        self.assertIn('"redundant_covered"', encoded)

    def test_markdown_contains_comparison_tables(self):
        report = self.runner.compare()
        text = report.markdown()

        self.assertIn("# Planner Benchmark", text)
        self.assertIn("| Scenario | Mode | Actions", text)
        self.assertIn("## Summary", text)
        self.assertIn("Coverage-aware routing saved", text)
        self.assertIn("resume-covered", text)

    def test_invalid_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            self.runner.run(default_scenarios()[0], "unknown")


if __name__ == "__main__":
    unittest.main()
