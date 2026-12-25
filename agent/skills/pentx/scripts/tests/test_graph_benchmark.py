#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import inspect
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from benchmark_graph import (
    DEFAULT_SAMPLES,
    DEFAULT_WARMUPS,
    GraphBenchmarkRunner,
    main,
    summarize_samples,
)
from graph_performance import PerformanceBudget


class GraphBenchmarkTests(unittest.TestCase):
    def runner(self, **overrides):
        values = {
            "node_count": 120,
            "edge_count": 400,
            "samples": 2,
            "warmups": 0,
            "seed": 11,
            "budget": PerformanceBudget(
                graph_load_plan_ms=60000.0,
                planner_decision_ms=5000.0,
                gate_decision_ms=5000.0,
                max_memory_mb=256.0,
            ),
        }
        values.update(overrides)
        return GraphBenchmarkRunner(**values)

    def test_summary_uses_nearest_rank_percentiles(self):
        summary = summarize_samples(range(1, 21))
        self.assertEqual(summary["samples"], 20)
        self.assertEqual(summary["min_ms"], 1.0)
        self.assertEqual(summary["p50_ms"], 10.0)
        self.assertEqual(summary["p95_ms"], 19.0)
        self.assertEqual(summary["max_ms"], 20.0)
        self.assertEqual(summary["mean_ms"], 10.5)
        empty = summarize_samples([])
        self.assertEqual(empty["samples"], 0)
        self.assertEqual(empty["p95_ms"], 0.0)

    def test_report_has_metrics_memory_and_passes_generous_budget(self):
        report = self.runner().run()
        self.assertTrue(report.passed)
        self.assertFalse(report.degraded)
        payload = report.to_dict()
        self.assertEqual(payload["schema_version"], "1.0")
        self.assertEqual(payload["status"], "pass")
        self.assertFalse(payload["degraded"])
        self.assertEqual(payload["fixture"]["nodes"], 120)
        self.assertEqual(payload["fixture"]["edges"], 400)
        self.assertEqual(payload["fixture"]["seed"], 11)
        self.assertEqual(payload["samples"], 2)
        self.assertEqual(payload["warmups"], 0)
        self.assertFalse(payload["environment"]["network"])
        for metric in (
            "cold_load_ms",
            "warm_load_ms",
            "cold_plan_ms",
            "warm_plan_ms",
            "cold_load_plan_ms",
            "warm_load_plan_ms",
            "planner_decision_ms",
            "gate_decision_ms",
        ):
            row = payload["metrics"][metric]
            expected_samples = 5 if metric == "gate_decision_ms" else 2
            self.assertEqual(row["samples"], expected_samples)
            self.assertGreaterEqual(row["p95_ms"], row["p50_ms"])
            self.assertGreaterEqual(row["max_ms"], row["p95_ms"])
        self.assertEqual(payload["memory"]["nodes"], 120)
        self.assertEqual(payload["memory"]["edges"], 400)
        self.assertGreater(payload["memory"]["peak_mb"], 0.0)
        self.assertGreater(payload["memory"]["rss_peak_kb"], 0)
        json.dumps(payload, sort_keys=True)

        markdown = report.markdown()
        self.assertIn("# Graph Benchmark", markdown)
        self.assertIn("`cold_load_plan_ms`", markdown)
        self.assertIn("2 samples, 0 warm-ups.", markdown)
        self.assertIn("Status: **pass**", markdown)
        self.assertNotIn("Failures:", markdown)

    def test_default_iteration_policy(self):
        self.assertEqual(DEFAULT_SAMPLES, 20)
        self.assertEqual(DEFAULT_WARMUPS, 2)
        parameters = inspect.signature(GraphBenchmarkRunner).parameters
        self.assertEqual(parameters["samples"].default, 20)
        self.assertEqual(parameters["warmups"].default, 2)

    def test_threshold_failure_marks_report_degraded(self):
        report = self.runner(
            samples=1,
            budget=PerformanceBudget(
                graph_load_plan_ms=0.000001,
                planner_decision_ms=5000.0,
                gate_decision_ms=5000.0,
                max_memory_mb=256.0,
            ),
        ).run()
        self.assertFalse(report.passed)
        self.assertTrue(report.degraded)
        payload = report.to_dict()
        self.assertEqual(payload["status"], "fail")
        self.assertTrue(payload["failures"])
        self.assertIn("graph load+plan p95", payload["failures"][0])
        self.assertIn("Status: **fail**", report.markdown())
        self.assertIn("Failures:", report.markdown())

    def test_runner_validates_iteration_bounds(self):
        for kwargs in (
            {"samples": 0},
            {"warmups": -1},
            {"node_count": 0},
            {"edge_count": -1},
            {"samples": 1.5},
            {"seed": True},
        ):
            with self.assertRaises(ValueError):
                self.runner(**kwargs)

    def test_cli_emits_json_and_enforces_budget(self):
        with tempfile.TemporaryDirectory() as tempdir:
            output = Path(tempdir) / "nested" / "bench.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main(
                    [
                        "--nodes",
                        "120",
                        "--edges",
                        "400",
                        "--samples",
                        "1",
                        "--warmups",
                        "0",
                        "--budget-ms",
                        "60000",
                        "--planner-budget-ms",
                        "5000",
                        "--gate-budget-ms",
                        "5000",
                        "--json",
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertEqual(stdout.getvalue(), "")
            payload = json.loads(output.read_text())
            self.assertEqual(payload["status"], "pass")
            self.assertEqual(payload["fixture"]["nodes"], 120)

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main(
                    [
                        "--nodes",
                        "120",
                        "--edges",
                        "400",
                        "--samples",
                        "1",
                        "--warmups",
                        "0",
                        "--budget-ms",
                        "0.000001",
                        "--planner-budget-ms",
                        "5000",
                        "--gate-budget-ms",
                        "5000",
                        "--json",
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertIn("graph benchmark threshold failure", stderr.getvalue())
            self.assertEqual(json.loads(output.read_text())["status"], "fail")

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(
                stderr
            ):
                code = main(
                    [
                        "--nodes",
                        "120",
                        "--edges",
                        "400",
                        "--samples",
                        "1",
                        "--warmups",
                        "0",
                        "--budget-ms",
                        "0.000001",
                        "--planner-budget-ms",
                        "5000",
                        "--gate-budget-ms",
                        "5000",
                        "--json",
                        "--no-enforce",
                    ]
                )
            self.assertEqual(code, 0)
            self.assertEqual(stderr.getvalue(), "")
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["status"], "fail")

    def test_cli_json_output_writes_json_and_prints_markdown(self):
        with tempfile.TemporaryDirectory() as tempdir:
            output = Path(tempdir) / "nested" / "bench.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main(
                    [
                        "--nodes",
                        "120",
                        "--edges",
                        "400",
                        "--samples",
                        "1",
                        "--warmups",
                        "0",
                        "--budget-ms",
                        "60000",
                        "--planner-budget-ms",
                        "5000",
                        "--gate-budget-ms",
                        "5000",
                        "--json-output",
                        str(output),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertIn("# Graph Benchmark", stdout.getvalue())
            self.assertIn("Status: **pass**", stdout.getvalue())
            payload = json.loads(output.read_text())
            self.assertEqual(payload["status"], "pass")
            self.assertEqual(payload["samples"], 1)
            self.assertEqual(payload["warmups"], 0)
            self.assertEqual(payload["fixture"]["nodes"], 120)

    def test_cli_reports_invalid_input(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(main(["--nodes", "0"]), 2)
        self.assertIn("graph benchmark failed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
