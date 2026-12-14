#!/usr/bin/env python3
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from action_executor import ActionResult
from mission import MissionController
from mission_trace import TRACE_FILENAME, MissionTrace
from trace_benchmark import TraceBenchmarkRunner


def critical_findings(host="example.com"):
    return [
        {
            "key": f"{host}:443:sqli:SQLi",
            "host": host,
            "port": 443,
            "category": "sqli",
            "name": "SQLi",
            "severity": "Critical",
            "status": "Confirmed",
            "evidence": {},
            "cvss": 9.8,
            "capability": "sqli",
        }
    ]


class FakeExecutor:
    def __init__(self):
        self.rows = []
        self.registry = None
        self.technique_actions = set()

    def set_registry(self, registry):
        self.registry = registry

    def set_technique_actions(self, action_ids):
        self.technique_actions = set(action_ids or ())

    def findings(self):
        return list(self.rows)

    def execute(self, spec):
        before = len(self.rows)
        if spec.action_id == "vuln.assess":
            self.rows = critical_findings()
        return ActionResult(
            action_id=spec.action_id,
            status="completed",
            findings_before=before,
            findings_after=len(self.rows),
            new_findings=len(self.rows) - before,
        )


class TraceBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)

    def _run_mission(self):
        controller = MissionController(
            target="https://example.com",
            out_dir=self.out,
            goal="RECON",
            executor=FakeExecutor(),
            planner=None,
            interactive=False,
            approve_plan=True,
            max_iterations=8,
        )
        state = controller.run()
        return controller, state

    def _run_web_mission(self):
        controller = MissionController(
            target="https://example.com",
            out_dir=self.out,
            goal="RECON",
            executor=FakeExecutor(),
            planner=None,
            interactive=False,
            approve_plan=True,
            max_iterations=8,
            skill_packs=["web"],
        )
        state = controller.run()
        return controller, state

    def _read_trace(self, path):
        return [
            json.loads(line)
            for line in path.read_text().splitlines()
            if line.strip()
        ]

    def test_mission_records_replayable_trace(self):
        controller, state = self._run_mission()

        self.assertEqual(state.status, "done")
        self.assertTrue(controller.trace_path.exists())
        rows = self._read_trace(controller.trace_path)
        header = rows[0]
        decisions = [row for row in rows if row.get("event") == "decision"]
        results = [row for row in rows if row.get("event") == "result"]

        self.assertEqual(header["event"], "header")
        self.assertEqual(header["target"], "https://example.com")
        self.assertEqual(header["skill_packs"], ["core"])
        self.assertEqual(len(decisions), 5)
        self.assertEqual(len(results), 5)
        self.assertEqual(
            [row["action_id"] for row in decisions],
            [
                "recon.surface",
                "scan.discovery",
                "vuln.assess",
                "exploit.validate",
                "report.generate",
            ],
        )
        self.assertTrue(decisions[-1]["action"]["terminal"])
        self.assertTrue(decisions[-1]["coverage"])
        self.assertTrue(decisions[-1]["profile"])

        report = TraceBenchmarkRunner().replay(controller.trace_path)
        summary = report.summary()
        self.assertEqual(summary["decisions"], 5)
        self.assertEqual(summary["matches"], 5)
        self.assertEqual(summary["mismatches"], 0)
        self.assertEqual(summary["match_rate"], 100.0)
        self.assertEqual(summary["coverage_percent"], 100.0)
        self.assertTrue(summary["terminal"])
        self.assertEqual(summary["errors"], [])

    def test_replay_detects_decision_mismatch(self):
        controller, _ = self._run_mission()
        rows = self._read_trace(controller.trace_path)
        for row in rows:
            if row.get("event") == "decision":
                row["action_id"] = "scan.discovery"
                break
        altered = controller.mission_dir / "altered-trace.jsonl"
        altered.write_text(
            "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n"
        )

        report = TraceBenchmarkRunner().replay(altered)
        summary = report.summary()

        self.assertEqual(summary["decisions"], 5)
        self.assertEqual(summary["matches"], 4)
        self.assertEqual(summary["mismatches"], 1)
        self.assertEqual(summary["match_rate"], 80.0)
        self.assertFalse(report.steps[0].match)
        self.assertEqual(report.steps[0].recorded_action, "scan.discovery")
        self.assertEqual(report.steps[0].planned_action, "recon.surface")

    def test_replay_preserves_skill_pack_actions(self):
        controller, state = self._run_web_mission()

        self.assertEqual(state.status, "done")
        report = TraceBenchmarkRunner().replay(controller.trace_path)
        summary = report.summary()

        self.assertEqual(summary["skill_packs"], ["core", "web"])
        self.assertEqual(summary["match_rate"], 100.0)
        self.assertIn("web.http_surface", [step.recorded_action for step in report.steps])

    def test_trace_rejects_a_different_mission(self):
        path = self.out / "mission" / TRACE_FILENAME
        MissionTrace(
            path,
            target="https://example.com",
            goal="RECON",
            mission_id="mission-a",
        )

        with self.assertRaises(ValueError):
            MissionTrace(
                path,
                target="https://example.com",
                goal="RECON",
                mission_id="mission-b",
            )

    def test_replay_accepts_session_directory_and_renders_markdown(self):
        controller, _ = self._run_mission()

        report = TraceBenchmarkRunner().replay(controller.out_dir)
        text = report.markdown()

        self.assertEqual(report.trace, str(controller.trace_path))
        self.assertIn("# Trace Replay Benchmark", text)
        self.assertIn("| Iteration | Recorded | Replayed", text)
        self.assertIn("recon.surface", text)
        self.assertIn("Trace replay matched", text)

    def test_replay_rejects_missing_trace(self):
        missing = self.out / "missing" / TRACE_FILENAME
        with self.assertRaises(FileNotFoundError):
            TraceBenchmarkRunner().replay(missing)

    def test_replay_rejects_unknown_skill_pack(self):
        trace = self.out / "unknown.jsonl"
        trace.write_text(
            json.dumps(
                {
                    "version": 1,
                    "event": "header",
                    "target": "https://example.com",
                    "goal": "RECON",
                    "skill_packs": ["does-not-exist"],
                }
            )
            + "\n"
        )

        with self.assertRaises(ValueError):
            TraceBenchmarkRunner().replay(trace)

    def _write_variant_trace(self):
        def entries(recon_status, scan_status):
            return {
                "version": 1,
                "entries": [
                    {
                        "technique_id": "recon.surface",
                        "domain": "discovery",
                        "action_id": "recon.surface",
                        "status": recon_status,
                    },
                    {
                        "technique_id": "scan.discovery",
                        "domain": "discovery",
                        "action_id": "scan.discovery",
                        "status": scan_status,
                    },
                    {
                        "technique_id": "vuln.assess",
                        "domain": "validation",
                        "action_id": "vuln.assess",
                        "status": "uncovered",
                    },
                    {
                        "technique_id": "exploit.validate",
                        "domain": "exploitation",
                        "action_id": "exploit.validate",
                        "status": "uncovered",
                    },
                    {
                        "technique_id": "report.generate",
                        "domain": "reporting",
                        "action_id": "report.generate",
                        "status": "uncovered",
                    },
                ],
            }

        trace = self.out / "variants.jsonl"
        rows = [
            {
                "version": 1,
                "event": "header",
                "target": "https://example.com",
                "goal": "RECON",
                "skill_packs": ["core"],
            },
            {
                "version": 1,
                "event": "decision",
                "iteration": 1,
                "action_id": "recon.surface",
                "state": {"completed_actions": []},
                "findings": [],
                "profile": {},
                "coverage": entries("uncovered", "uncovered"),
            },
            {
                "version": 1,
                "event": "decision",
                "iteration": 2,
                "action_id": "vuln.assess",
                "state": {"completed_actions": ["recon.surface"]},
                "findings": [],
                "profile": {},
                "coverage": entries("covered", "covered"),
            },
        ]
        trace.write_text(
            "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n"
        )
        return trace

    def test_replay_variants_compare_coverage_and_linear(self):
        trace = self._write_variant_trace()

        report = TraceBenchmarkRunner().replay_variants(
            trace, ["coverage", "linear"]
        )

        self.assertEqual(report.variants, ["coverage", "linear"])
        coverage = report.reports["coverage"]
        linear = report.reports["linear"]
        self.assertEqual(coverage.summary()["variant"], "coverage")
        self.assertEqual(coverage.summary()["matches"], 2)
        self.assertEqual(linear.summary()["matches"], 1)
        self.assertEqual(linear.summary()["mismatches"], 1)
        self.assertEqual(coverage.steps[1].planned_action, "vuln.assess")
        self.assertEqual(linear.steps[1].planned_action, "scan.discovery")
        payload = report.to_dict()
        self.assertEqual(
            [item["summary"]["variant"] for item in payload["variants"]],
            ["coverage", "linear"],
        )
        text = report.markdown()
        self.assertIn("# Trace Variant Benchmark", text)
        self.assertIn("| `coverage` |", text)
        self.assertIn("mismatch", text)

    def test_replay_accepts_single_variant(self):
        controller, _ = self._run_mission()

        report = TraceBenchmarkRunner().replay(
            controller.trace_path, variant="linear"
        )

        self.assertEqual(report.variant, "linear")
        self.assertEqual(report.summary()["matches"], 5)

    def test_replay_rejects_unknown_variant(self):
        trace = self._write_variant_trace()

        with self.assertRaises(ValueError):
            TraceBenchmarkRunner().replay(trace, variant="does-not-exist")
        with self.assertRaises(ValueError):
            TraceBenchmarkRunner().replay_variants(
                trace, ["coverage", "does-not-exist"]
            )

    def test_cli_compares_trace_variants(self):
        controller, _ = self._run_mission()
        script = Path(__file__).resolve().parents[1] / "benchmark_planner.py"

        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "--trace",
                str(controller.trace_path),
                "--variants",
                "coverage,linear",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(
            [item["summary"]["variant"] for item in payload["variants"]],
            ["coverage", "linear"],
        )
        self.assertEqual(payload["summary"]["target"], "https://example.com")

    def test_replay_pack_profiles_compare(self):
        controller, _ = self._run_mission()

        report = TraceBenchmarkRunner().replay_variants(
            controller.trace_path,
            ["coverage"],
            packs="recorded,core,web",
        )

        self.assertEqual(report.variants, ["recorded", "core", "web"])
        recorded = report.reports["recorded"].summary()
        core = report.reports["core"].summary()
        web = report.reports["web"].summary()
        self.assertEqual(recorded["pack_profile"], "recorded")
        self.assertEqual(core["pack_profile"], "core")
        self.assertEqual(recorded["skill_packs"], ["core"])
        self.assertEqual(web["skill_packs"], ["core", "web"])
        self.assertEqual(recorded["matches"], 5)
        self.assertEqual(core["matches"], 5)
        self.assertEqual(web["matches"], 2)
        payload = report.to_dict()
        self.assertEqual(
            [item["label"] for item in payload["variants"]],
            ["recorded", "core", "web"],
        )
        self.assertEqual(
            payload["variants"][2]["summary"]["skill_packs"],
            ["core", "web"],
        )
        text = report.markdown()
        self.assertIn("## Run Configuration", text)
        self.assertIn("| `web` | `coverage` | core, web |", text)

    def test_replay_accepts_combined_pack_profile(self):
        controller, _ = self._run_mission()

        report = TraceBenchmarkRunner().replay(
            controller.trace_path, packs="core+web"
        )
        summary = report.summary()

        self.assertEqual(report.pack_profile, "core+web")
        self.assertEqual(summary["skill_packs"], ["core", "web"])
        self.assertEqual(summary["matches"], 2)
        self.assertEqual(
            TraceBenchmarkRunner()
            .replay(controller.trace_path, packs=["core", "web"])
            .pack_profile,
            "core+web",
        )
        self.assertEqual(
            TraceBenchmarkRunner()
            .replay(controller.trace_path, packs=["recorded"])
            .pack_profile,
            "recorded",
        )

    def test_replay_pack_profile_reports_missing_actions(self):
        controller, _ = self._run_web_mission()

        report = TraceBenchmarkRunner().replay(
            controller.trace_path, packs="core"
        )
        summary = report.summary()

        self.assertEqual(report.pack_profile, "core")
        self.assertEqual(summary["skill_packs"], ["core"])
        self.assertEqual(summary["recorded_skill_packs"], ["core", "web"])
        errors = [item["error"] for item in summary["errors"]]
        self.assertTrue(
            any("web.http_surface" in error for error in errors)
        )
        self.assertLess(summary["matches"], summary["decisions"])

    def test_replay_pack_and_planner_variants_cross_product(self):
        controller, _ = self._run_mission()

        report = TraceBenchmarkRunner().replay_variants(
            controller.trace_path,
            ["coverage", "linear"],
            packs="recorded,core",
        )

        self.assertEqual(
            report.variants,
            [
                "coverage@recorded",
                "coverage@core",
                "linear@recorded",
                "linear@core",
            ],
        )
        self.assertEqual(
            report.reports["linear@core"].pack_profile,
            "core",
        )

    def test_replay_rejects_invalid_pack_profiles(self):
        controller, _ = self._run_mission()

        with self.assertRaises(ValueError):
            TraceBenchmarkRunner().replay(
                controller.trace_path, packs="recorded,core"
            )
        with self.assertRaises(ValueError):
            TraceBenchmarkRunner().replay_variants(
                controller.trace_path, packs="does-not-exist"
            )

    def test_cli_compares_pack_profiles(self):
        controller, _ = self._run_mission()
        script = Path(__file__).resolve().parents[1] / "benchmark_planner.py"

        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "--trace",
                str(controller.trace_path),
                "--packs",
                "recorded,core,web",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(
            [item["label"] for item in payload["variants"]],
            ["recorded", "core", "web"],
        )
        self.assertEqual(
            payload["variants"][2]["summary"]["skill_packs"],
            ["core", "web"],
        )

        missing_trace = subprocess.run(
            [sys.executable, str(script), "--packs", "core"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(missing_trace.returncode, 2)


if __name__ == "__main__":
    unittest.main()
