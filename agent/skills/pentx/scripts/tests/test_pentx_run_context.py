#!/usr/bin/env python3
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import pentx
from risk_gate import GateBlocked, GateStatus
from run_context import RunContext


class SwarmGate:
    def __init__(self, denied=False, concurrency=2, dry_run=False):
        self.denied = denied
        self.profile = SimpleNamespace(concurrency=concurrency, dry_run=dry_run)
        self.calls = []

    def require(self, action, goal, findings=None, *, target=None, **kwargs):
        self.calls.append((action, goal, target))
        if self.denied:
            raise GateBlocked(
                SimpleNamespace(status=GateStatus.DENY, reasons=["swarm denied"])
            )
        return SimpleNamespace(profile=self.profile)


class PentxRunContextTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)

    def fake_report(self):
        return SimpleNamespace(run=Mock())

    def test_swarm_is_blocked_by_context_gate(self):
        gate = SwarmGate(denied=True)
        context = RunContext.create("https://example.com", self.out, gate=gate)
        report = self.fake_report()

        with patch.object(pentx, "run_pentx"), \
             patch.dict(sys.modules, {"report_gen": report}):
            result = pentx.run_swarm_pipeline(
                "https://example.com", str(self.out), context=context
            )

        self.assertTrue(result["blocked"])
        self.assertEqual(result["severity"], "blocked")
        self.assertEqual(gate.calls[0][0], "PROBE")
        self.assertEqual(gate.calls[0][2], "https://example.com")
        report.run.assert_called_once_with(out_dir=str(self.out))

    def test_swarm_concurrency_is_capped_by_execution_profile(self):
        gate = SwarmGate(concurrency=2)
        context = RunContext.create("https://example.com", self.out, gate=gate)
        report = self.fake_report()
        captured = {}

        def fake_run(target, **kwargs):
            captured.update(kwargs)
            return {"findings_total": 0, "severity": "Info"}

        swarm_module = types.ModuleType("swarm.orchestrator")
        swarm_module.run_swarm = fake_run
        swarm_package = types.ModuleType("swarm")
        swarm_package.orchestrator = swarm_module

        modules = {
            "report_gen": report,
            "swarm": swarm_package,
            "swarm.orchestrator": swarm_module,
        }
        with patch.object(pentx, "run_pentx"), patch.dict(sys.modules, modules):
            result = pentx.run_swarm_pipeline(
                "https://example.com", str(self.out),
                concurrency=8, context=context,
            )

        self.assertEqual(captured["concurrency"], 2)
        self.assertEqual(result["findings_total"], 0)
        self.assertEqual(report.run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
