#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import (
    FIXTURE_KEY,
    fixture_mandate,
    write_fixture_key,
    write_fixture_mandate,
)
from action_executor import ActionResult
from action_registry import ActionRegistry
from mission import MissionController
from planner import Planner
from risk_engine import RiskManager
from risk_gate import GateAudit, GateStatus, OperatorGrant, RiskGate
from test_mission import FakeExecutor, critical_findings


AUTONOMY = {
    "mode": "auto_pilot",
    "auto_approval": {
        "scope_extension_within_root": True,
        "tier_escalation_within_max": True,
        "budget_adjustment_within_20_percent": True,
    },
}


class DiscoveredHostExecutor(FakeExecutor):
    def __init__(self, host="api.example.com", **kwargs):
        super().__init__(**kwargs)
        self.discovered_host = host

    def execute(self, spec):
        if spec.action_id != "vuln.assess":
            return super().execute(spec)
        self.calls.append(spec.action_id)
        self.rows = critical_findings(self.discovered_host)
        return ActionResult(
            action_id=spec.action_id,
            status="completed",
            findings_before=0,
            findings_after=len(self.rows),
            new_findings=1,
        )


class MandateGateIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.manager = RiskManager()
        self.key_path = write_fixture_key(self.root / "mandate.key")
        self.mandate_path = self.root / "mandate.json"

    def audit_records(self, path):
        if not path.exists():
            return []
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def make_gate(self, **overrides):
        values = {
            "manager": self.manager,
            "operator_grant": OperatorGrant(),
            "audit": GateAudit(self.root / "gate-audit.jsonl"),
            "approval_ledger_path": str(self.root / "mission" / "approvals.jsonl"),
        }
        values.update(overrides)
        return RiskGate(**values)

    def controller(self, gate, executor=None, **overrides):
        values = {
            "target": "https://example.com",
            "out_dir": self.root / "out",
            "goal": "RECON",
            "gate": gate,
            "planner": Planner(ActionRegistry()),
            "executor": executor or FakeExecutor(),
            "interactive": False,
            "max_iterations": 8,
            "approve_plan": True,
        }
        values.update(overrides)
        controller = MissionController(**values)
        if getattr(controller.executor, "out_dir", None) is None:
            controller.executor.out_dir = controller.out_dir
        return controller

    def test_gate_absent_is_explicit_and_audited(self):
        gate = self.make_gate(gate_absent=True)
        self.assertTrue(gate.gate_absent)
        self.assertEqual(gate.mandate_status, "absent")
        self.assertIsNone(gate.validate_mandate())

        decision = gate.evaluate("SCAN", "RECON", target="example.com", interactive=False)
        self.assertEqual(decision.status, GateStatus.ALLOW)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.mandate_status, "absent")
        self.assertIn("GateAbsent", decision.labels)
        records = [
            r for r in self.audit_records(gate.audit.path) if "labels" in r
        ]
        record = records[-1]
        self.assertEqual(record["mandate_status"], "absent")
        self.assertIn("GateAbsent", record["labels"])

    def test_legacy_mandate_bypass_kwargs_are_ignored(self):
        missing = self.root / "missing-mandate.json"
        gate = self.make_gate(
            mandate_path=missing,
            mandate_key_path=self.key_path,
            mandate_required=False,
            policy_hash="sha256:" + "0" * 64,
        )
        self.assertEqual(gate.mandate_status, "awaiting_mandate")
        with self.assertRaisesRegex(ValueError, "awaiting_mandate"):
            gate.validate_mandate()
        decision = gate.evaluate("SCAN", "RECON", target="example.com", interactive=False)
        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.mandate_status, "awaiting_mandate")
        self.assertIn("pentx mandate create --interactive", decision.operator_notice)

    def test_set_mandate_clears_gate_absent_mode(self):
        gate = self.make_gate(gate_absent=True, mandate_key=FIXTURE_KEY)
        verified = gate.set_mandate(fixture_mandate(), key_path=None)
        self.assertFalse(gate.gate_absent)
        self.assertEqual(gate.mandate_status, "active")
        self.assertIsNotNone(verified)
        self.assertEqual(verified.mandate_id, "mnd_test_fixture")

    def test_mission_gate_absent_completes_with_absent_state(self):
        gate = self.make_gate(gate_absent=True)
        controller = self.controller(gate)
        state = controller.run()
        self.assertEqual(state.status, "done")
        self.assertEqual(state.mandate_status, "absent")
        self.assertEqual(state.mandate_id, "")
        execution = json.loads(controller.execution_path.read_text())
        self.assertEqual(execution["mandate_status"], "absent")

    def test_mission_missing_mandate_stops_with_actionable_message(self):
        missing = self.root / "absent-mandate.json"
        gate = self.make_gate(
            mandate_path=missing,
            mandate_key_path=self.key_path,
        )
        executor = FakeExecutor()
        state = self.controller(gate, executor=executor).run()
        self.assertEqual(state.status, "awaiting_mandate")
        self.assertEqual(state.mandate_status, "awaiting_mandate")
        self.assertIn("pentx mandate create --interactive", state.stop_reason)
        self.assertEqual(executor.calls, [])

    def test_mission_co_pilot_proposes_discovered_scope_extension(self):
        write_fixture_mandate(
            self.mandate_path,
            autonomy={"mode": "co_pilot", "auto_approval": {}},
        )
        gate = self.make_gate(
            mandate_path=self.mandate_path,
            mandate_key_path=self.key_path,
        )
        state = self.controller(gate, executor=DiscoveredHostExecutor()).run()
        self.assertEqual(state.status, "done")
        store = json.loads(
            (self.root / "mandate.amendments.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(store), 1)
        self.assertEqual(store[0]["status"], "proposed")
        self.assertEqual(store[0]["target"], "api.example.com")
        self.assertNotIn(
            "api.example.com",
            [item["value"] for item in gate.mandate.scope_roots],
        )
        notice = [n for n in state.operator_notices if n["action_id"] == "mandate.amend"][0]
        self.assertIn("proposed", notice["notice"])
        self.assertIn("pentx mandate approve", notice["notice"])

    def test_mission_auto_pilot_applies_within_root_extension(self):
        write_fixture_mandate(self.mandate_path, autonomy=AUTONOMY)
        gate = self.make_gate(
            mandate_path=self.mandate_path,
            mandate_key_path=self.key_path,
        )
        original_nonce = gate.mandate.nonce
        state = self.controller(gate, executor=DiscoveredHostExecutor()).run()
        self.assertEqual(state.status, "done")
        self.assertIn(
            "api.example.com",
            [item["value"] for item in gate.mandate.scope_roots],
        )
        self.assertNotEqual(gate.mandate.nonce, original_nonce)
        self.assertEqual(state.mandate_nonce, gate.mandate.nonce)
        store = json.loads(
            (self.root / "mandate.amendments.json").read_text(encoding="utf-8")
        )
        self.assertEqual([item["status"] for item in store], ["applied"])
        notice = [n for n in state.operator_notices if n["action_id"] == "mandate.amend"][0]
        self.assertIn("auto-applied", notice["notice"])

    def test_mission_auto_pilot_does_not_auto_apply_outside_root(self):
        write_fixture_mandate(self.mandate_path, autonomy=AUTONOMY)
        gate = self.make_gate(
            mandate_path=self.mandate_path,
            mandate_key_path=self.key_path,
        )
        original_nonce = gate.mandate.nonce
        state = self.controller(
            gate,
            executor=DiscoveredHostExecutor(host="outside.test"),
        ).run()
        self.assertEqual(state.status, "done")
        self.assertEqual(gate.mandate.nonce, original_nonce)
        self.assertNotIn(
            "outside.test",
            [item["value"] for item in gate.mandate.scope_roots],
        )
        store = json.loads(
            (self.root / "mandate.amendments.json").read_text(encoding="utf-8")
        )
        self.assertEqual([item["status"] for item in store], ["proposed"])

    def test_mission_amendment_store_failure_is_recorded_as_notice(self):
        write_fixture_mandate(self.mandate_path, autonomy=AUTONOMY)
        (self.root / "mandate.amendments.json").write_text("{bad", encoding="utf-8")
        gate = self.make_gate(
            mandate_path=self.mandate_path,
            mandate_key_path=self.key_path,
        )
        state = self.controller(gate, executor=DiscoveredHostExecutor()).run()
        self.assertEqual(state.status, "done")
        notices = [n for n in state.operator_notices if n["action_id"] == "mandate.amend"]
        self.assertTrue(notices)
        self.assertIn("failed", notices[0]["notice"])


if __name__ == "__main__":
    unittest.main()
