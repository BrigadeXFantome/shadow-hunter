#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from risk_budget import (
    BudgetEstimate,
    BudgetIntegrityError,
    BudgetLimits,
    RiskBudget,
)
from risk_engine import RiskManager
from risk_gate import (
    ExecutionFeedback,
    GateAudit,
    GateStatus,
    OperatorGrant,
    RiskGate,
)


def finding(cvss=0.0, host="example.com", status="Confirmed", category="sqli", name="SQLi"):
    return {
        "key": f"{host}:443:{category}:{name}",
        "host": host,
        "port": 443,
        "category": category,
        "name": name,
        "severity": "High",
        "status": status,
        "evidence": {},
        "cvss": cvss,
    }


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


class RiskBudgetGateIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.clock = Clock()
        self.manager = RiskManager()

    def mandate(self, **budget_overrides):
        budget = {
            "requests": 100,
            "concurrency": 2,
            "detection_score_max": 1.0,
        }
        budget.update(budget_overrides)
        return fixture_mandate(budget=budget)

    def make_gate(self, mandate=None, **kwargs):
        values = {
            "manager": self.manager,
            "operator_grant": OperatorGrant(),
            "audit": GateAudit(self.root / "gate-audit.jsonl"),
            "approval_ledger_path": str(self.root / "mission" / "approvals.jsonl"),
            "mandate": mandate or self.mandate(),
            "mandate_key": FIXTURE_KEY,
            "clock": self.clock,
            "quick_approval_prompt": lambda request: True,
        }
        values.update(kwargs)
        return RiskGate(**values)

    def custom_budget(self, **limits):
        values = {
            "requests": 10,
            "concurrency": 2,
            "detection_score_max": 1.0,
            "destructive_potential": 1.0,
        }
        values.update(limits)
        return RiskBudget(
            mission_id="msn_test_fixture",
            branch_id="main",
            limits=BudgetLimits(**values),
            path=self.root / "custom-budget.jsonl",
            policy_version="0.1.0",
            clock=self.clock,
            mandate_id="mnd_test_fixture",
        )

    def test_action_estimate_is_consumed_and_persisted_across_gates(self):
        mandate = self.mandate(requests=5, concurrency=1)
        gate = self.make_gate(mandate=mandate)

        allowed = gate.evaluate("SCAN", "RECON", target="example.com")
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.status, GateStatus.ALLOW)
        status = gate.budget_status()
        self.assertEqual(status["state"], "ok")
        self.assertEqual(status["requests_limit"], 5)
        self.assertEqual(status["requests_used"], 5)
        self.assertEqual(status["requests_remaining"], 0)
        self.assertTrue((self.root / "risk-budget.jsonl").exists())

        second = self.make_gate(mandate=mandate)
        denied = second.evaluate("SCAN", "RECON", target="example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.status, GateStatus.DENY)
        self.assertEqual(denied.authorization_source, "budget_exceeded")
        self.assertEqual(denied.reason_code, "budget_exceeded")
        self.assertIn("request budget exceeded", " ".join(denied.reasons))
        self.assertEqual(denied.budget["requests_used"], 5)
        self.assertEqual(denied.budget["requests_remaining"], 0)
        self.assertEqual(second.budget_status()["requests_used"], 5)

    def test_explicit_budget_inputs_override_action_defaults(self):
        gate = self.make_gate(
            mandate=self.mandate(requests=10, concurrency=2)
        )

        first = gate.evaluate(
            "SCAN",
            "RECON",
            target="example.com",
            budget_reservation={
                "requests": 2,
                "concurrency": 2,
                "destructive_potential": 0.0,
            },
        )
        self.assertTrue(first.allowed)
        self.assertEqual(gate.budget_status()["requests_used"], 2)

        second = gate.evaluate(
            "SCAN",
            "RECON",
            target="example.com",
            budget_reservation=BudgetEstimate(requests=1),
            requests=3,
        )
        self.assertTrue(second.allowed)
        self.assertEqual(gate.budget_status()["requests_used"], 5)

        invalid = gate.evaluate(
            "SCAN",
            "RECON",
            target="example.com",
            requests=-1,
        )
        self.assertFalse(invalid.allowed)
        self.assertEqual(invalid.reason_code, "budget_exceeded")
        self.assertIn("invalid budget reservation", " ".join(invalid.reasons))
        self.assertEqual(gate.budget_status()["requests_used"], 5)

        too_many = gate.evaluate(
            "SCAN",
            "RECON",
            target="example.com",
            budget_reservation={"concurrency": 3},
        )
        self.assertFalse(too_many.allowed)
        self.assertEqual(too_many.reason_code, "budget_exceeded")
        self.assertIn("concurrency", " ".join(too_many.reasons))
        self.assertEqual(gate.budget_status()["requests_used"], 5)

    def test_plan_approval_never_consumes_budget(self):
        gate = self.make_gate(
            mandate=self.mandate(requests=1, concurrency=1)
        )
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        self.assertEqual(gate.budget_status()["requests_used"], 1)

        plan = gate.request_plan_approval(
            "example.com", "RECON", interactive=False
        )
        self.assertEqual(plan.status, GateStatus.APPROVAL_REQUIRED)
        self.assertEqual(gate.budget_status()["requests_used"], 1)

        interactive = gate.request_plan_approval(
            "example.com", "RECON", interactive=True
        )
        self.assertTrue(interactive.allowed)
        self.assertEqual(
            interactive.authorization_source,
            "human",
        )
        self.assertEqual(gate.budget_status()["requests_used"], 1)

    def test_cache_hit_consumes_budget_and_exhausted_budget_bypasses_cache(self):
        gate = self.make_gate(
            mandate=self.mandate(requests=2, concurrency=1),
            cache_ttl_seconds=30,
        )
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        second = gate.evaluate("PASSIVE", "RECON", target="example.com")
        third = gate.evaluate("PASSIVE", "RECON", target="example.com")

        self.assertTrue(first.allowed)
        self.assertFalse(first.cache_hit)
        self.assertTrue(second.allowed)
        self.assertTrue(second.cache_hit)
        self.assertEqual(second.budget["requests_used"], 2)
        self.assertEqual(second.budget["requests_remaining"], 0)
        self.assertFalse(third.allowed)
        self.assertFalse(third.cache_hit)
        self.assertEqual(third.reason_code, "budget_exceeded")
        self.assertEqual(gate.budget_status()["requests_used"], 2)

    def test_high_risk_auto_allow_consumes_default_action_estimate(self):
        gate = self.make_gate(
            mandate=self.mandate(requests=5, concurrency=1)
        )
        allowed = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            [finding(8.2)],
            target="example.com",
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.status, GateStatus.ALLOW_LOG)
        status = gate.budget_status()
        self.assertEqual(status["requests_used"], 5)
        self.assertEqual(status["requests_remaining"], 0)
        self.assertAlmostEqual(status["destructive_settled"], 0.1)

        denied = gate.evaluate(
            "EXPLOIT_SQLI",
            "DATA_READ",
            [finding(8.2)],
            target="example.com",
        )
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "budget_exceeded")

    def test_destructive_limit_denies_action_and_preserves_usage(self):
        budget = self.custom_budget(
            requests=10,
            concurrency=2,
            destructive_potential=0.15,
        )
        gate = self.make_gate(risk_budget=budget)
        finding_row = finding(6.1, category="xss", name="XSS")

        first = gate.evaluate(
            "EXPLOIT_XSS",
            "DATA_READ",
            [finding_row],
            target="example.com",
        )
        self.assertTrue(first.allowed)
        status = gate.budget_status()
        self.assertEqual(status["requests_used"], 3)
        self.assertAlmostEqual(status["destructive_settled"], 0.1)

        second = gate.evaluate(
            "EXPLOIT_XSS",
            "DATA_READ",
            [finding_row],
            target="example.com",
        )
        self.assertFalse(second.allowed)
        self.assertEqual(second.reason_code, "budget_exceeded")
        self.assertIn("destructive potential", " ".join(second.reasons))
        after = gate.budget_status()
        self.assertEqual(after["requests_used"], 3)
        self.assertAlmostEqual(after["destructive_settled"], 0.1)

    def test_preapproved_human_path_consumes_budget(self):
        gate = self.make_gate(
            mandate=self.mandate(requests=3, concurrency=1),
            safe_mode=True,
        )
        gate.approve_action(
            "PROBE", "example.com", goal="RECON", source="test"
        )
        allowed = gate.evaluate(
            "PROBE", "RECON", target="example.com", interactive=False
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.authorization_source, "human")
        self.assertTrue(allowed.human_authority)
        self.assertEqual(gate.budget_status()["requests_used"], 3)

        denied = gate.evaluate(
            "PROBE", "RECON", target="example.com", interactive=False
        )
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "budget_exceeded")

    def test_interactive_human_path_consumes_budget(self):
        gate = self.make_gate(
            mandate=self.mandate(requests=3, concurrency=1),
            safe_mode=True,
        )
        allowed = gate.evaluate(
            "PROBE", "RECON", target="example.com", interactive=True
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.authorization_source, "human")
        self.assertEqual(gate.budget_status()["requests_used"], 3)

        denied = gate.evaluate(
            "PROBE", "RECON", target="example.com", interactive=True
        )
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "budget_exceeded")

    def test_feedback_persists_detection_score_and_blocks_over_ceiling(self):
        budget = self.custom_budget(
            requests=10,
            concurrency=2,
            detection_score_max=0.5,
        )
        gate = self.make_gate(risk_budget=budget)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)

        result = gate.record_feedback(
            first,
            ExecutionFeedback(
                success=False,
                status_code=403,
                waf_detected=True,
            ),
        )
        self.assertTrue(result["applied"])
        self.assertEqual(result["integrity_error"], "")
        self.assertGreaterEqual(result["detection_score"], 0.8)
        self.assertGreaterEqual(budget.status()["detection_score"], 0.8)
        self.assertEqual(gate.budget_status()["requests_used"], 1)

        denied = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "budget_exceeded")
        self.assertIn("detection score", " ".join(denied.reasons))
        self.assertEqual(gate.budget_status()["requests_used"], 1)

    def test_corrupt_ledger_denies_and_reset_raises(self):
        gate = self.make_gate(
            mandate=self.mandate(requests=10, concurrency=1)
        )
        allowed = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(allowed.allowed)
        path = self.root / "risk-budget.jsonl"
        rows = [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        rows[0]["details"]["limits"]["requests"] = 99
        path.write_text(
            "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n",
            encoding="utf-8",
        )

        denied = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.status, GateStatus.DENY)
        self.assertEqual(denied.authorization_source, "integrity_error")
        self.assertEqual(denied.approval_status, "integrity_error")
        self.assertEqual(denied.reason_code, "integrity_error")
        self.assertIn("Integrity-Error", " ".join(denied.reasons))
        self.assertEqual(denied.budget["state"], "integrity_error")
        self.assertEqual(gate.budget_status()["state"], "integrity_error")
        with self.assertRaises(BudgetIntegrityError):
            gate.reset_budget()

    def test_feedback_marks_integrity_error_after_corruption(self):
        gate = self.make_gate(
            mandate=self.mandate(requests=10, concurrency=1)
        )
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        path = self.root / "risk-budget.jsonl"
        rows = [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        rows[0]["details"]["limits"]["requests"] = 99
        path.write_text(
            "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n",
            encoding="utf-8",
        )

        result = gate.record_feedback(
            first, ExecutionFeedback(success=True, status_code=200)
        )
        self.assertIn("Integrity-Error", result["integrity_error"])
        denied = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "integrity_error")

    def test_reset_budget_reopens_durable_allowance(self):
        gate = self.make_gate(
            mandate=self.mandate(requests=1, concurrency=1)
        )
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)
        self.assertFalse(
            gate.evaluate("PASSIVE", "RECON", target="example.com").allowed
        )

        gate.reset_budget()
        self.assertEqual(gate.budget_status()["requests_used"], 0)
        after_reset = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(after_reset.allowed)
        self.assertEqual(gate.budget_status()["requests_used"], 1)


class RiskManagerBudgetEstimateTests(unittest.TestCase):
    def setUp(self):
        self.manager = RiskManager()

    def test_estimate_budget_normalizes_action_and_goal(self):
        scan = self.manager.estimate_budget("SCAN", "RECON")
        self.assertEqual(scan.requests, 5)
        self.assertEqual(scan.concurrency, 1)
        self.assertEqual(scan.destructive_potential, 0.0)

        xss = self.manager.estimate_action_budget("EXPLOIT_XSS", "DATA_READ")
        self.assertEqual(xss.requests, 3)
        self.assertAlmostEqual(xss.destructive_potential, 0.1)

        with self.assertRaises(ValueError):
            self.manager.estimate_budget("NOT_AN_ACTION", "RECON")
        with self.assertRaises(ValueError):
            self.manager.estimate_budget("SCAN", "NOT_A_GOAL")

    def test_estimate_budget_for_verdict(self):
        verdict = self.manager.assess("CRED_BRUTE", "FOOTHOLD")
        estimate = self.manager.estimate_budget_for_verdict(verdict)
        self.assertEqual(estimate.requests, 20)
        self.assertAlmostEqual(estimate.destructive_potential, 0.1)


if __name__ == "__main__":
    unittest.main()
