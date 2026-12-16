#!/usr/bin/env python3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import pentx
from risk_gate import GateStatus


class PentxGateCliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)

    def make_args(self, **overrides):
        values = {
            "override": [],
            "override_reason": None,
            "override_expires": None,
            "operator_expires": None,
            "operator_id": "operator",
            "operator_cap": "Critical",
            "operator_floor": "Medium",
            "autonomous": False,
            "operator_scope": [],
            "quick_approval": False,
            "gate_log": None,
            "gate_policy": None,
            "safe_mode": False,
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_default_gate_grant_and_audit_path(self):
        gate = pentx.build_gate(self.make_args(), self.out)

        self.assertAlmostEqual(gate.grant.cap, 9.4, places=4)
        self.assertAlmostEqual(gate.grant.floor, 3.0, places=4)
        self.assertEqual(gate.audit.path, self.out / "gate-audit.jsonl")
        self.assertFalse(gate.safe_mode)

    def test_override_requires_reason(self):
        with self.assertRaises(ValueError):
            pentx.build_gate(self.make_args(override=["DOS"]), self.out)

    def test_override_cannot_authorize_hard_deny_action(self):
        # ADR-0004: --override is accepted for legacy compatibility but cannot
        # authorize a hard-deny class.
        gate = pentx.build_gate(
            self.make_args(
                override=["DOS"],
                override_reason="isolated lab",
                override_expires="30m",
            ),
            self.out,
        )
        decision = gate.evaluate("DOS", "IMPACT", target="example.com")

        self.assertEqual(decision.status, GateStatus.DENY)
        self.assertEqual(decision.authorization_source, "hard_deny")
        self.assertIsNone(decision.override)
        self.assertFalse(decision.allowed)

    def test_safe_mode_requests_a_human_instead_of_blocking(self):
        gate = pentx.build_gate(self.make_args(safe_mode=True), self.out)
        decision = gate.evaluate("EXPLOIT_SQLI", "DATA_READ", target="example.com")

        self.assertEqual(decision.status, GateStatus.APPROVAL_REQUIRED)
        self.assertTrue(decision.approval_id)
        self.assertTrue(gate.safe_mode)

        approved = gate.approve_plan("example.com", "DATA_READ", source="test")
        self.assertEqual(approved["status"], "approved")
        allowed = gate.evaluate("EXPLOIT_SQLI", "DATA_READ", target="example.com")
        self.assertTrue(allowed.allowed)

    def test_invalid_operator_expiry_is_rejected(self):
        with self.assertRaises(ValueError):
            pentx.build_gate(self.make_args(operator_expires="not-a-date"), self.out)


if __name__ == "__main__":
    unittest.main()
