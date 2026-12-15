#!/usr/bin/env python3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from risk_gate import GateStatus
from run_context import RunContext, ensure_context


class FakeGate:
    def __init__(self, status=GateStatus.ALLOW, profile=None):
        self.status = status
        self.profile = profile or SimpleNamespace(concurrency=2, rate_limit=5.0, timeout=20)
        self.calls = []
        self.required = []

    def evaluate(self, action, goal, findings=None, *, target=None, **kwargs):
        self.calls.append((action, goal, findings, target))
        return SimpleNamespace(
            status=self.status,
            allowed=self.status in (GateStatus.ALLOW, GateStatus.ALLOW_LOG),
            canonical_tier="High",
            level=6.5,
            authorization_source="auto",
            profile=self.profile,
        )

    def require(self, action, goal, findings=None, *, target=None, **kwargs):
        self.required.append((action, goal, findings, target))
        return SimpleNamespace(profile=self.profile)


class RunContextTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)

    def context(self, **kwargs):
        return RunContext.create(
            "https://example.com", self.out, gate=kwargs.pop("gate", None), **kwargs
        )

    def test_without_gate_phase_is_allowed_and_cached(self):
        context = self.context(phase=1)

        first = context.authorize_phase("SCAN", "Phase 1")
        second = context.authorize_phase("SCAN", "Phase 1")

        self.assertTrue(first.allowed)
        self.assertIs(first, second)

    def test_safe_mode_blocks_active_phase_without_gate(self):
        context = self.context(phase=3, safe_mode=True)

        auth = context.authorize_phase("VALIDATE", "Phase 3")

        self.assertFalse(auth.allowed)
        self.assertTrue(auth.skipped)
        self.assertFalse(auth.halted)

    def test_gate_is_called_once_across_phase_children(self):
        gate = FakeGate()
        parent = self.context(gate=gate)

        first = parent.for_phase(1).authorize_phase("SCAN", "Phase 1")
        second = parent.for_phase(1).authorize_phase("SCAN", "Phase 1")

        self.assertTrue(first.allowed)
        self.assertIs(first, second)
        self.assertEqual(len(gate.calls), 1)
        self.assertEqual(gate.calls[0][0], "SCAN")
        self.assertEqual(gate.calls[0][3], "https://example.com")

    def test_out_of_scope_phase_is_blocked_before_gate(self):
        # ADR-0002: scope is fail-closed and checked before any gate call.
        gate = FakeGate()
        context = self.context(gate=gate, phase=2, scope=["example.com"])

        auth = context.authorize_phase("SCAN", "Phase 2", target="third.test")

        self.assertFalse(auth.allowed)
        self.assertTrue(auth.halted)
        self.assertEqual(auth.reason, "scope_denied")
        self.assertEqual(gate.calls, [])

    def test_scope_is_enforced_for_hosts_and_exclusions(self):
        # ADR-0002: scope roots authorize, exclusions deny, and nothing else
        # is implicitly authorized.
        context = self.context(
            scope=["example.com"],
            excluded=["api.example.com"],
        )

        self.assertEqual(context.scope, ["example.com"])
        self.assertEqual(context.excluded, ["api.example.com"])
        self.assertTrue(context.allows_host("app.example.com"))
        self.assertFalse(context.allows_host("api.example.com"))
        self.assertFalse(context.allows_host("third.test"))

    def test_denied_gate_marks_phase_as_halted(self):
        context = self.context(gate=FakeGate(GateStatus.DENY), phase=3)

        auth = context.authorize_phase("VALIDATE", "Phase 3")

        self.assertFalse(auth.allowed)
        self.assertFalse(auth.skipped)
        self.assertTrue(auth.halted)
        self.assertEqual(auth.reason, "deny")

    def test_safe_blocked_gate_marks_phase_as_skipped(self):
        context = self.context(gate=FakeGate(GateStatus.SAFE_BLOCKED), phase=4)

        auth = context.authorize_phase("VALIDATE", "Phase 4")

        self.assertFalse(auth.allowed)
        self.assertTrue(auth.skipped)
        self.assertFalse(auth.halted)

    def test_require_action_is_cached(self):
        gate = FakeGate()
        context = self.context(gate=gate, phase=4)

        first = context.require_action("DATA_ACCESS")
        second = context.require_action("DATA_ACCESS")

        self.assertIs(first, second)
        self.assertEqual(len(gate.required), 1)
        self.assertEqual(gate.required[0][0], "DATA_ACCESS")

    def test_ensure_context_returns_existing_instance(self):
        context = self.context()
        self.assertIs(ensure_context(context, target="other.test"), context)

    def test_phase_vuln_exits_before_network_in_safe_mode(self):
        import phase_vuln

        context = self.context(phase=3, safe_mode=True)
        with patch.object(phase_vuln, "FindingsStore") as store:
            result = phase_vuln.run(
                "example.com", out_dir=self.out, context=context
            )

        self.assertIsNone(result)
        store.assert_not_called()

    def test_phase_exploit_exits_in_safe_mode(self):
        import phase_exploit

        context = self.context(phase=4, safe_mode=True)
        with patch.object(phase_exploit, "FindingsStore") as store:
            result = phase_exploit.run(
                "example.com", out_dir=self.out, context=context
            )

        self.assertIsNone(result)
        store.assert_not_called()


if __name__ == "__main__":
    unittest.main()
