#!/usr/bin/env python3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from action_executor import ActionExecutor
from action_journal import (
    ActionJournal,
    DECISION_EVENT,
    EXECUTED,
    SETTLEMENT_EVENT,
)
from action_registry import ActionRegistry
from execution_policy import AdaptiveDirective, ExecutionMode, ImpactClass
from pentx_common import _record_http_observation
from risk_gate import ExecutionProfile
from run_context import PhaseAuthorization


class FakeContext:
    def __init__(self, decision):
        self.decision = decision
        self.base_url = "https://example.com"
        self.goal = "RECON"

    def for_phase(self, phase):
        return self

    def authorize_phase(self, action, label=None, *, phase=None, **kwargs):
        return PhaseAuthorization(True, decision=self.decision)

    def set_directive(self, directive):
        self.directive = directive

    def runtime_directive(self):
        return getattr(self, "directive", None)

    def runtime_profile(self):
        directive = self.runtime_directive()
        if directive is None:
            return None
        if (directive.constraints or {}).get("apply_profile"):
            return directive.profile
        return None


class ActionExecutorAdaptationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.out = Path(self.tempdir.name)
        self.spec = ActionRegistry().get("vuln.assess")
        self.profile = ExecutionProfile(
            level=6.0,
            tier="Medium",
            concurrency=2,
            rate_limit=2.0,
            timeout=20,
            payload_depth="standard",
            validation_level="poc",
            reporting_level="detailed",
        )

    def _executor(self, retry_budget=1):
        directive = AdaptiveDirective(
            mode=ExecutionMode.EXECUTE_ADAPTIVE,
            profile=self.profile,
            impact_class=ImpactClass.DEGRADING,
            retry_budget=retry_budget,
            constraints={"apply_profile": True},
        )
        decision = SimpleNamespace(
            profile=self.profile,
            directive=directive,
            mode=ExecutionMode.EXECUTE_ADAPTIVE,
            impact_class=ImpactClass.DEGRADING,
            operator_notice="",
        )
        context = FakeContext(decision)
        return ActionExecutor(
            "https://example.com",
            self.out,
            "https://example.com",
            context,
        ), context

    def test_resistance_retries_once_with_reduced_profile(self):
        executor, context = self._executor(retry_budget=1)
        calls = []

        def phase(spec):
            calls.append(spec.action_id)
            status = 429 if len(calls) == 1 else 200
            _record_http_observation(
                method="GET",
                url="https://example.com",
                status=status,
                headers={},
                latency_ms=100,
            )

        executor._run_phase = phase
        result = executor.execute(self.spec)

        self.assertEqual(result.attempts, 2)
        self.assertEqual(result.status, "adapted")
        self.assertIsNotNone(result.resistance)
        self.assertEqual(result.directive["retry_budget"], 0)
        self.assertEqual(
            result.directive["profile"]["rate_limit"],
            1.0,
        )
        self.assertEqual(len(calls), 2)

    def test_retry_after_429_reports_observed_resistance_to_gate(self):
        captured = []

        class CaptureGate:
            def record_feedback(self, decision, feedback):
                captured.append(feedback)
                return {"applied": True, "detection_score": 0.5}

        executor, context = self._executor(retry_budget=1)
        executor.gate = CaptureGate()
        calls = []

        def phase(spec):
            calls.append(spec.action_id)
            _record_http_observation(
                method="GET",
                url="https://example.com",
                status=429 if len(calls) == 1 else 200,
                headers={},
                latency_ms=100,
            )

        executor._run_phase = phase
        result = executor.execute(self.spec)

        self.assertEqual(result.status, "adapted")
        self.assertEqual(result.detection["detection_score"], 0.5)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].status_code, 429)
        self.assertTrue(captured[0].success)

    def test_resistance_is_recorded_when_no_retry_budget_remains(self):
        executor, _ = self._executor(retry_budget=0)
        spec = ActionRegistry().get("report.generate")

        def phase(spec):
            _record_http_observation(
                method="GET",
                url="https://example.com",
                status=403,
                headers={"Server": "cloudflare"},
                latency_ms=100,
            )

        executor._run_phase = phase
        result = executor.execute(spec)

        self.assertEqual(result.attempts, 1)
        self.assertEqual(result.status, "resisted")
        self.assertTrue(result.resistance["waf_detected"])
        self.assertFalse(result.blocked)

    def test_executor_journals_decision_and_settlement(self):
        executor, _ = self._executor(retry_budget=0)
        journal = ActionJournal(
            self.out / "mission" / "actions.jsonl",
            mission_id="mission-journal-test",
        )
        executor.set_journal(journal)

        def phase(spec):
            _record_http_observation(
                method="GET",
                url="https://example.com",
                status=200,
                headers={},
                latency_ms=80,
            )

        executor._run_phase = phase
        result = executor.execute(self.spec)

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.to_dict()["outcome"], EXECUTED)
        events = journal.replay()
        self.assertEqual(
            [event["event_type"] for event in events],
            [DECISION_EVENT, SETTLEMENT_EVENT],
        )
        self.assertEqual(events[0]["status"], "pending")
        self.assertEqual(events[1]["decision_event_id"], events[0]["event_id"])
        self.assertEqual(events[1]["status"], EXECUTED)
        self.assertEqual(events[1]["details"]["result_status"], "completed")

    def test_executor_journals_denied_gate_decision(self):
        directive = AdaptiveDirective(
            mode=ExecutionMode.DENY,
            profile=self.profile,
            impact_class=ImpactClass.DEGRADING,
        )
        decision = SimpleNamespace(
            profile=self.profile,
            directive=directive,
            mode=ExecutionMode.DENY,
            impact_class=ImpactClass.DEGRADING,
            operator_notice="",
            status=SimpleNamespace(value="deny"),
            canonical_tier="High",
        )
        context = FakeContext(decision)
        context.authorize_phase = lambda *args, **kwargs: PhaseAuthorization(
            False,
            decision=decision,
            reason="denied by test",
        )
        executor = ActionExecutor(
            "https://example.com",
            self.out,
            "https://example.com",
            context,
        )
        journal = ActionJournal(
            self.out / "mission" / "actions.jsonl",
            mission_id="mission-journal-denied",
        )
        executor.set_journal(journal)

        result = executor.execute(self.spec)

        self.assertTrue(result.blocked)
        self.assertEqual(result.to_dict()["outcome"], "Denied")
        events = journal.replay()
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["decision"], "deny")
        self.assertEqual(events[0]["status"], "denied")
        self.assertEqual(events[1]["status"], "Denied")

    def test_normal_response_is_completed_without_resistance(self):
        executor, _ = self._executor(retry_budget=1)

        def phase(spec):
            _record_http_observation(
                method="GET",
                url="https://example.com",
                status=200,
                headers={},
                latency_ms=80,
            )

        executor._run_phase = phase
        result = executor.execute(self.spec)

        self.assertEqual(result.attempts, 1)
        self.assertEqual(result.status, "completed")
        self.assertIsNone(result.resistance)


if __name__ == "__main__":
    unittest.main()
