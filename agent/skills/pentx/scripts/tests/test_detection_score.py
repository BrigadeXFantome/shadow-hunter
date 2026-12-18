#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from detection_score import (
    DEFAULT_WEIGHTS,
    DETECTION_POLICY_VERSION,
    DETECTION_SCHEMA_VERSION,
    DetectionConfigError,
    DetectionPolicy,
    DetectionScore,
    DetectionScoreError,
    DetectionSignal,
    DetectionSignalError,
    is_connection_reset_error,
)
from execution_policy import ResistanceSignal
from risk_budget import BudgetLimits, RiskBudget
from risk_gate import (
    ExecutionFeedback,
    GateAudit,
    OperatorGrant,
    RiskGate,
    compute_policy_hash,
    load_gate_policy,
)


class DetectionPolicyTests(unittest.TestCase):
    def test_default_policy_is_versioned_and_normalized(self):
        policy = DetectionPolicy()
        self.assertEqual(policy.version, DETECTION_POLICY_VERSION)
        self.assertEqual(set(policy.weights), set(DEFAULT_WEIGHTS))
        self.assertTrue(all(0.0 <= value <= 1.0 for value in policy.weights.values()))
        payload = policy.to_dict()
        self.assertEqual(payload["version"], "1.0")
        self.assertEqual(payload["latency_threshold_ms"], 5000.0)
        self.assertEqual(payload["stability_successes"], 5)
        self.assertEqual(DetectionPolicy.from_mapping(payload), policy)
        self.assertIs(DetectionPolicy.from_mapping(policy), policy)
        self.assertEqual(DetectionPolicy.from_mapping(None), policy)

    def test_policy_rejects_malformed_weights_and_parameters(self):
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy.from_mapping([])
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy.from_mapping({"unknown": 1})
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(version="")
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(version=123)
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(weights={"rate_limit_429": 1.0})
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(weights={**DEFAULT_WEIGHTS, "extra": 0.1})
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(weights={key: 0.0 for key in DEFAULT_WEIGHTS})
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(weights={**DEFAULT_WEIGHTS, "waf_challenge": 1.5})
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(latency_threshold_ms=0)
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(decay_per_success=-0.1)
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(stability_successes=0)
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(stability_successes=True)
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(recovery_score_threshold=1.5)
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy(latency_threshold_ms=True)
        with self.assertRaises(DetectionConfigError):
            DetectionPolicy.from_mapping({"weights": "invalid"})

    def test_custom_policy_version_and_weights_change_score(self):
        weights = dict(DEFAULT_WEIGHTS)
        weights["rate_limit_429"] = 0.9
        policy = DetectionPolicy(version="2026.1", weights=weights)
        tracker = DetectionScore(policy)
        update = tracker.observe(DetectionSignal(status_code=429))
        self.assertAlmostEqual(update.score, 0.9)
        self.assertEqual(update.policy_version, "2026.1")
        status = tracker.status()
        self.assertEqual(status["policy_version"], "2026.1")
        self.assertEqual(status["weights"]["rate_limit_429"], 0.9)


class DetectionSignalTests(unittest.TestCase):
    def test_signal_detects_status_waf_latency_and_reset(self):
        policy = DetectionPolicy()
        cases = [
            (DetectionSignal(status_code=429), ("rate_limit_429",), 0.5),
            (DetectionSignal(status_code=403), ("forbidden_403",), 0.3),
            (DetectionSignal(status_code=503), ("unavailable_503",), 0.45),
            (DetectionSignal(waf_challenge=True), ("waf_challenge",), 0.5),
            (DetectionSignal(latency_ms=5000), ("latency_shift",), 0.25),
            (DetectionSignal(connection_reset=True), ("connection_reset",), 0.2),
            (
                DetectionSignal(error="ConnectionResetError: reset by peer"),
                ("connection_reset",),
                0.2,
            ),
        ]
        for signal, expected, weight in cases:
            with self.subTest(expected=expected):
                self.assertEqual(signal.active_signals(policy), expected)
                tracker = DetectionScore(policy)
                update = tracker.observe(signal)
                self.assertTrue(update.resistance)
                self.assertTrue(update.increased)
                self.assertAlmostEqual(update.score, weight)

        below = DetectionSignal(latency_ms=4999.9, status_code=200, success=True)
        self.assertEqual(below.active_signals(policy), ())
        self.assertFalse(DetectionScore(policy).observe(below).resistance)

    def test_combined_signals_clip_to_one_and_reset_helpers(self):
        policy = DetectionPolicy()
        signal = DetectionSignal(
            status_code=429,
            waf_challenge=True,
            latency_ms=6000,
            connection_reset=True,
        )
        self.assertEqual(
            signal.active_signals(policy),
            (
                "rate_limit_429",
                "waf_challenge",
                "latency_shift",
                "connection_reset",
            ),
        )
        update = DetectionScore(policy).observe(signal)
        self.assertEqual(update.score, 1.0)
        self.assertTrue(is_connection_reset_error("ECONNRESET while reading"))
        self.assertFalse(is_connection_reset_error("timeout"))
        self.assertFalse(is_connection_reset_error(None))
        self.assertTrue(signal.to_dict()["connection_reset"])

    def test_signal_validation_is_strict(self):
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(success="yes")
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(waf_challenge=1)
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(connection_reset=1)
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(status_code=99)
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(status_code=600)
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(status_code="429")
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(latency_ms=-1)
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(latency_ms=float("nan"))
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(latency_ms="5000")
        with self.assertRaises(DetectionSignalError):
            DetectionSignal(error=123)
        self.assertEqual(
            DetectionSignal(status_code=0).active_signals(DetectionPolicy()), ()
        )


class DetectionScoreTests(unittest.TestCase):
    def test_burst_429_accumulates_and_blocks_recovery(self):
        tracker = DetectionScore()
        first = tracker.observe(DetectionSignal(status_code=429))
        second = tracker.observe(DetectionSignal(status_code=429))
        self.assertAlmostEqual(first.score, 0.5)
        self.assertEqual(second.score, 1.0)
        self.assertEqual(second.signals, ("rate_limit_429",))
        self.assertEqual(second.stable_successes, 0)
        self.assertFalse(second.stable)
        self.assertFalse(second.can_increase_rate)
        self.assertTrue(second.to_dict()["resistance"])

    def test_rate_403_plus_waf_reaches_high_score(self):
        update = DetectionScore().observe(
            DetectionSignal(status_code=403, waf_challenge=True)
        )
        self.assertAlmostEqual(update.score, 0.8)
        self.assertEqual(update.signals, ("forbidden_403", "waf_challenge"))

    def test_return_to_normal_is_progressive_only_after_stability(self):
        tracker = DetectionScore()
        tracker.observe(DetectionSignal(status_code=403, waf_challenge=True))
        for _ in range(5):
            update = tracker.observe(DetectionSignal(success=True, status_code=200))
        self.assertAlmostEqual(update.score, 0.55)
        self.assertFalse(update.stable)
        self.assertFalse(update.can_increase_rate)

        recovered = None
        for _ in range(10):
            recovered = tracker.observe(
                DetectionSignal(success=True, status_code=200)
            )
            if recovered.can_increase_rate:
                break
        self.assertIsNotNone(recovered)
        self.assertTrue(recovered.stable)
        self.assertTrue(recovered.can_increase_rate)
        self.assertLessEqual(recovered.score, 0.2)
        self.assertEqual(recovered.stable_successes, 12)
        tracker.acknowledge_increase()
        self.assertEqual(tracker.stable_successes, 0)
        self.assertFalse(
            tracker.observe(DetectionSignal(success=True)).can_increase_rate
        )

    def test_failure_without_resistance_preserves_score_and_resets_streak(self):
        tracker = DetectionScore(score=0.5, stable_successes=3)
        update = tracker.observe(
            DetectionSignal(success=False, error="generic failure")
        )
        self.assertEqual(update.score, 0.5)
        self.assertEqual(update.stable_successes, 0)
        self.assertFalse(update.decayed)
        self.assertFalse(update.stable)

    def test_score_reset_status_and_mapping_input(self):
        tracker = DetectionScore(score=0.4, stable_successes=2)
        status = tracker.status()
        self.assertEqual(status["schema_version"], DETECTION_SCHEMA_VERSION)
        self.assertEqual(status["score"], 0.4)
        self.assertEqual(status["stable_successes"], 2)
        update = tracker.observe({"status_code": 429, "success": False})
        self.assertAlmostEqual(update.score, 0.9)
        tracker.reset(score=0.1)
        self.assertEqual(tracker.score, 0.1)
        self.assertEqual(tracker.stable_successes, 0)
        graph = update.to_graph_signal(
            action="PROBE",
            target="https://example.com",
            branch_id="b1",
            epoch=4,
            mission_id="m1",
        )
        self.assertEqual(graph["type"], "budget_signal")
        self.assertEqual(graph["payload"]["policy_version"], "1.0")
        self.assertEqual(graph["payload"]["signals"], ["rate_limit_429"])
        self.assertEqual(graph["payload"]["epoch"], 4)

    def test_score_validation_and_bad_mapping(self):
        for value in (True, -0.1, 1.1, float("nan"), "0.5"):
            with self.subTest(value=value):
                with self.assertRaises(DetectionScoreError):
                    DetectionScore(score=value)
        with self.assertRaises(DetectionScoreError):
            DetectionScore(stable_successes=-1)
        with self.assertRaises(DetectionScoreError):
            DetectionScore(stable_successes=True)
        with self.assertRaises(DetectionSignalError):
            DetectionScore().observe("not-a-signal")
        with self.assertRaises(DetectionSignalError):
            DetectionScore().observe({"unknown": True})

    def test_execution_policy_resistance_signal_detects_reset_rows(self):
        signal = ResistanceSignal.from_http_observations(
            [
                {
                    "status": 0,
                    "headers": {},
                    "latency_ms": 25.0,
                    "error": "ConnectionResetError: reset by peer",
                }
            ]
        )
        self.assertTrue(signal.connection_reset)
        self.assertTrue(signal.detected)
        self.assertTrue(signal.requires_reduction)
        self.assertIn("connection reset observed", signal.notes)
        self.assertTrue(signal.to_dict()["connection_reset"])

        generic = ResistanceSignal.from_http_observations(
            [{"status": 0, "headers": {}, "error": "timed out"}]
        )
        self.assertFalse(generic.connection_reset)
        self.assertEqual(generic.error, "transport error during request")
        self.assertTrue(generic.requires_reduction)
        explicit = ResistanceSignal.from_http_observations([], error="ECONNRESET")
        self.assertTrue(explicit.connection_reset)


class DetectionGateIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)

    def custom_budget(self, **limits):
        values = {
            "requests": 20,
            "concurrency": 2,
            "detection_score_max": 0.5,
            "destructive_potential": 1.0,
        }
        values.update(limits)
        return RiskBudget(
            mission_id="msn_test_fixture",
            branch_id="main",
            limits=BudgetLimits(**values),
            path=self.root / "risk-budget.jsonl",
            policy_version="0.1.0",
            mandate_id="mnd_test_fixture",
        )

    def make_gate(self, budget=None, policy=None):
        mandate = fixture_mandate()
        return RiskGate(
            gate_policy=policy,
            operator_grant=OperatorGrant(),
            audit=GateAudit(self.root / "gate-audit.jsonl"),
            approval_ledger_path=str(self.root / "approvals.jsonl"),
            mandate=mandate,
            mandate_key=FIXTURE_KEY,
            quick_approval_prompt=lambda request: True,
            risk_budget=budget,
        )

    def test_gate_policy_loads_and_validates_detection_policy(self):
        policy = load_gate_policy()
        self.assertEqual(policy.detection_score.version, "1.0")
        self.assertEqual(
            policy.detection_score.weights["waf_challenge"],
            DEFAULT_WEIGHTS["waf_challenge"],
        )
        raw = json.loads(
            (
                Path(__file__).resolve().parents[2] / "config" / "gate_policy.json"
            ).read_text()
        )
        raw["detection_score"] = {
            "version": "2.0",
            "weights": {**DEFAULT_WEIGHTS, "rate_limit_429": 0.75},
        }
        custom_path = self.root / "gate_policy.json"
        custom_path.write_text(json.dumps(raw))
        custom = load_gate_policy(str(custom_path))
        self.assertEqual(custom.detection_score.version, "2.0")
        self.assertEqual(custom.detection_score.weights["rate_limit_429"], 0.75)
        self.assertNotEqual(compute_policy_hash(custom), compute_policy_hash(policy))

        raw["detection_score"] = {
            "version": "2.0",
            "weights": {"rate_limit_429": 0.75},
        }
        custom_path.write_text(json.dumps(raw))
        with self.assertRaises(DetectionConfigError):
            load_gate_policy(str(custom_path))

    def test_burst_429_raises_score_reduces_rate_and_blocks(self):
        budget = self.custom_budget()
        gate = self.make_gate(budget=budget)
        first = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(first.allowed)

        one = gate.record_feedback(
            first, ExecutionFeedback(success=False, status_code=429)
        )
        self.assertTrue(one["applied"])
        self.assertEqual(one["detection_signals"], ["rate_limit_429"])
        self.assertEqual(one["detection_policy_version"], "1.0")
        self.assertAlmostEqual(one["detection_score"], 0.5)
        self.assertAlmostEqual(one["factor"], 0.5)
        self.assertEqual(budget.status()["detection_score"], 0.5)

        two = gate.record_feedback(
            first, ExecutionFeedback(success=False, status_code=429)
        )
        self.assertAlmostEqual(two["detection_score"], 1.0)
        self.assertAlmostEqual(two["factor"], 0.25)
        self.assertEqual(two["detection"]["signals"], ["rate_limit_429"])

        denied = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "budget_exceeded")
        self.assertIn("detection score", " ".join(denied.reasons))
        audit = [
            json.loads(line)
            for line in (self.root / "gate-audit.jsonl").read_text().splitlines()
            if line.strip()
        ]
        feedback = [row for row in audit if row.get("type") == "feedback"]
        self.assertEqual(len(feedback), 2)
        self.assertEqual(feedback[-1]["detection_policy_version"], "1.0")

    def test_waf_feedback_handles_adaptation_and_stable_recovery(self):
        budget = self.custom_budget(detection_score_max=1.0)
        gate = self.make_gate(budget=budget)
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")
        self.assertTrue(decision.allowed)
        first = gate.record_feedback(
            decision,
            ExecutionFeedback(
                success=False,
                status_code=403,
                waf_detected=True,
            ),
        )
        self.assertAlmostEqual(first["detection_score"], 0.8)
        self.assertAlmostEqual(first["factor"], 0.5)
        self.assertEqual(
            first["detection_signals"],
            ["forbidden_403", "waf_challenge"],
        )

        for _ in range(5):
            stable = gate.record_feedback(
                decision, ExecutionFeedback(success=True, status_code=200)
            )
        self.assertAlmostEqual(stable["factor"], 0.5)
        self.assertFalse(stable["rate_increased"])
        self.assertFalse(stable["detection"]["stable"])

        increased = None
        for _ in range(10):
            increased = gate.record_feedback(
                decision, ExecutionFeedback(success=True, status_code=200)
            )
            if increased["rate_increased"]:
                break
        self.assertIsNotNone(increased)
        self.assertTrue(increased["detection"]["stable"])
        self.assertAlmostEqual(increased["detection_score"], 0.2)
        self.assertAlmostEqual(increased["factor"], 0.75)

        for _ in range(5):
            final = gate.record_feedback(
                decision, ExecutionFeedback(success=True, status_code=200)
            )
        self.assertTrue(final["rate_increased"])
        self.assertAlmostEqual(final["factor"], 1.0)
        for _ in range(5):
            capped = gate.record_feedback(
                decision, ExecutionFeedback(success=True, status_code=200)
            )
        self.assertFalse(capped["rate_increased"])
        self.assertAlmostEqual(capped["factor"], 1.0)
        self.assertEqual(gate.detection_status()["policy_version"], "1.0")
        self.assertEqual(
            gate.detection_status()["score"], round(final["detection_score"], 4)
        )

    def test_latency_503_and_reset_feedbacks_are_weighted_and_persisted(self):
        budget = self.custom_budget(detection_score_max=1.0)
        gate = self.make_gate(budget=budget)
        decision = gate.evaluate("PASSIVE", "RECON", target="example.com")
        latency = gate.record_feedback(
            decision,
            ExecutionFeedback(success=False, latency_ms=5000),
        )
        self.assertEqual(latency["detection_signals"], ["latency_shift"])
        self.assertAlmostEqual(latency["detection_score"], 0.25)
        unavailable = gate.record_feedback(
            decision,
            ExecutionFeedback(success=False, status_code=503),
        )
        self.assertEqual(
            unavailable["detection_signals"], ["unavailable_503"]
        )
        self.assertAlmostEqual(unavailable["detection_score"], 0.7)
        reset = gate.record_feedback(
            decision,
            ExecutionFeedback(
                success=False,
                connection_reset=True,
                error="connection reset by peer",
            ),
        )
        self.assertEqual(reset["detection_signals"], ["connection_reset"])
        self.assertAlmostEqual(reset["detection_score"], 0.9)
        self.assertEqual(budget.status()["detection_score"], 0.9)
        self.assertIn("detection", reset)
        self.assertEqual(reset["detection"]["policy_version"], "1.0")


if __name__ == "__main__":
    unittest.main()
