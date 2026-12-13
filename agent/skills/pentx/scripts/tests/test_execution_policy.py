#!/usr/bin/env python3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from execution_policy import (
    AdaptiveDirective,
    ExecutionMode,
    ImpactClass,
    ResistanceSignal,
    impact_for_action,
    reduce_profile,
)
from risk_gate import ExecutionProfile


class ExecutionPolicyTests(unittest.TestCase):
    def test_impact_classes_cover_offensive_and_catastrophic_actions(self):
        self.assertEqual(impact_for_action("SCAN"), ImpactClass.REVERSIBLE)
        self.assertEqual(impact_for_action("EXPLOIT_RCE"), ImpactClass.DEGRADING)
        self.assertEqual(impact_for_action("PERSISTENCE"), ImpactClass.IRREVERSIBLE)
        self.assertEqual(impact_for_action("DATA_DESTRUCTION"), ImpactClass.CATASTROPHIC)

    def test_resistance_signal_detects_waf_rate_limit_and_auth_challenge(self):
        signal = ResistanceSignal.from_http_observations(
            [
                {
                    "status": 403,
                    "headers": {"Server": "cloudflare", "CF-Ray": "abc"},
                    "latency_ms": 6200,
                },
                {"status": 429, "headers": {}},
                {"status": 401, "headers": {}},
            ]
        )

        self.assertTrue(signal.detected)
        self.assertTrue(signal.requires_reduction)
        self.assertTrue(signal.waf_detected)
        self.assertTrue(signal.rate_limited)
        self.assertTrue(signal.auth_challenge)
        self.assertIn(403, signal.status_codes)
        self.assertGreaterEqual(signal.latency_ms, 6000)

    def test_context_rejection_is_not_treated_as_resistance(self):
        signal = ResistanceSignal.from_http_observations(
            [{"status": 400, "headers": {}, "latency_ms": 120}]
        )

        self.assertFalse(signal.requires_reduction)
        self.assertIn(400, signal.status_codes)

    def test_reduce_profile_lowers_concurrency_rate_and_timeout_safely(self):
        profile = ExecutionProfile(
            level=7.0,
            tier="High",
            concurrency=2,
            rate_limit=2.0,
            timeout=30,
            payload_depth="standard",
            validation_level="poc",
            reporting_level="detailed",
        )

        reduced = reduce_profile(profile, 0.5)

        self.assertEqual(reduced.concurrency, 1)
        self.assertEqual(reduced.rate_limit, 1.0)
        self.assertEqual(reduced.timeout, 30)
        self.assertEqual(reduced.autonomous_factor, 0.5)
        self.assertIn("reduced after resistance", reduced.notes)

    def test_adaptive_directive_serializes_mode_and_resistance(self):
        signal = ResistanceSignal.from_http_observations([{"status": 429}])
        directive = AdaptiveDirective(
            mode=ExecutionMode.EXECUTE_ADAPTIVE,
            profile=ExecutionProfile(
                level=5.0,
                tier="Medium",
                concurrency=2,
                rate_limit=1.0,
                timeout=20,
                payload_depth="minimal",
                validation_level="light",
                reporting_level="summary",
            ),
            impact_class=ImpactClass.DEGRADING,
            retry_budget=1,
            resistance=signal,
        )

        payload = directive.to_dict()

        self.assertEqual(payload["mode"], "execute_adaptive")
        self.assertEqual(payload["impact_class"], "degrading")
        self.assertEqual(payload["retry_budget"], 1)
        self.assertTrue(payload["resistance"]["rate_limited"])


if __name__ == "__main__":
    unittest.main()
