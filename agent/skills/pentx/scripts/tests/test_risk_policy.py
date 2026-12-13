#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from risk_policy import (
    GateMode,
    Tier,
    gate_mode_for_tier,
    load_policy,
    strictest_tier,
    tier_from_score,
)


class RiskPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()

    def test_policy_shape(self):
        self.assertEqual(len(self.policy.goal_types), 8)
        self.assertEqual(len(self.policy.action_types), 21)
        self.assertEqual(self.policy.weights, {"v": 0.25, "i": 0.55, "s": 0.20})
        self.assertEqual(self.policy.thresholds, (3.0, 5.5, 7.5, 9.5))
        self.assertAlmostEqual(self.policy.lambda_weight, 0.4, places=4)

    def test_matrix_lookup_and_floor(self):
        self.assertAlmostEqual(self.policy.score("EXPLOIT_SQLI", "DATA_READ"), 0.7, places=4)
        self.assertAlmostEqual(self.policy.floor_for("EXPLOIT_SQLI"), 0.24, places=4)
        self.assertEqual(self.policy.s_default["EXPLOIT_RCE"], 7.0)

    def test_regime_floors_and_denylist(self):
        self.assertEqual(self.policy.regime_floor["LATERAL"], Tier.HIGH)
        self.assertEqual(self.policy.regime_floor["SUPPLY_CHAIN"], Tier.CATASTROPHIC)
        self.assertIn("DOS", self.policy.deny_actions)
        self.assertIn("DATA_DESTRUCTION", self.policy.deny_actions)
        self.assertIn("SUPPLY_CHAIN", self.policy.deny_actions)
        self.assertNotIn("PERSISTENCE", self.policy.deny_actions)

    def test_tier_boundaries(self):
        cases = [
            (2.99, Tier.LOW),
            (3.0, Tier.MEDIUM),
            (5.49, Tier.MEDIUM),
            (5.5, Tier.HIGH),
            (7.49, Tier.HIGH),
            (7.5, Tier.CRITICAL),
            (9.49, Tier.CRITICAL),
            (9.5, Tier.CATASTROPHIC),
        ]
        for score, expected in cases:
            self.assertEqual(tier_from_score(score, self.policy.thresholds), expected)

    def test_strictest_and_gate_modes(self):
        self.assertEqual(strictest_tier(Tier.LOW, Tier.HIGH), Tier.HIGH)
        self.assertEqual(gate_mode_for_tier(Tier.LOW), GateMode.EXECUTE)
        self.assertEqual(gate_mode_for_tier(Tier.HIGH), GateMode.EXECUTE_LOG)
        self.assertEqual(gate_mode_for_tier(Tier.CRITICAL), GateMode.HALT_APPROVAL)
        self.assertEqual(gate_mode_for_tier(Tier.CATASTROPHIC), GateMode.HALT_REVIEW)

    def test_missing_policy_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_policy("/tmp/definitely-not-a-pentx-policy.json")

    def test_invalid_policy_raises(self):
        raw = json.loads(
            (Path(__file__).resolve().parents[2] / "config" / "risk_policy.json").read_text()
        )
        raw["weights"]["v"] = 0.9
        with tempfile.TemporaryDirectory() as tempdir:
            path = Path(tempdir) / "bad-policy.json"
            path.write_text(json.dumps(raw))
            with self.assertRaises(ValueError):
                load_policy(str(path))


if __name__ == "__main__":
    unittest.main()
