#!/usr/bin/env python3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from risk_engine import RiskManager, action_for_capability
from risk_policy import ActionType, GateMode, GoalType, Tier, load_policy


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


class RiskEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()
        cls.manager = RiskManager(cls.policy)

    def test_passive_recon_is_low(self):
        verdict = self.manager.assess("PASSIVE", "RECON")
        self.assertAlmostEqual(verdict.vector.i, 1.5, places=4)
        self.assertAlmostEqual(verdict.composite, 1.025, places=4)
        self.assertEqual(verdict.computed_tier, Tier.LOW)
        self.assertEqual(verdict.applied_tier, Tier.LOW)
        self.assertEqual(verdict.gate_mode, GateMode.EXECUTE)
        self.assertFalse(verdict.denied)
        self.assertFalse(verdict.requires_approval)

    def test_scan_recon_is_low(self):
        verdict = self.manager.assess("SCAN", "RECON")
        self.assertAlmostEqual(verdict.vector.i, 1.8, places=4)
        self.assertAlmostEqual(verdict.composite, 1.59, places=4)
        self.assertEqual(verdict.computed_tier, Tier.LOW)

    def test_sqli_data_read_is_high(self):
        verdict = self.manager.assess(
            "EXPLOIT_SQLI", "DATA_READ", [finding(8.2)], target="example.com"
        )
        self.assertAlmostEqual(verdict.vector.v, 8.2, places=4)
        self.assertAlmostEqual(verdict.vector.i, 7.0, places=4)
        self.assertAlmostEqual(verdict.vector.s, 6.0, places=4)
        self.assertAlmostEqual(verdict.composite, 7.1, places=4)
        self.assertEqual(verdict.computed_tier, Tier.HIGH)
        self.assertEqual(verdict.applied_tier, Tier.HIGH)
        self.assertEqual(verdict.gate_mode, GateMode.EXECUTE_LOG)
        self.assertFalse(verdict.requires_approval)

    def test_xss_data_read_is_medium(self):
        verdict = self.manager.assess(
            "EXPLOIT_XSS", "DATA_READ", [finding(6.1, category="xss", name="XSS")],
            target="example.com",
        )
        self.assertAlmostEqual(verdict.composite, 3.975, places=4)
        self.assertEqual(verdict.computed_tier, Tier.MEDIUM)

    def test_cred_brute_foothold_is_medium(self):
        verdict = self.manager.assess(
            "CRED_BRUTE", "FOOTHOLD", [finding(6.0, category="auth", name="Default creds")],
            target="example.com",
        )
        self.assertAlmostEqual(verdict.vector.i, 4.0, places=4)
        self.assertAlmostEqual(verdict.composite, 5.3, places=4)
        self.assertEqual(verdict.computed_tier, Tier.MEDIUM)

    def test_lateral_regime_floor_raises_tier(self):
        verdict = self.manager.assess("LATERAL", "LATERAL", stealth=0)
        self.assertAlmostEqual(verdict.composite, 3.575, places=4)
        self.assertEqual(verdict.computed_tier, Tier.MEDIUM)
        self.assertEqual(verdict.applied_tier, Tier.HIGH)
        self.assertTrue(any("regime_floor" in reason for reason in verdict.reasons))

    def test_rce_data_exfil_is_critical(self):
        verdict = self.manager.assess(
            "EXPLOIT_RCE", "DATA_EXFIL", [finding(9.8)], target="example.com", stealth=8
        )
        self.assertAlmostEqual(verdict.vector.i, 8.5, places=4)
        self.assertAlmostEqual(verdict.composite, 8.725, places=4)
        self.assertEqual(verdict.computed_tier, Tier.CRITICAL)
        self.assertEqual(verdict.applied_tier, Tier.CRITICAL)
        self.assertEqual(verdict.gate_mode, GateMode.HALT_APPROVAL)
        self.assertTrue(verdict.requires_approval)
        self.assertFalse(verdict.denied)

    def test_dos_is_denied(self):
        verdict = self.manager.assess("DOS", "IMPACT", [finding(5.0)], stealth=10)
        self.assertAlmostEqual(verdict.vector.i, 10.0, places=4)
        self.assertAlmostEqual(verdict.composite, 8.75, places=4)
        self.assertTrue(verdict.denied)
        self.assertEqual(verdict.gate_mode, GateMode.HALT_APPROVAL)
        self.assertTrue(verdict.requires_approval)

    def test_supply_chain_is_catastrophic(self):
        verdict = self.manager.assess("SUPPLY_CHAIN", "IMPACT", stealth=0)
        self.assertTrue(verdict.denied)
        self.assertEqual(verdict.applied_tier, Tier.CATASTROPHIC)
        self.assertEqual(verdict.gate_mode, GateMode.HALT_REVIEW)
        self.assertTrue(verdict.requires_approval)

    def test_target_scoping(self):
        findings = [
            finding(9.8, host="other.example"),
            finding(4.4, host="api.example.com"),
        ]
        verdict = self.manager.assess(
            "EXPLOIT_SQLI", "DATA_READ", findings, target="example.com"
        )
        self.assertAlmostEqual(verdict.vector.v, 4.4, places=4)
        self.assertEqual(verdict.input_sources["findings_relevant"], 1)

        none = self.manager.assess(
            "EXPLOIT_SQLI", "DATA_READ", [finding(9.8, host="other.example")],
            target="example.com",
        )
        self.assertAlmostEqual(none.vector.v, 0.0, places=4)

    def test_cvss_override_wins(self):
        verdict = self.manager.assess(
            "SCAN", "RECON", [finding(1.0)], cvss=10.0, stealth=0
        )
        self.assertEqual(verdict.vector.v, 10.0)
        self.assertEqual(verdict.input_sources["v"], "cvss_override")
        self.assertAlmostEqual(verdict.composite, 3.49, places=4)

    def test_stealth_override(self):
        verdict = self.manager.assess("PASSIVE", "RECON", stealth=10)
        self.assertEqual(verdict.vector.s, 10.0)
        self.assertEqual(verdict.input_sources["s"], "provided")
        self.assertAlmostEqual(verdict.composite, 2.825, places=4)

    def test_aliases_and_enums(self):
        alias = self.manager.assess("sqli", "data_read", [finding(8.2)], target="example.com")
        self.assertEqual(alias.action, "EXPLOIT_SQLI")
        self.assertEqual(alias.goal, "DATA_READ")

        enum_verdict = self.manager.assess(
            ActionType.EXPLOIT_XSS, GoalType.DATA_READ, [finding(6.1, category="xss")]
        )
        self.assertEqual(enum_verdict.action, "EXPLOIT_XSS")
        self.assertEqual(enum_verdict.goal, "DATA_READ")

    def test_assess_goal_prefers_allowed_low_risk(self):
        verdict = self.manager.assess_goal("RECON", ["DOS", "PASSIVE"])
        self.assertEqual(verdict.action, "PASSIVE")
        self.assertFalse(verdict.denied)

    def test_identity_blocking_is_a_gate_signal(self):
        verdict = self.manager.assess(
            "PASSIVE", "RECON", identity={"scope_ok": False, "tier": "High"}
        )
        self.assertTrue(verdict.identity_blocked)
        self.assertTrue(verdict.requires_approval)
        self.assertEqual(verdict.gate_mode, GateMode.HALT_REVIEW)
        self.assertEqual(verdict.applied_tier, Tier.LOW)

    def test_invalid_action_and_goal(self):
        with self.assertRaises(ValueError):
            self.manager.assess("NOT_AN_ACTION", "RECON")
        with self.assertRaises(ValueError):
            self.manager.assess("PASSIVE", "NOT_A_GOAL")

    def test_assess_finding_infers_action(self):
        verdict = self.manager.assess_finding(
            finding(6.1, category="xss", name="Reflected XSS"), goal="DATA_READ"
        )
        self.assertEqual(verdict.action, "EXPLOIT_XSS")
        self.assertAlmostEqual(verdict.composite, 3.975, places=4)

    def test_capability_action_map(self):
        self.assertEqual(action_for_capability("sqli"), "EXPLOIT_SQLI")
        self.assertEqual(action_for_capability("rce"), "EXPLOIT_RCE")
        self.assertEqual(action_for_capability("unknown"), "EXPLOIT_OTHER")

    def test_jwt_finding_uses_session_hijack(self):
        verdict = self.manager.assess_finding(
            finding(7.0, category="auth", name="JWT none algorithm"), goal="FOOTHOLD"
        )
        self.assertEqual(verdict.action, "SESSION_HIJACK")

    def test_to_dict_contains_audit_fields(self):
        verdict = self.manager.assess("EXPLOIT_SQLI", "DATA_READ", [finding(8.2)], target="example.com")
        payload = verdict.to_dict()
        self.assertEqual(payload["vector"], {"v": 8.2, "i": 7.0, "s": 6.0})
        self.assertEqual(payload["computed_tier"], "High")
        self.assertEqual(payload["applied_tier"], "High")
        self.assertEqual(payload["gate_mode"], "execute_with_log")
        self.assertIn("reasons", payload)
        self.assertEqual(payload["p_effect"], 0.8)
        self.assertEqual(payload["lambda"], 0.4)


if __name__ == "__main__":
    unittest.main()
