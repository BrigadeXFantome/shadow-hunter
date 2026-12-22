#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gate_fixtures import FIXTURE_KEY, fixture_mandate
from action_executor import ActionResult
from action_registry import ActionRegistry, ActionSpec
from detection_score import DetectionScore
from mission import MissionController
from planner import Planner, PlannerPolicy
from risk_budget import BudgetLimits, RiskBudget
from risk_engine import RiskManager
from risk_gate import GateAudit, OperatorGrant, RiskGate
from technique_card import TechniqueCard


def state(completed=()):
    return SimpleNamespace(
        target="https://example.com",
        completed_actions=list(completed),
        safe_mode=False,
        no_exploit=False,
    )


def budget_status(
    *,
    remaining=10,
    concurrency=2,
    destructive=1.0,
    detection_max=1.0,
    detection_score=0.0,
    state_value="ok",
):
    payload = {
        "state": state_value,
        "requests_limit": remaining,
        "requests_remaining": remaining,
        "concurrency_limit": concurrency,
        "concurrency_available": concurrency,
        "destructive_limit": destructive,
        "destructive_remaining": destructive,
        "detection_score_max": detection_max,
        "detection_score": detection_score,
    }
    if state_value != "ok":
        payload["integrity_error"] = "corrupt budget"
    return payload


class PlannerTests(unittest.TestCase):
    def test_plan_is_deterministic_and_serializable(self):
        planner = Planner()
        first = planner.plan(state(), detection_score={"score": 0.25})
        second = planner.plan(state(), detection_score={"score": 0.25})

        self.assertIsNotNone(first)
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.action_id, "recon.surface")
        self.assertEqual(first.target, "https://example.com")
        self.assertEqual(first.tier, 1)
        self.assertEqual(first.reservation["requests"], 5)
        self.assertAlmostEqual(first.min_confidence, 0.3)
        self.assertGreater(first.expected_cost, 0.0)
        self.assertGreater(first.expected_value, 0.0)
        self.assertFalse(first.degraded)
        self.assertEqual(first.policy_version, "1.0")
        self.assertIn("selected recon.surface", first.rationale)
        self.assertTrue(first.alternatives)

        payload = first.to_dict()
        for field in (
            "action_id",
            "action",
            "target",
            "expected_cost",
            "expected_value",
            "tier",
            "min_confidence",
            "reservation",
            "alternatives",
            "rationale",
            "degraded",
        ):
            self.assertIn(field, payload)

    def test_equal_value_prefers_less_risky_action(self):
        registry = ActionRegistry(
            [
                ActionSpec("safe.passive", 1, "PASSIVE", "safe passive check"),
                ActionSpec("risky.scan", 1, "SCAN", "active scan"),
            ]
        )
        plan = Planner(registry).plan(state())

        self.assertIsNotNone(plan)
        self.assertEqual(plan.action_id, "safe.passive")
        self.assertEqual(plan.tier, 0)
        risky = [item for item in plan.alternatives if item.action_id == "risky.scan"]
        self.assertEqual(len(risky), 1)
        self.assertEqual(risky[0].reason_rejected, "higher_risk_at_equal_value")

    def test_resistance_increases_cost(self):
        planner = Planner()
        calm = planner.plan(state(), detection_score=DetectionScore(score=0.0))
        resistant = planner.plan(state(), detection_score=DetectionScore(score=0.8))
        status_score = planner.plan(state(), detection_score={"score": 0.8})

        self.assertIsNotNone(calm)
        self.assertIsNotNone(resistant)
        self.assertIsNotNone(status_score)
        self.assertGreater(resistant.expected_cost, calm.expected_cost)
        self.assertEqual(resistant.detection_score, 0.8)
        self.assertAlmostEqual(status_score.expected_cost, resistant.expected_cost)
        self.assertIn("detection_score=0.8000", resistant.rationale)

    def test_confidence_threshold_blocks_high_impact_action(self):
        registry = ActionRegistry(
            [
                ActionSpec(
                    "exploit.validate",
                    1,
                    "EXPLOIT_SQLI",
                    "validate SQL injection",
                    requires_confirmed=True,
                ),
                ActionSpec("scan.safe", 2, "SCAN", "safe follow-up scan"),
            ]
        )
        low = {"status": "Confirmed", "confidence": 0.5}
        high = {"status": "Confirmed", "confidence": 0.9}
        planner = Planner(registry)

        blocked = planner.plan(state(), [low])
        self.assertIsNotNone(blocked)
        self.assertEqual(blocked.action_id, "scan.safe")
        rejected = [
            item for item in blocked.alternatives if item.action_id == "exploit.validate"
        ]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0].reason_rejected, "confidence_below_minimum")

        allowed = planner.plan(state(), [high])
        self.assertIsNotNone(allowed)
        self.assertEqual(allowed.action_id, "exploit.validate")
        self.assertAlmostEqual(allowed.min_confidence, 0.8)

    def test_capability_filter_rejects_missing_capability(self):
        registry = ActionRegistry(
            [
                ActionSpec("safe.action", 1, "SCAN", "safe action"),
                ActionSpec("gated.action", 1, "SCAN", "needs sqli support"),
            ]
        )
        cards = [
            TechniqueCard(
                technique_id="safe.card",
                name="Safe",
                domain="custom",
                phase=1,
                action_id="safe.action",
                risk_action="SCAN",
            ),
            TechniqueCard(
                technique_id="gated.card",
                name="Gated",
                domain="custom",
                phase=1,
                action_id="gated.action",
                risk_action="SCAN",
                required_capabilities=("sqli",),
            ),
        ]
        profile = SimpleNamespace(
            target="https://example.com",
            host="example.com",
            has_capability=lambda name: False,
        )

        plan = Planner(registry, cards=cards).plan(state(), profile=profile)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.action_id, "safe.action")
        rejected = [item for item in plan.alternatives if item.action_id == "gated.action"]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0].reason_rejected, "capability_unavailable")

    def test_budget_filter_rejects_infeasible_actions(self):
        registry = ActionRegistry(
            [
                ActionSpec("safe.passive", 1, "PASSIVE", "cheap check"),
                ActionSpec("risky.scan", 1, "SCAN", "budget-heavy scan"),
            ]
        )
        planner = Planner(registry)

        plan = planner.plan(state(), budget=budget_status(remaining=1, concurrency=1))
        self.assertIsNotNone(plan)
        self.assertEqual(plan.action_id, "safe.passive")
        rejected = [item for item in plan.alternatives if item.action_id == "risky.scan"]
        self.assertEqual(rejected[0].reason_rejected, "requests_budget_exceeded")
        self.assertIn("budget_requests_remaining=1", plan.rationale)

        self.assertIsNone(
            planner.plan(state(), budget=budget_status(remaining=0, concurrency=1))
        )
        self.assertIsNone(
            planner.plan(state(), budget=budget_status(remaining=10, concurrency=0))
        )

    def test_budget_mapping_variants_and_failures_fail_closed(self):
        registry = ActionRegistry(
            [ActionSpec("safe.passive", 1, "PASSIVE", "cheap check")]
        )
        planner = Planner(registry)
        from_limits = {
            "state": "ok",
            "limits": {"requests": 1, "concurrency": 1},
        }
        self.assertEqual(
            planner.plan(state(), budget=from_limits).action_id,
            "safe.passive",
        )
        exhausted = {
            "state": "ok",
            "requests_limit": 10,
            "requests_settled": 3,
            "requests_reserved": 7,
            "limits": {"concurrency": 1},
        }
        self.assertIsNone(planner.plan(state(), budget=exhausted))
        busy = {
            "state": "ok",
            "limits": {"requests": 10, "concurrency": 2},
            "concurrency_reserved": 2,
        }
        self.assertIsNone(planner.plan(state(), budget=busy))
        self.assertIsNone(
            planner.plan(
                state(),
                budget={"state": "ok", "requests_limit": -1},
            )
        )

        class BrokenBudget:
            def status(self):
                raise RuntimeError("ledger unreadable")

        class InvalidBudget:
            def status(self):
                return []

        self.assertIsNone(planner.plan(state(), budget=BrokenBudget()))
        self.assertIsNone(planner.plan(state(), budget=InvalidBudget()))

    def test_invalid_metadata_and_policy_degrade_safely(self):
        registry = ActionRegistry(
            [
                ActionSpec(
                    "value.action",
                    1,
                    "PASSIVE",
                    "bad value metadata",
                    metadata={"expected_value": "not-a-number"},
                ),
                ActionSpec(
                    "conf.action",
                    1,
                    "PASSIVE",
                    "bad confidence metadata",
                    metadata={"min_confidence": 2.0},
                ),
            ]
        )
        plan = Planner(registry).plan(state())
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.action_id, "value.action")
        self.assertAlmostEqual(plan.expected_value, 0.5)
        rejected = [item for item in plan.alternatives if item.action_id == "conf.action"]
        self.assertEqual(rejected[0].reason_rejected, "invalid_min_confidence")
        fallback_policy = Planner(registry).plan(
            state(),
            policy={"base_cost": -1.0},
        )
        self.assertIsNotNone(fallback_policy)
        self.assertTrue(fallback_policy.degraded)
        self.assertEqual(fallback_policy.policy_version, "1.0")

    def test_budget_integrity_state_fails_closed(self):
        integrity = budget_status(state_value="integrity_error")
        self.assertIsNone(Planner().plan(state(), budget=integrity))
        self.assertIsNone(Planner().plan(state(), budget={"state": "integrity_error"}))
        self.assertIsNone(Planner().plan(state(), budget={}))

    def test_detection_ceiling_blocks_plan(self):
        budget = budget_status(remaining=100, detection_max=0.5, detection_score=0.8)
        self.assertIsNone(Planner().plan(state(), budget=budget))
        budget_at_limit = budget_status(
            remaining=100, detection_max=0.5, detection_score=0.5
        )
        plan = Planner().plan(
            state(), budget=budget_at_limit, detection_score={"score": 0.5}
        )
        self.assertIsNotNone(plan)
        self.assertEqual(plan.detection_score, 0.5)

    def test_degraded_fallback_does_not_bypass_budget(self):
        planner = Planner()
        allowed = planner.plan(
            state(),
            detection_score="invalid-score",
            budget=budget_status(remaining=5, concurrency=1),
        )
        self.assertIsNotNone(allowed)
        self.assertTrue(allowed.degraded)
        self.assertEqual(allowed.detection_score, 1.0)
        self.assertIn("degraded_fallback", allowed.rationale)

        denied = planner.plan(
            state(),
            detection_score="invalid-score",
            budget=budget_status(remaining=1, concurrency=1),
        )
        self.assertIsNone(denied)

        bad_policy = planner.plan(
            state(),
            policy={"version": ""},
            budget=budget_status(remaining=5, concurrency=1),
        )
        self.assertIsNotNone(bad_policy)
        self.assertTrue(bad_policy.degraded)
        self.assertEqual(bad_policy.policy_version, "1.0")
        self.assertIsNone(
            planner.plan(
                state(),
                policy={"version": ""},
                budget=budget_status(remaining=1, concurrency=1),
            )
        )

    def test_policy_and_action_metadata_are_applied(self):
        policy = PlannerPolicy(
            version="test-1",
            base_cost=0.001,
            tier_cost=0.0,
            request_cost=0.0,
            destructive_cost=0.0,
            resistance_base_cost=0.0,
            resistance_tier_cost=0.0,
        )
        registry = ActionRegistry(
            [
                ActionSpec(
                    "metadata.action",
                    1,
                    "SCAN",
                    "metadata driven",
                    metadata={"expected_value": "0.75", "min_confidence": "0.4"},
                )
            ]
        )
        plan = Planner(registry).plan(
            state(),
            policy=policy,
            detection_score={"score": 0.8},
            budget=budget_status(remaining=5, concurrency=1),
        )
        self.assertIsNotNone(plan)
        self.assertEqual(plan.policy_version, "test-1")
        self.assertAlmostEqual(plan.expected_value, 0.75)
        self.assertAlmostEqual(plan.min_confidence, 0.4)
        self.assertAlmostEqual(plan.expected_cost, 0.001)

    def test_real_detection_and_budget_objects_are_consumed(self):
        with tempfile.TemporaryDirectory() as tmp:
            budget = RiskBudget(
                mission_id="msn_test_fixture",
                branch_id="main",
                limits=BudgetLimits(requests=5, concurrency=1),
                path=Path(tmp) / "risk-budget.jsonl",
                policy_version="0.1.0",
                mandate_id="mnd_test_fixture",
            )
            detection = DetectionScore(score=0.4)
            plan = Planner().plan(
                state(), budget=budget, detection_score=detection
            )
            self.assertIsNotNone(plan)
            self.assertEqual(plan.action_id, "recon.surface")
            self.assertEqual(plan.reservation["requests"], 5)
            self.assertEqual(plan.detection_score, 0.4)

            tight = RiskBudget(
                mission_id="msn_test_fixture",
                branch_id="main",
                limits=BudgetLimits(requests=1, concurrency=1),
                path=Path(tmp) / "tight.jsonl",
                policy_version="0.1.0",
                mandate_id="mnd_test_fixture",
            )
            self.assertIsNone(Planner().plan(state(), budget=tight))

    def test_single_action_still_has_an_alternative(self):
        registry = ActionRegistry(
            [ActionSpec("only.action", 1, "PASSIVE", "only action")]
        )
        plan = Planner(registry).plan(state())
        self.assertIsNotNone(plan)
        self.assertEqual(plan.action_id, "only.action")
        self.assertEqual(len(plan.alternatives), 1)
        self.assertEqual(plan.alternatives[0].action_id, "halt")
        self.assertIn("no other executable alternative", plan.alternatives[0].reason_rejected)

    def test_default_planner_preserves_phase_progression_and_next_action(self):
        planner = Planner()
        self.assertEqual(planner.next_action(state()).action_id, "recon.surface")
        self.assertEqual(
            planner.next_action(state(["recon.surface"])).action_id,
            "scan.discovery",
        )
        self.assertEqual(
            planner.next_action(
                state(["recon.surface", "scan.discovery", "vuln.assess"])
            ).action_id,
            "report.generate",
        )
        discovered = planner.pending_core(state())
        self.assertEqual(
            [item.action_id for item in discovered],
            ["recon.surface", "scan.discovery", "vuln.assess"],
        )


class FakeExecutor:
    def __init__(self):
        self.out_dir = None
        self.calls = []
        self.rows = []

    def set_registry(self, registry):
        self.registry = registry

    def set_technique_actions(self, action_ids):
        self.technique_actions = set(action_ids or ())

    def findings(self):
        return list(self.rows)

    def execute(self, spec):
        self.calls.append(spec.action_id)
        if spec.action_id == "vuln.assess":
            self.rows = [
                {
                    "key": "example.com:443:sqli:SQLi",
                    "host": "example.com",
                    "port": 443,
                    "category": "sqli",
                    "name": "SQLi",
                    "severity": "Critical",
                    "status": "Confirmed",
                    "evidence": {},
                    "cvss": 9.8,
                    "capability": "sqli",
                }
            ]
        return ActionResult(
            action_id=spec.action_id,
            status="completed",
            findings_before=0,
            findings_after=len(self.rows),
            new_findings=1 if spec.action_id == "vuln.assess" else 0,
        )


class PlannerDisambiguationTests(unittest.TestCase):
    def registry(self):
        return ActionRegistry(
            [
                ActionSpec(
                    "exploit.validate",
                    1,
                    "EXPLOIT_SQLI",
                    "validate SQL injection",
                    requires_confirmed=True,
                ),
                ActionSpec("scan.safe", 2, "SCAN", "safe follow-up scan"),
            ]
        )

    def test_graph_confidence_blocks_high_impact_and_marks_disambiguation(self):
        finding = {
            "key": "example.com:443:sqli:SQLi",
            "status": "Confirmed",
            "confidence": 0.95,
        }
        planner = Planner(self.registry())

        low = planner.plan(
            state(),
            [finding],
            graph_confidence={finding["key"]: {"confidence": 0.4}},
        )

        self.assertIsNotNone(low)
        self.assertEqual(low.action_id, "scan.safe")
        self.assertTrue(low.disambiguation)
        self.assertTrue(low.disambiguation_needed)
        self.assertEqual(low.disambiguation_reason, "confidence_below_minimum")
        self.assertIn(
            "disambiguation_required=confidence_below_minimum", low.rationale
        )
        rejected = [
            item for item in low.alternatives if item.action_id == "exploit.validate"
        ]
        self.assertEqual(rejected[0].reason_rejected, "confidence_below_minimum")
        payload = low.to_dict()
        self.assertTrue(payload["disambiguation"])
        self.assertTrue(payload["disambiguation_needed"])
        self.assertEqual(
            payload["disambiguation_reason"], "confidence_below_minimum"
        )

        high = planner.plan(
            state(),
            [finding],
            graph_confidence={finding["key"]: {"confidence": 0.8}},
        )
        self.assertIsNotNone(high)
        self.assertEqual(high.action_id, "exploit.validate")
        self.assertFalse(high.disambiguation)
        self.assertEqual(high.disambiguation_reason, "")
        self.assertNotIn("disambiguation_required", high.rationale)

    def test_invalid_graph_confidence_entry_fails_closed(self):
        finding = {
            "key": "example.com:443:sqli:SQLi",
            "status": "Confirmed",
            "confidence": 0.95,
        }
        plan = Planner(self.registry()).plan(
            state(),
            [finding],
            graph_confidence={finding["key"]: {"confidence": "invalid"}},
        )

        self.assertIsNotNone(plan)
        self.assertEqual(plan.action_id, "scan.safe")
        self.assertTrue(plan.disambiguation)

    def test_selected_evidence_action_is_not_disambiguation(self):
        registry = ActionRegistry(
            [
                ActionSpec(
                    "a.sql",
                    1,
                    "EXPLOIT_SQLI",
                    "sql",
                    requires_confirmed=True,
                ),
                ActionSpec(
                    "b.rce",
                    1,
                    "EXPLOIT_RCE",
                    "rce",
                    requires_confirmed=True,
                ),
            ]
        )
        finding = {
            "key": "example.com:443:rce:RCE",
            "status": "Confirmed",
            "confidence": 0.85,
        }
        plan = Planner(registry).plan(state(), [finding])

        self.assertIsNotNone(plan)
        self.assertEqual(plan.action_id, "a.sql")
        rejected = [
            item for item in plan.alternatives if item.action_id == "b.rce"
        ]
        self.assertEqual(rejected[0].reason_rejected, "confidence_below_minimum")
        self.assertFalse(plan.disambiguation)
        self.assertEqual(plan.disambiguation_reason, "")


class PlannerMissionIntegrationTests(unittest.TestCase):
    def test_mission_trace_records_plans_and_alternatives(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gate = RiskGate(
                manager=RiskManager(),
                operator_grant=OperatorGrant(),
                audit=GateAudit(root / "gate-audit.jsonl"),
                approval_ledger_path=str(root / "mission" / "approvals.jsonl"),
                mandate=fixture_mandate(),
                mandate_key=FIXTURE_KEY,
            )
            controller = MissionController(
                target="https://example.com",
                out_dir=root,
                goal="RECON",
                gate=gate,
                planner=Planner(ActionRegistry()),
                executor=FakeExecutor(),
                interactive=False,
                approve_plan=True,
                max_iterations=8,
            )
            result = controller.run()

            self.assertEqual(result.status, "done")
            self.assertEqual(
                result.completed_actions,
                [
                    "recon.surface",
                    "scan.discovery",
                    "vuln.assess",
                    "exploit.validate",
                    "report.generate",
                ],
            )
            rows = [
                json.loads(line)
                for line in controller.trace_path.read_text().splitlines()
                if line.strip()
            ]
            decisions = [row for row in rows if row.get("event") == "decision"]
            self.assertEqual(len(decisions), 5)
            self.assertEqual(decisions[0]["action_id"], "recon.surface")
            for row in decisions:
                plan = row.get("plan")
                self.assertIsInstance(plan, dict)
                self.assertEqual(plan["action_id"], row["action_id"])
                self.assertIn("expected_cost", plan)
                self.assertIn("expected_value", plan)
                self.assertIn("reservation", plan)
                self.assertIn("rationale", plan)
                self.assertTrue(plan["alternatives"])
                self.assertFalse(plan["degraded"])
            self.assertEqual(decisions[-1]["action_id"], "report.generate")
            self.assertTrue(decisions[-1]["plan"]["alternatives"])


if __name__ == "__main__":
    unittest.main()
