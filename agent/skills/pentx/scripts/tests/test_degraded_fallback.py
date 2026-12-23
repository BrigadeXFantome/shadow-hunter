#!/usr/bin/env python3
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from decision_rationale import (
    DECISION_RATIONALE_VERSION,
    DecisionRationale,
    DecisionRationaleError,
    RejectedAlternative,
)
from path_search import (
    PathCostEvaluationError,
    PathSearchError,
    search_path,
)
from planner import Planner
from test_path_search import (
    SIMPLE_WEIGHTS,
    make_engine,
    make_goal,
    make_provider,
    simple_graph,
)


def make_state(completed=()):
    return SimpleNamespace(
        target="https://example.com",
        completed_actions=list(completed),
        safe_mode=False,
        no_exploit=False,
    )


def budget_status(*, remaining=10, concurrency=2, destructive=1.0):
    return {
        "state": "ok",
        "requests_limit": remaining,
        "requests_remaining": remaining,
        "concurrency_limit": concurrency,
        "concurrency_available": concurrency,
        "destructive_limit": destructive,
        "destructive_remaining": destructive,
        "detection_score_max": 1.0,
        "detection_score": 0.0,
    }


def make_rationale(**overrides):
    values = {
        "action_id": "recon.surface",
        "target": "https://example.com",
        "expected_cost": 0.25,
        "expected_value": 0.5,
        "tier": 1,
        "min_confidence": 0.3,
        "reservation": {"requests": 1, "concurrency": 1},
        "alternatives": (
            RejectedAlternative(
                action_id="scan.discovery",
                reason="lower_expected_value",
                target="https://example.com",
                expected_cost=0.3,
                expected_value=0.4,
                tier=1,
                min_confidence=0.3,
                reservation={"requests": 2, "concurrency": 1},
            ),
        ),
        "rationale": "selected recon.surface",
    }
    values.update(overrides)
    return DecisionRationale(**values)


class ForcedPlannerBudget:
    enforce_degraded = True

    def planner_exceeded(self, plan_ms):
        return True, "forced performance budget"


class PlannerDegradedFallbackTests(unittest.TestCase):
    def test_graph_degraded_skips_path_search_and_keeps_greedy_action(self):
        graph = simple_graph()
        before = graph.to_dict()
        calls = []

        def provider(edge):
            calls.append(edge.id)
            return make_provider(SIMPLE_WEIGHTS)(edge)

        baseline = Planner().plan(make_state())
        self.assertIsNotNone(baseline)
        plan = Planner().plan(
            make_state(),
            graph=graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=provider,
            path_engine=make_engine(),
            path_k=2,
            graph_degraded=True,
        )

        self.assertIsNotNone(plan)
        self.assertEqual(plan.action_id, baseline.action_id)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.fallback_reason, "graph_degraded")
        self.assertTrue(plan.graph_degraded)
        self.assertEqual(calls, [])
        self.assertEqual(graph.to_dict(), before)
        rationale = plan.decision_rationale
        self.assertEqual(rationale.version, DECISION_RATIONALE_VERSION)
        self.assertTrue(rationale.degraded)
        self.assertEqual(rationale.fallback_reason, "graph_degraded")
        self.assertTrue(rationale.graph_degraded)
        self.assertIsNone(rationale.path)
        self.assertIsNone(rationale.path_search)
        self.assertIn("degraded_fallback", plan.rationale)
        self.assertIn("fallback_reason=graph_degraded", plan.rationale)
        self.assertIn("graph_degraded=true", plan.rationale)
        self.assertEqual(plan.to_dict()["fallback_reason"], "graph_degraded")
        self.assertTrue(plan.to_dict()["graph_degraded"])

    def test_graph_degraded_still_fails_closed_for_invalid_path_inputs(self):
        with self.assertRaises(PathSearchError):
            Planner().plan(
                make_state(),
                goal=make_goal(),
                graph_degraded=True,
            )
        with self.assertRaises(PathSearchError):
            Planner().plan(
                make_state(),
                graph=simple_graph(),
                goal=make_goal(),
                source_id="s",
                graph_degraded=True,
            )

    def test_planner_budget_exceeded_falls_back_without_path_search(self):
        calls = []

        def provider(edge):
            calls.append(edge.id)
            return make_provider(SIMPLE_WEIGHTS)(edge)

        plan = Planner().plan(
            make_state(),
            graph=simple_graph(),
            goal=make_goal(),
            source_id="s",
            cost_provider=provider,
            path_engine=make_engine(),
            path_k=2,
            performance_budget=ForcedPlannerBudget(),
        )
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.fallback_reason, "planner_decision_budget")
        self.assertFalse(plan.graph_degraded)
        self.assertEqual(calls, [])
        self.assertIsNone(plan.decision_rationale.path_search)

        ticks = iter([0.0] + [1.0] * 20)
        with mock.patch(
            "planner.time.monotonic",
            side_effect=lambda: next(ticks),
        ):
            mapped = Planner().plan(
                make_state(),
                performance_budget={
                    "planner_decision_ms": 0.001,
                    "enforce_degraded": True,
                },
            )
        self.assertIsNotNone(mapped)
        self.assertTrue(mapped.degraded)
        self.assertEqual(mapped.fallback_reason, "planner_decision_budget")

        ticks = iter([0.0] + [1.0] * 20)
        with mock.patch(
            "planner.time.monotonic",
            side_effect=lambda: next(ticks),
        ):
            unenforced = Planner().plan(
                make_state(),
                performance_budget={
                    "planner_decision_ms": 0.001,
                    "enforce_degraded": False,
                },
            )
        self.assertIsNotNone(unenforced)
        self.assertFalse(unenforced.degraded)
        self.assertEqual(unenforced.fallback_reason, "")

    def test_degraded_fallback_never_bypasses_budget_or_evidence(self):
        denied = Planner().plan(
            make_state(),
            graph_degraded=True,
            budget=budget_status(remaining=0),
        )
        self.assertIsNone(denied)
        denied_budget = Planner().plan(
            make_state(),
            performance_budget=ForcedPlannerBudget(),
            budget=budget_status(remaining=0),
        )
        self.assertIsNone(denied_budget)

    def test_missing_cost_degrades_greedy_and_keeps_no_path_audit(self):
        calls = []

        def missing_cost(edge):
            calls.append(edge.id)
            return None

        plan = Planner().plan(
            make_state(),
            graph=simple_graph(),
            goal=make_goal(),
            source_id="s",
            cost_provider=missing_cost,
            path_engine=make_engine(),
            path_k=2,
        )
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.fallback_reason, "cost_unavailable")
        self.assertFalse(plan.graph_degraded)
        self.assertIsNone(plan.decision_rationale.path)
        self.assertIsNotNone(plan.decision_rationale.path_search)
        self.assertEqual(
            plan.decision_rationale.path_search.status,
            "no_path",
        )
        self.assertTrue(
            any(
                item.reason == "cost_unavailable"
                for item in plan.decision_rationale.path_search.pruned
            )
        )
        self.assertTrue(calls)

    def test_cost_provider_failure_degrades_greedy(self):
        def broken_provider(edge):
            raise RuntimeError("provider unavailable")

        with self.assertRaises(PathCostEvaluationError) as error:
            search_path(
                simple_graph(),
                goal=make_goal(),
                source_id="s",
                cost_provider=broken_provider,
                engine=make_engine(),
            )
        self.assertIsInstance(error.exception, PathSearchError)

        plan = Planner().plan(
            make_state(),
            graph=simple_graph(),
            goal=make_goal(),
            source_id="s",
            cost_provider=broken_provider,
            path_engine=make_engine(),
            path_k=2,
        )
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.fallback_reason, "cost_unavailable")
        self.assertIsNone(plan.decision_rationale.path_search)

    def test_path_limit_exceeded_degrades_without_incomplete_path(self):
        plan = Planner().plan(
            make_state(),
            graph=simple_graph(),
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(SIMPLE_WEIGHTS),
            path_engine=make_engine(),
            path_k=2,
            path_limits={"max_expansions": 1},
        )
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.fallback_reason, "path_limit_exceeded")
        self.assertIsNone(plan.decision_rationale.path)
        self.assertEqual(
            plan.decision_rationale.path_search.status,
            "limit_exceeded",
        )

    def test_invalid_metadata_maps_to_closed_fallback_reason(self):
        from action_registry import ActionRegistry, ActionSpec

        registry = ActionRegistry(
            [
                ActionSpec(
                    "value.action",
                    1,
                    "PASSIVE",
                    "bad value metadata",
                    metadata={"expected_value": "not-a-number"},
                )
            ]
        )
        plan = Planner(registry).plan(make_state())
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.fallback_reason, "invalid_value_metadata")
        self.assertEqual(
            plan.decision_rationale.fallback_reason,
            "invalid_value_metadata",
        )

    def test_graph_degraded_plan_is_deterministic(self):
        first = Planner().plan(make_state(), graph_degraded=True)
        second = Planner().plan(make_state(), graph_degraded=True)
        self.assertIsNotNone(first)
        self.assertEqual(first.to_dict(), second.to_dict())


class FallbackRationaleCompatibilityTests(unittest.TestCase):
    def test_fallback_fields_roundtrip(self):
        rationale = make_rationale(
            degraded=True,
            fallback_reason="graph_degraded",
            graph_degraded=True,
        )
        payload = rationale.to_dict()
        self.assertEqual(payload["version"], DECISION_RATIONALE_VERSION)
        self.assertEqual(payload["fallback_reason"], "graph_degraded")
        self.assertTrue(payload["graph_degraded"])
        restored = DecisionRationale.from_value(payload)
        self.assertEqual(restored.to_json(), rationale.to_json())

    def test_version_1_0_payload_remains_readable(self):
        payload = make_rationale().to_dict()
        payload["version"] = "1.0"
        payload.pop("fallback_reason", None)
        payload.pop("graph_degraded", None)
        legacy = DecisionRationale.from_value(payload)
        self.assertEqual(legacy.version, "1.0")
        self.assertEqual(legacy.fallback_reason, "")
        self.assertFalse(legacy.graph_degraded)
        self.assertEqual(legacy.to_dict()["version"], "1.0")

    def test_invalid_fallback_fields_fail_closed(self):
        with self.assertRaises(DecisionRationaleError):
            make_rationale(degraded=True, fallback_reason="unknown")
        with self.assertRaises(DecisionRationaleError):
            make_rationale(degraded=False, fallback_reason="graph_degraded")
        with self.assertRaises(DecisionRationaleError):
            make_rationale(degraded=False, graph_degraded=True)
        with self.assertRaises(DecisionRationaleError):
            make_rationale(
                degraded=True,
                graph_degraded="yes",
            )


if __name__ == "__main__":
    unittest.main()
