#!/usr/bin/env python3
from __future__ import annotations

import json
import math
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from action_executor import ActionExecutor
from action_journal import ActionJournal, DECISION_EVENT, SETTLEMENT_EVENT
from action_registry import ActionRegistry
from decision_rationale import (
    DECISION_RATIONALE_VERSION,
    DecisionRationale,
    DecisionRationaleError,
    RejectedAlternative,
    decision_rationale_payload,
)
from mission_trace import MissionTrace
from path_search import (
    PathSearchError,
    PathSearchResult,
    PathStep,
    SearchPath,
    search_path,
)
from planner import Planner
from run_context import PhaseAuthorization
from test_path_search import (
    SIMPLE_WEIGHTS,
    make_engine,
    make_goal,
    make_graph,
    make_provider,
    node_payload,
    search_simple,
    simple_graph,
)


def make_state(completed=()):
    return SimpleNamespace(
        target="https://example.com",
        completed_actions=list(completed),
        safe_mode=False,
        no_exploit=False,
    )


def make_step(edge_id, from_id, to_id, action_id, cost, tier=0, confidence=1.0):
    return PathStep(
        edge_id=edge_id,
        from_id=from_id,
        to_id=to_id,
        action_id=action_id,
        cost=cost,
        tier=tier,
        confidence=confidence,
    )


def make_path(nodes, edge_ids, costs, *, action_prefix="act", tiers=None, confidences=None):
    steps = []
    for index, (edge_id, cost) in enumerate(zip(edge_ids, costs)):
        steps.append(
            make_step(
                edge_id,
                nodes[index],
                nodes[index + 1],
                f"{action_prefix}-{index}",
                cost,
                tier=(tiers[index] if tiers else 0),
                confidence=(
                    confidences[index] if confidences else 1.0
                ),
            )
        )
    return SearchPath(
        node_ids=tuple(nodes),
        edge_ids=tuple(edge_ids),
        steps=tuple(steps),
        total_cost=round(sum(costs), 6),
    )


class DecisionRationaleModelTests(unittest.TestCase):
    def _action_rationale(self, *, alternatives=None):
        if alternatives is None:
            alternatives = (
                RejectedAlternative(
                    action_id="b",
                    reason="lower_expected_value",
                    target="https://example.com",
                    expected_cost=0.2,
                    expected_value=0.2,
                    tier=1,
                    min_confidence=0.3,
                    reservation={"requests": 2},
                ),
            )
        return DecisionRationale(
            action_id="a",
            target="https://example.com",
            expected_cost=0.2,
            expected_value=0.5,
            tier=1,
            min_confidence=0.3,
            reservation={"requests": 1, "concurrency": 1},
            alternatives=tuple(alternatives),
            rationale="selected a at phase 1; cost=0.200000; value=0.500000",
        )

    def test_action_rationale_is_deterministic_and_roundtrips(self):
        rationale = self._action_rationale()
        payload = rationale.to_dict()

        self.assertEqual(payload["version"], DECISION_RATIONALE_VERSION)
        self.assertEqual(payload["action_id"], "a")
        self.assertEqual(payload["alternatives"][0]["reason"], "lower_expected_value")
        self.assertIsNone(payload["goal"])
        self.assertIsNone(payload["path"])
        self.assertIsNone(payload["path_search"])
        self.assertFalse(payload["degraded"])
        self.assertEqual(rationale.to_json(), rationale.to_json())
        self.assertEqual(json.loads(rationale.to_json()), payload)
        self.assertIn('"action_id":"a"', rationale.to_json())
        self.assertEqual(DecisionRationale.from_value(payload), rationale)
        self.assertEqual(
            decision_rationale_payload({"decision_rationale": payload}),
            payload,
        )
        self.assertIsNone(decision_rationale_payload({}))

    def test_action_rationale_rejects_unknown_or_missing_content(self):
        rationale = self._action_rationale()
        payload = rationale.to_dict()
        unknown = dict(payload)
        unknown["unexpected"] = True
        with self.assertRaises(DecisionRationaleError):
            DecisionRationale.from_value(unknown)
        missing = dict(payload)
        del missing["alternatives"]
        with self.assertRaises(DecisionRationaleError):
            DecisionRationale.from_value(missing)
        unsupported = dict(payload)
        unsupported["version"] = "2.0"
        with self.assertRaises(DecisionRationaleError):
            DecisionRationale.from_value(unsupported)
        with self.assertRaises(DecisionRationaleError):
            self._action_rationale(alternatives=())
        with self.assertRaises(DecisionRationaleError):
            RejectedAlternative(action_id="b", reason="not-a-real-reason")
        bad_reservation = dict(payload)
        bad_reservation["reservation"] = {"requests": math.nan}
        with self.assertRaises(DecisionRationaleError):
            DecisionRationale.from_value(bad_reservation)

    def test_action_alternative_reason_must_match_selected_metrics(self):
        with self.assertRaises(DecisionRationaleError):
            self._action_rationale(
                alternatives=(
                    RejectedAlternative(
                        action_id="b",
                        reason="lower_expected_value",
                        expected_value=0.6,
                    ),
                )
            )
        with self.assertRaises(DecisionRationaleError):
            self._action_rationale(
                alternatives=(
                    RejectedAlternative(
                        action_id="b",
                        reason="higher_risk_at_equal_value",
                        expected_value=0.5,
                        tier=1,
                    ),
                )
            )
        with self.assertRaises(DecisionRationaleError):
            self._action_rationale(
                alternatives=(
                    RejectedAlternative(
                        action_id="b",
                        reason="higher_expected_cost",
                        expected_cost=0.1,
                        expected_value=0.5,
                        tier=1,
                    ),
                )
            )
        with self.assertRaises(DecisionRationaleError):
            self._action_rationale(
                alternatives=(
                    RejectedAlternative(
                        action_id="a",
                        reason="action_id_tie_break",
                        expected_cost=0.2,
                        expected_value=0.5,
                        tier=1,
                    ),
                )
            )
        valid = self._action_rationale(
            alternatives=(
                RejectedAlternative(
                    action_id="b",
                    reason="higher_risk_at_equal_value",
                    expected_value=0.5,
                    tier=2,
                ),
                RejectedAlternative(
                    action_id="c",
                    reason="higher_expected_cost",
                    expected_cost=0.3,
                    expected_value=0.5,
                    tier=1,
                ),
                RejectedAlternative(
                    action_id="d",
                    reason="action_id_tie_break",
                    expected_cost=0.2,
                    expected_value=0.5,
                    tier=1,
                ),
                RejectedAlternative(
                    action_id="halt",
                    reason="no_alternative_feasible",
                ),
            )
        )
        self.assertEqual(len(valid.alternatives), 4)

    def test_path_rationale_roundtrips_with_search_result(self):
        result = search_simple(k=2)
        self.assertTrue(result.found)
        self.assertIsNotNone(result.path)
        path_alternative = result.alternatives[0]
        rationale = DecisionRationale(
            action_id="recon.surface",
            target="https://example.com",
            expected_cost=0.2,
            expected_value=0.5,
            tier=1,
            min_confidence=0.3,
            reservation={"requests": 1},
            alternatives=(
                RejectedAlternative(
                    action_id="act-0",
                    reason="higher_path_cost",
                    path=path_alternative,
                ),
                RejectedAlternative(
                    action_id="halt",
                    reason="no_alternative_feasible",
                ),
            ),
            rationale="selected path s-a-t",
            goal=result.goal,
            path=result.path,
            path_search=result,
        )

        payload = rationale.to_dict()
        self.assertEqual(payload["path"]["node_ids"], ["s", "a", "t"])
        self.assertEqual(payload["path"]["total_cost"], 0.4)
        self.assertEqual(
            payload["path_search"]["status"],
            "found",
        )
        self.assertEqual(
            payload["alternatives"][0]["path"]["node_ids"],
            ["s", "b", "t"],
        )
        self.assertEqual(payload["alternatives"][0]["reason"], "higher_path_cost")
        self.assertEqual(payload["graph_version"], "1")
        self.assertEqual(payload["scope_fingerprint"], "scope-a")
        self.assertEqual(DecisionRationale.from_value(payload), rationale)
        self.assertEqual(
            json.loads(rationale.to_json())["path_search"]["alternatives"][0][
                "node_ids"
            ],
            ["s", "b", "t"],
        )

    def test_path_alternative_reasons_and_non_found_results(self):
        direct = make_path(("s", "t"), ("e1",), (1.0,))
        more_hops = make_path(
            ("s", "a", "t"),
            ("e2", "e3"),
            (0.5, 0.5),
        )
        two_hop = make_path(("s", "a", "t"), ("e2", "e3"), (0.5, 0.5))
        tied = make_path(("s", "b", "t"), ("e4", "e5"), (0.5, 0.5))
        more_hops_rationale = DecisionRationale(
            action_id="a",
            target="t",
            expected_cost=1.0,
            expected_value=0.5,
            tier=0,
            min_confidence=0.0,
            reservation={},
            alternatives=(
                RejectedAlternative(
                    action_id="act-0",
                    reason="more_hops_at_equal_cost",
                    path=more_hops,
                ),
                RejectedAlternative(
                    action_id="halt",
                    reason="no_alternative_feasible",
                ),
            ),
            rationale="selected direct path",
            path=direct,
        )
        self.assertEqual(len(more_hops_rationale.alternatives), 2)

        tie_rationale = DecisionRationale(
            action_id="a",
            target="t",
            expected_cost=1.0,
            expected_value=0.5,
            tier=0,
            min_confidence=0.0,
            reservation={},
            alternatives=(
                RejectedAlternative(
                    action_id="act-0",
                    reason="path_id_tie_break",
                    path=tied,
                ),
            ),
            rationale="selected smallest path identifier",
            path=two_hop,
        )
        self.assertEqual(tie_rationale.alternatives[0].reason, "path_id_tie_break")

        wrong_equal = make_path(("s", "a", "t"), ("e2", "e3"), (0.4, 0.5))
        with self.assertRaises(DecisionRationaleError):
            DecisionRationale(
                action_id="a",
                target="t",
                expected_cost=1.0,
                expected_value=0.5,
                tier=0,
                min_confidence=0.0,
                reservation={},
                alternatives=(
                    RejectedAlternative(
                        action_id="act-0",
                        reason="more_hops_at_equal_cost",
                        path=wrong_equal,
                    ),
                ),
                rationale="invalid equal-cost alternative",
                path=direct,
            )
        with self.assertRaises(DecisionRationaleError):
            DecisionRationale(
                action_id="a",
                target="t",
                expected_cost=1.0,
                expected_value=0.5,
                tier=0,
                min_confidence=0.0,
                reservation={},
                alternatives=(
                    RejectedAlternative(
                        action_id="act-0",
                        reason="higher_path_cost",
                        path=direct,
                    ),
                ),
                rationale="invalid equal-cost higher path",
                path=direct,
            )

        no_path = PathSearchResult(
            status="no_path",
            goal=make_goal(),
            algorithm="k_shortest",
            paths=(),
            reason="no_path",
            expansions=1,
            graph_version="1",
            policy_version="1.0",
            scope_fingerprint="scope-a",
        )
        no_path_rationale = DecisionRationale(
            action_id="a",
            target="t",
            expected_cost=1.0,
            expected_value=0.5,
            tier=0,
            min_confidence=0.0,
            reservation={},
            alternatives=(
                RejectedAlternative(
                    action_id="halt",
                    reason="no_alternative_feasible",
                ),
            ),
            rationale="selected action without a graph path",
            goal=no_path.goal,
            path_search=no_path,
        )
        self.assertIsNone(no_path_rationale.path)
        self.assertEqual(no_path_rationale.path_search.status, "no_path")


class PlannerRationaleIntegrationTests(unittest.TestCase):
    def test_plan_always_contains_decision_rationale(self):
        planner = Planner()
        plan = planner.plan(make_state(), detection_score={"score": 0.25})
        self.assertIsNotNone(plan)
        self.assertIsNotNone(plan.decision_rationale)
        rationale = plan.decision_rationale
        self.assertEqual(rationale.action_id, plan.action_id)
        self.assertEqual(rationale.target, plan.target)
        self.assertTrue(rationale.alternatives)
        self.assertEqual(len(rationale.alternatives), len(plan.alternatives))
        self.assertIn(
            "decision_rationale",
            plan.to_dict(),
        )
        self.assertEqual(
            plan.to_dict()["decision_rationale"],
            rationale.to_dict(),
        )
        self.assertEqual(
            plan.to_dict(),
            planner.plan(make_state(), detection_score={"score": 0.25}).to_dict(),
        )

    def test_plan_attaches_path_search_result_and_alternatives(self):
        planner = Planner()
        graph = simple_graph()
        before = graph.to_dict()
        plan = planner.plan(
            make_state(),
            graph=graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(SIMPLE_WEIGHTS),
            path_engine=make_engine(),
            path_k=2,
        )
        self.assertIsNotNone(plan)
        self.assertEqual(graph.to_dict(), before)
        rationale = plan.decision_rationale
        self.assertIsNotNone(rationale)
        self.assertIsNotNone(rationale.path)
        self.assertIsNotNone(rationale.path_search)
        self.assertEqual(rationale.path.node_ids, ("s", "a", "t"))
        self.assertEqual(rationale.path_search.status, "found")
        self.assertEqual(rationale.goal, make_goal())
        path_rejections = [
            alternative
            for alternative in rationale.alternatives
            if alternative.path is not None
        ]
        self.assertEqual(len(path_rejections), 1)
        self.assertEqual(path_rejections[0].reason, "higher_path_cost")
        self.assertEqual(path_rejections[0].path.node_ids, ("s", "b", "t"))
        self.assertIn("path_status=found", plan.rationale)
        self.assertIn("path_cost=0.400000", plan.rationale)
        self.assertIn("path_hops=2", plan.rationale)
        self.assertIn("path_alternatives=1", plan.rationale)
        self.assertEqual(plan.to_dict()["decision_rationale"], rationale.to_dict())

    def test_plan_preserves_action_selection_when_path_is_missing(self):
        graph = make_graph(
            [node_payload("s", "Host"), node_payload("t", "Service")],
            [],
        )
        plan = Planner().plan(
            make_state(),
            graph=graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(SIMPLE_WEIGHTS),
            path_engine=make_engine(),
            path_k=2,
        )
        self.assertIsNotNone(plan)
        self.assertEqual(plan.action_id, "recon.surface")
        rationale = plan.decision_rationale
        self.assertIsNotNone(rationale)
        self.assertIsNone(rationale.path)
        self.assertIsNotNone(rationale.path_search)
        self.assertEqual(rationale.path_search.status, "no_path")
        self.assertIn("path_status=no_path", plan.rationale)

    def test_plan_propagates_degraded_path_search(self):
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
        self.assertTrue(plan.decision_rationale.degraded)
        self.assertEqual(
            plan.decision_rationale.path_search.status,
            "limit_exceeded",
        )
        self.assertIn("path_status=limit_exceeded", plan.rationale)
        self.assertIn("degraded_fallback", plan.rationale)

    def test_plan_fails_closed_for_incomplete_path_inputs(self):
        with self.assertRaises(PathSearchError):
            Planner().plan(make_state(), graph=simple_graph(), goal=make_goal())
        with self.assertRaises(PathSearchError):
            Planner().plan(
                make_state(),
                graph=simple_graph(),
                goal=make_goal(),
                source_id="s",
            )

    def test_mission_trace_and_action_journal_carry_rationale(self):
        plan = Planner().plan(make_state())
        self.assertIsNotNone(plan)
        expected = plan.decision_rationale.to_dict()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trace = MissionTrace(
                root / "trace.jsonl",
                target="https://example.com",
                goal="RECON",
            )
            state = make_state()
            state.target_profile = {}
            state.coverage = {}
            state.human_authorization = None
            state.human_authorizations = []
            trace.decision(
                iteration=1,
                state=state,
                findings=[],
                action=plan.action,
                plan=plan,
            )
            rows = [
                json.loads(line)
                for line in trace.path.read_text().splitlines()
                if line.strip()
            ]
            decision_rows = [
                row for row in rows if row.get("event") == "decision"
            ]
            self.assertEqual(len(decision_rows), 1)
            self.assertEqual(
                decision_rows[0]["plan"]["decision_rationale"],
                expected,
            )

            class Context:
                base_url = "https://example.com"
                goal = "RECON"

                def for_phase(self, phase):
                    return self

                def authorize_phase(self, action, label=None, *, phase=None, **kwargs):
                    return PhaseAuthorization(True, decision=None)

                def set_directive(self, directive):
                    self.directive = directive

            executor = ActionExecutor(
                "https://example.com",
                root / "out",
                "https://example.com",
                Context(),
            )
            executor._run_phase = lambda spec: None
            journal = ActionJournal(root / "actions.jsonl", mission_id="mission-1")
            executor.set_journal(journal)
            spec = ActionRegistry().get("vuln.assess")
            result = executor.execute(spec, plan=plan)
            self.assertNotEqual(result.status, "halted")
            self.assertEqual(journal.verify(), 2)
            events = journal.replay()
            self.assertEqual(
                [event["event_type"] for event in events],
                [DECISION_EVENT, SETTLEMENT_EVENT],
            )
            for event in events:
                self.assertEqual(
                    event["details"]["decision_rationale"],
                    expected,
                )
            self.assertEqual(
                DecisionRationale.from_value(
                    events[0]["details"]["decision_rationale"]
                ),
                plan.decision_rationale,
            )

            invalid_executor = ActionExecutor(
                "https://example.com",
                root / "out2",
                "https://example.com",
                Context(),
            )
            invalid_executor._run_phase = lambda spec: None
            invalid_journal = ActionJournal(
                root / "invalid-actions.jsonl", mission_id="mission-2"
            )
            invalid_executor.set_journal(invalid_journal)
            failed = invalid_executor.execute(
                spec,
                plan={"decision_rationale": {"action_id": "incomplete"}},
            )
            self.assertTrue(failed.journal_error)
            self.assertEqual(failed.status, "halted")
            self.assertEqual(invalid_journal.verify(), 0)


if __name__ == "__main__":
    unittest.main()
