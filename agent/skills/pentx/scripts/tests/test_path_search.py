#!/usr/bin/env python3
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from asset_graph import AssetGraph
from dynamic_cost import (
    CostInputs,
    CostUnavailableError,
    DynamicCostEngine,
    DynamicCostError,
    DynamicCostPolicy,
)
from goal_selectors import GoalSelector
from path_search import (
    AUTO_ALGORITHM,
    ASTAR_ALGORITHM,
    DEFAULT_K,
    DEFAULT_MAX_EXPANSIONS,
    DEFAULT_MAX_HOPS,
    DIJKSTRA_ALGORITHM,
    K_SHORTEST_ALGORITHM,
    MAX_EXPANSION_LIMIT,
    MAX_K,
    PATH_SEARCH_VERSION,
    PathSearchError,
    PathSearchLimits,
    PathSearchResult,
    PathStep,
    PrunedEdge,
    SearchPath,
    search_path,
)


TIMESTAMP = "2026-12-22T12:00:00Z"
EVENT_HASH = "sha256:" + "a" * 64


def node_payload(node_id, node_type="Host", confidence=0.8):
    return {
        "id": node_id,
        "type": node_type,
        "version": 1,
        "confidence": confidence,
        "source": "test",
        "labels": [],
        "properties": {},
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP,
        "observed_at": TIMESTAMP,
        "trust": 1.0,
        "provenance": [],
        "signals": [],
        "conflict_state": "none",
        "evidence_ids": [],
        "invalidated": False,
        "invalidated_at": "",
        "invalidated_by": "",
        "invalidated_reason": "",
        "superseded_by": "",
    }


def edge_payload(edge_id, from_id, to_id, confidence=0.8):
    return {
        "id": edge_id,
        "from": from_id,
        "to": to_id,
        "type": "related_to",
        "dimension": "contextual",
        "version": 1,
        "confidence": confidence,
        "source": "test",
        "labels": [],
        "properties": {},
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP,
        "observed_at": TIMESTAMP,
        "trust": 1.0,
        "provenance": [],
        "signals": [],
        "conflict_state": "none",
        "evidence_ids": [],
        "invalidated": False,
        "invalidated_at": "",
        "invalidated_by": "",
        "invalidated_reason": "",
        "superseded_by": "",
    }


def make_graph(nodes, edges, *, graph_version=1):
    node_items = []
    for node in nodes:
        if isinstance(node, dict):
            node_items.append(node)
        elif isinstance(node, tuple):
            node_items.append(node_payload(*node))
        else:
            node_items.append(node_payload(node))
    edge_items = []
    for edge in edges:
        if isinstance(edge, dict):
            edge_items.append(edge)
        elif isinstance(edge, tuple):
            edge_items.append(edge_payload(*edge))
        else:
            edge_items.append(edge_payload(edge))
    snapshot = {
        "schema_version": 1,
        "mission_id": "path-search-test",
        "graph_version": graph_version,
        "last_event_hash": EVENT_HASH,
        "policy_version": "1.0",
        "nodes": node_items,
        "edges": edge_items,
    }
    return AssetGraph.from_snapshot(snapshot)


def simple_graph():
    nodes = [
        node_payload("s", "Host"),
        node_payload("a", "Host"),
        node_payload("b", "Host"),
        node_payload("t", "Service"),
    ]
    edges = [
        edge_payload("e-sa", "s", "a"),
        edge_payload("e-sb", "s", "b"),
        edge_payload("e-at", "a", "t"),
        edge_payload("e-bt", "b", "t"),
        edge_payload("e-st", "s", "t"),
    ]
    return make_graph(nodes, edges)


def weighted_policy(**overrides):
    values = {
        "base_cost": 0.0,
        "exposure_weight": 1.0,
        "path_length_weight": 0.0,
        "resistance_weight": 0.0,
        "uncertainty_weight": 0.0,
        "information_gain_weight": 0.0,
        "impact_weight": 0.0,
        "blast_radius_weight": 0.0,
        "budget_weight": 0.0,
        "tier_weight": 0.0,
        "request_weight": 0.0,
        "destructive_weight": 0.0,
        "minimum_cost": 0.000001,
    }
    values.update(overrides)
    return DynamicCostPolicy(**values)


def make_engine(*, graph_version=1, scope_fingerprint="scope-a", policy=None):
    return DynamicCostEngine(
        policy=policy or weighted_policy(),
        graph_version=graph_version,
        scope_fingerprint=scope_fingerprint,
    )


def make_provider(weights, **overrides):
    values = {
        "tier": 0,
        "confidence": 1.0,
        "tool_available": True,
        "capability_available": True,
    }
    values.update(overrides)

    def provider(edge):
        weight = weights.get(edge.id, 0.01)
        return {
            "action_id": edge.id,
            "exposure": weight,
            **values,
        }

    return provider


def make_goal(
    target_id="t",
    *,
    target_type="Service",
    kind="map_service",
    selector_id="goal-1",
    max_risk_tier=3,
):
    return GoalSelector(
        selector_id=selector_id,
        kind=kind,
        target_type=target_type,
        target_id=target_id,
        max_risk_tier=max_risk_tier,
    )


SIMPLE_WEIGHTS = {
    "e-sa": 0.2,
    "e-sb": 0.6,
    "e-at": 0.2,
    "e-bt": 0.1,
    "e-st": 1.0,
}


def search_simple(**overrides):
    graph = overrides.pop("graph", None) or simple_graph()
    values = {
        "graph": graph,
        "goal": make_goal(),
        "source_id": "s",
        "cost_provider": make_provider(SIMPLE_WEIGHTS),
        "engine": make_engine(),
    }
    values.update(overrides)
    return search_path(**values)


class BrokenEvaluateEngine(DynamicCostEngine):
    def evaluate(self, inputs, *, now=None):
        raise DynamicCostError("boom")


class WrongVersionEngine(DynamicCostEngine):
    def evaluate(self, inputs, *, now=None):
        estimate = super().evaluate(inputs, now=now)
        return type(estimate)(
            action_id=estimate.action_id,
            cost=estimate.cost,
            breakdown=estimate.breakdown,
            inputs=estimate.inputs,
            policy_version="9.9",
            graph_version=estimate.graph_version,
            scope_fingerprint=estimate.scope_fingerprint,
        )


class PathSearchLimitsTests(unittest.TestCase):
    def test_defaults_roundtrip_and_custom_limits(self):
        limits = PathSearchLimits()
        self.assertEqual(limits.max_expansions, DEFAULT_MAX_EXPANSIONS)
        self.assertEqual(limits.max_hops, DEFAULT_MAX_HOPS)
        self.assertEqual(limits.min_confidence, 0.0)
        self.assertIsNone(limits.max_total_cost)
        self.assertEqual(PathSearchLimits.from_value(None), limits)
        self.assertEqual(PathSearchLimits.from_value(limits), limits)
        custom = PathSearchLimits.from_value(
            {
                "max_expansions": 50,
                "max_hops": 12,
                "min_confidence": 0.5,
                "max_total_cost": 1.25,
            }
        )
        self.assertEqual(custom.max_expansions, 50)
        self.assertEqual(custom.max_hops, 12)
        self.assertEqual(custom.min_confidence, 0.5)
        self.assertEqual(custom.max_total_cost, 1.25)
        self.assertEqual(
            custom.to_dict(),
            {
                "max_expansions": 50,
                "max_hops": 12,
                "min_confidence": 0.5,
                "max_total_cost": 1.25,
            },
        )
        self.assertIsNone(limits.to_dict()["max_total_cost"])

    def test_limits_fail_closed_on_invalid_values(self):
        invalid = (
            {"max_expansions": 0},
            {"max_expansions": MAX_EXPANSION_LIMIT + 1},
            {"max_expansions": True},
            {"max_expansions": 1.0},
            {"max_hops": -1},
            {"max_hops": DEFAULT_MAX_HOPS + 1},
            {"max_hops": False},
            {"min_confidence": -0.1},
            {"min_confidence": 1.1},
            {"min_confidence": float("nan")},
            {"min_confidence": True},
            {"min_confidence": "0.5"},
            {"max_total_cost": -1.0},
            {"max_total_cost": float("inf")},
            {"max_total_cost": float("nan")},
            {"max_total_cost": True},
            {"max_total_cost": "1"},
        )
        for values in invalid:
            with self.subTest(values=values):
                with self.assertRaises(PathSearchError):
                    PathSearchLimits.from_value(values)
        for value in ("bad", [], 1, object()):
            with self.subTest(value=value):
                with self.assertRaises(PathSearchError):
                    PathSearchLimits.from_value(value)
        with self.assertRaises(PathSearchError) as error:
            PathSearchLimits.from_value({"unknown": 1})
        self.assertIn("unknown path search limit field", str(error.exception))


class PathSearchValueTests(unittest.TestCase):
    def test_step_path_pruned_and_result_serialization(self):
        step = PathStep(
            edge_id="e1",
            from_id="s",
            to_id="t",
            action_id="act-1",
            cost=0.25,
            tier=1,
            confidence=0.75,
        )
        self.assertEqual(
            step.to_dict(),
            {
                "edge_id": "e1",
                "from_id": "s",
                "to_id": "t",
                "action_id": "act-1",
                "cost": 0.25,
                "tier": 1,
                "confidence": 0.75,
            },
        )
        path = SearchPath(
            node_ids=("s", "t"),
            edge_ids=("e1",),
            steps=(step,),
            total_cost=0.25,
        )
        self.assertEqual(path.hops, 1)
        self.assertEqual(
            path.to_dict(),
            {
                "node_ids": ["s", "t"],
                "edge_ids": ["e1"],
                "steps": [step.to_dict()],
                "total_cost": 0.25,
                "hops": 1,
            },
        )
        pruned = PrunedEdge(edge_id="e2", reason="risk_tier_exceeded")
        self.assertEqual(
            pruned.to_dict(),
            {"edge_id": "e2", "reason": "risk_tier_exceeded"},
        )
        result = PathSearchResult(
            status="found",
            goal=make_goal(),
            algorithm=DIJKSTRA_ALGORITHM,
            paths=(path,),
            pruned=(pruned, pruned),
            expansions=2,
            graph_version="1",
            policy_version="1.0",
            scope_fingerprint="scope-a",
        )
        self.assertTrue(result.found)
        self.assertEqual(result.path, path)
        self.assertEqual(result.alternatives, ())
        payload = result.to_dict()
        self.assertEqual(payload["version"], PATH_SEARCH_VERSION)
        self.assertEqual(payload["status"], "found")
        self.assertEqual(payload["path"], path.to_dict())
        self.assertEqual(payload["alternatives"], [])
        self.assertEqual(payload["pruned"], [pruned.to_dict()])
        self.assertFalse(payload["degraded"])
        self.assertEqual(payload["goal"]["selector_id"], "goal-1")

    def test_value_validation_fails_closed(self):
        with self.assertRaises(PathSearchError):
            PathStep("e", "s", "t", "a", 0.0)
        with self.assertRaises(PathSearchError):
            PathStep("e", "s", "t", "a", -0.1)
        with self.assertRaises(PathSearchError):
            PathStep("e", "s", "t", "a", float("nan"))
        with self.assertRaises(PathSearchError):
            PathStep("e", "s", "t", "a", 0.1, tier=4)
        with self.assertRaises(PathSearchError):
            PathStep("e", "s", "t", "a", 0.1, confidence=1.1)
        with self.assertRaises(PathSearchError):
            PathStep("e", "s", "t", "AKIAIOSFODNN7EXAMPLE", 0.1)
        with self.assertRaises(PathSearchError):
            PrunedEdge("e", "unknown_reason")
        with self.assertRaises(PathSearchError):
            PrunedEdge("", "risk_tier_exceeded")

        step = PathStep("e1", "s", "t", "a", 0.1)
        invalid_paths = (
            ((), (), (), 0.0),
            (("s", "t"), (), (), 0.0),
            (("s", "s"), ("e1",), (step,), 0.1),
            (("s", "t"), ("e1",), (), 0.1),
            (("s", "t"), ("e1",), (step,), 0.2),
            (("s", "t"), ("e1",), ("bad",), 0.1),
            (("x", "t"), ("e1",), (step,), 0.1),
            (("s", "x"), ("e1",), (step,), 0.1),
            (("s", "t"), ("e2",), (step,), 0.1),
            (("s", "t"), ("e1",), (step,), -0.1),
        )
        for node_ids, edge_ids, steps, total_cost in invalid_paths:
            with self.subTest(node_ids=node_ids, edges=edge_ids, total=total_cost):
                with self.assertRaises(PathSearchError):
                    SearchPath(node_ids, edge_ids, steps, total_cost)

        good_path = SearchPath(("s", "t"), ("e1",), (step,), 0.1)
        valid = {
            "status": "found",
            "goal": make_goal(),
            "algorithm": DIJKSTRA_ALGORITHM,
            "paths": (good_path,),
            "graph_version": "1",
            "policy_version": "1.0",
        }
        invalid_results = (
            {**valid, "status": "bad"},
            {**valid, "goal": "bad"},
            {**valid, "algorithm": AUTO_ALGORITHM},
            {**valid, "paths": ()},
            {**valid, "paths": ("bad",)},
            {**valid, "paths": ()},
            {**valid, "status": "no_path", "reason": ""},
            {**valid, "status": "no_path", "reason": "x", "paths": (good_path,)},
            {**valid, "pruned": ("bad",)},
            {**valid, "expansions": -1},
            {**valid, "expansions": True},
            {**valid, "graph_version": ""},
            {**valid, "policy_version": ""},
            {**valid, "scope_fingerprint": "s" * 257},
            {**valid, "degraded": "yes"},
            {**valid, "status": "limit_exceeded", "paths": (), "reason": "limit"},
            {**valid, "degraded": True},
            {**valid, "version": "2.0"},
        )
        for values in invalid_results:
            with self.subTest(values=values):
                with self.assertRaises(PathSearchError):
                    PathSearchResult(**values)
        limited = PathSearchResult(
            status="limit_exceeded",
            goal=make_goal(),
            algorithm=DIJKSTRA_ALGORITHM,
            reason="max_expansions_exceeded",
            degraded=True,
            graph_version="1",
            policy_version="1.0",
        )
        self.assertTrue(limited.degraded)
        self.assertIsNone(limited.path)


class DijkstraAndDeterminismTests(unittest.TestCase):
    def test_optimal_simple_path_and_metadata(self):
        graph = simple_graph()
        before = graph.to_dict()
        result = search_simple(graph=graph)
        self.assertEqual(result.status, "found")
        self.assertTrue(result.found)
        self.assertEqual(result.algorithm, DIJKSTRA_ALGORITHM)
        self.assertEqual(result.graph_version, "1")
        self.assertEqual(result.policy_version, "1.0")
        self.assertEqual(result.scope_fingerprint, "scope-a")
        self.assertFalse(result.degraded)
        self.assertEqual(result.reason, "")
        self.assertEqual(result.pruned, ())
        self.assertEqual(result.alternatives, ())
        path = result.path
        self.assertIsNotNone(path)
        self.assertEqual(path.node_ids, ("s", "a", "t"))
        self.assertEqual(path.edge_ids, ("e-sa", "e-at"))
        self.assertEqual(path.total_cost, 0.4)
        self.assertEqual(path.hops, 2)
        self.assertEqual([step.action_id for step in path.steps], ["e-sa", "e-at"])
        self.assertEqual(graph.to_dict(), before)
        payload = result.to_dict()
        self.assertEqual(payload["path"]["node_ids"], ["s", "a", "t"])
        self.assertEqual(payload["alternatives"], [])

    def test_source_equal_to_target_returns_empty_path(self):
        graph = make_graph(
            [node_payload("s", "Host")],
            [],
        )
        result = search_simple(
            graph=graph,
            goal=make_goal("s", target_type="Host"),
        )
        self.assertTrue(result.found)
        self.assertEqual(result.path.node_ids, ("s",))
        self.assertEqual(result.path.edge_ids, ())
        self.assertEqual(result.path.total_cost, 0.0)
        self.assertEqual(result.path.hops, 0)
        self.assertEqual(result.expansions, 0)

    def test_unreachable_target_returns_no_path(self):
        graph = make_graph(
            [node_payload("s"), node_payload("t", "Service")],
            [edge_payload("e1", "s", "s")],
        )
        result = search_simple(graph=graph, cost_provider=make_provider({"e1": 0.1}))
        self.assertEqual(result.status, "no_path")
        self.assertFalse(result.found)
        self.assertEqual(result.reason, "target_unreachable")
        self.assertEqual(result.paths, ())
        self.assertEqual(result.to_dict()["path"], None)

    def test_equal_cost_ties_are_deterministic_across_graph_order(self):
        nodes = [
            node_payload("s"),
            node_payload("a"),
            node_payload("b"),
            node_payload("t", "Service"),
        ]
        edges = [
            edge_payload("e-sa", "s", "a"),
            edge_payload("e-at", "a", "t"),
            edge_payload("e-sb", "s", "b"),
            edge_payload("e-bt", "b", "t"),
        ]
        weights = {
            "e-sa": 0.2,
            "e-at": 0.2,
            "e-sb": 0.2,
            "e-bt": 0.2,
        }
        first = search_path(
            make_graph(nodes, edges),
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
        )
        second = search_path(
            make_graph(list(reversed(nodes)), list(reversed(edges))),
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
        )
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.path.node_ids, ("s", "a", "t"))
        repeat = search_simple(
            graph=make_graph(nodes, edges),
            cost_provider=make_provider(weights),
        )
        self.assertEqual(first.to_dict(), repeat.to_dict())


class AStarTests(unittest.TestCase):
    def test_astar_matches_dijkstra_with_admissible_heuristic(self):
        graph = make_graph(
            [
                node_payload("s"),
                node_payload("a"),
                node_payload("b"),
                node_payload("t", "Service"),
            ],
            [
                edge_payload("e-sa", "s", "a"),
                edge_payload("e-at", "a", "t"),
                edge_payload("e-sb", "s", "b"),
                edge_payload("e-bt", "b", "t"),
                edge_payload("e-st", "s", "t"),
            ],
        )
        weights = {
            "e-sa": 0.2,
            "e-at": 0.3,
            "e-sb": 0.1,
            "e-bt": 0.1,
            "e-st": 0.6,
        }
        dijkstra = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
            algorithm=DIJKSTRA_ALGORITHM,
        )
        heuristic_values = {"s": 0.2, "a": 0.3, "b": 0.1, "t": 0.0}
        astar = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
            algorithm=ASTAR_ALGORITHM,
            heuristic=heuristic_values.__getitem__,
        )
        self.assertEqual(astar.algorithm, ASTAR_ALGORITHM)
        self.assertEqual(astar.status, "found")
        self.assertEqual(
            astar.path.to_dict(),
            dijkstra.path.to_dict(),
        )
        self.assertLessEqual(astar.expansions, dijkstra.expansions)
        auto = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
            heuristic=heuristic_values.__getitem__,
        )
        self.assertEqual(auto.algorithm, ASTAR_ALGORITHM)
        self.assertEqual(auto.path.to_dict(), astar.path.to_dict())

    def test_invalid_heuristics_fail_closed(self):
        bad_heuristics = (
            lambda node_id: -0.1,
            lambda node_id: float("nan"),
            lambda node_id: float("inf"),
            lambda node_id: "bad",
            lambda node_id: True,
            lambda node_id: 1 / 0,
        )
        for heuristic in bad_heuristics:
            with self.subTest(heuristic=heuristic):
                with self.assertRaises(PathSearchError):
                    search_simple(
                        algorithm=ASTAR_ALGORITHM,
                        heuristic=heuristic,
                    )
        with self.assertRaises(PathSearchError):
            search_simple(
                algorithm=ASTAR_ALGORITHM,
                heuristic=lambda node_id: 0.1 if node_id == "t" else 0.0,
            )
        with self.assertRaises(PathSearchError):
            search_simple(algorithm=ASTAR_ALGORITHM)
        with self.assertRaises(PathSearchError):
            search_simple(algorithm=DIJKSTRA_ALGORITHM, heuristic=lambda node_id: 0.0)
        with self.assertRaises(PathSearchError):
            search_simple(algorithm=ASTAR_ALGORITHM, heuristic="bad")
        with self.assertRaises(PathSearchError):
            search_simple(k=2, heuristic=lambda node_id: 0.0)


class KShortestTests(unittest.TestCase):
    def test_k_shortest_returns_ordered_distinct_simple_paths(self):
        graph = make_graph(
            [
                node_payload("s"),
                node_payload("a"),
                node_payload("b"),
                node_payload("c"),
                node_payload("t", "Service"),
            ],
            [
                edge_payload("e-sa", "s", "a"),
                edge_payload("e-at", "a", "t"),
                edge_payload("e-sb", "s", "b"),
                edge_payload("e-bt", "b", "t"),
                edge_payload("e-st", "s", "t"),
                edge_payload("e-sc", "s", "c"),
                edge_payload("e-ct", "c", "t"),
            ],
        )
        weights = {
            "e-sa": 0.1,
            "e-at": 0.1,
            "e-sb": 0.2,
            "e-bt": 0.2,
            "e-st": 0.5,
            "e-sc": 0.3,
            "e-ct": 0.3,
        }
        result = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
            algorithm=K_SHORTEST_ALGORITHM,
            k=3,
        )
        self.assertEqual(result.status, "found")
        self.assertEqual(result.algorithm, K_SHORTEST_ALGORITHM)
        self.assertEqual(len(result.paths), 3)
        self.assertEqual(len(result.alternatives), 2)
        costs = [path.total_cost for path in result.paths]
        self.assertEqual(costs, [0.2, 0.4, 0.5])
        self.assertEqual(result.path.node_ids, ("s", "a", "t"))
        self.assertEqual(result.alternatives[0].node_ids, ("s", "b", "t"))
        self.assertEqual(result.alternatives[1].node_ids, ("s", "t"))
        self.assertEqual(len(set(costs)), len(costs))
        for path in result.paths:
            self.assertEqual(len(path.node_ids), len(set(path.node_ids)))
        all_paths = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
            algorithm=K_SHORTEST_ALGORITHM,
            k=MAX_K,
        )
        self.assertEqual(len(all_paths.paths), 4)
        first_two = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
            k=2,
        )
        self.assertEqual(first_two.algorithm, K_SHORTEST_ALGORITHM)
        self.assertEqual(len(first_two.paths), 2)
        self.assertEqual(first_two.paths[0].total_cost, 0.2)

    def test_k_shortest_handles_parallel_edges(self):
        graph = make_graph(
            [node_payload("s"), node_payload("a"), node_payload("t", "Service")],
            [
                edge_payload("e-sa-1", "s", "a"),
                edge_payload("e-sa-2", "s", "a"),
                edge_payload("e-at", "a", "t"),
            ],
        )
        result = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(
                {"e-sa-1": 0.1, "e-sa-2": 0.2, "e-at": 0.1}
            ),
            engine=make_engine(),
            algorithm=K_SHORTEST_ALGORITHM,
            k=2,
        )
        self.assertEqual(len(result.paths), 2)
        self.assertEqual(result.paths[0].edge_ids, ("e-sa-1", "e-at"))
        self.assertEqual(result.paths[1].edge_ids, ("e-sa-2", "e-at"))

    def test_k_shortest_single_path_and_k_without_enough_alternatives(self):
        graph = make_graph(
            [node_payload("s"), node_payload("t", "Service")],
            [edge_payload("e-st", "s", "t")],
        )
        result = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider({"e-st": 0.2}),
            engine=make_engine(),
            algorithm=K_SHORTEST_ALGORITHM,
            k=MAX_K,
        )
        self.assertTrue(result.found)
        self.assertEqual(len(result.paths), 1)
        self.assertEqual(result.alternatives, ())


class PruningAndLimitTests(unittest.TestCase):
    def test_risk_tier_prunes_before_cost_evaluation(self):
        calls = []

        def provider(edge):
            calls.append(edge.id)
            return CostInputs(action_id="act", tier=2, exposure=0.1)

        result = search_simple(
            goal=make_goal(max_risk_tier=1),
            cost_provider=provider,
        )
        self.assertEqual(result.status, "no_path")
        self.assertEqual(result.reason, "risk_tier_exceeded")
        self.assertEqual(
            [item.to_dict() for item in result.pruned],
            [
                {"edge_id": "e-sa", "reason": "risk_tier_exceeded"},
                {"edge_id": "e-sb", "reason": "risk_tier_exceeded"},
                {"edge_id": "e-st", "reason": "risk_tier_exceeded"},
            ],
        )
        self.assertEqual(calls[0], "e-sa")
        self.assertEqual(result.graph_version, "1")

    def test_confidence_capability_tool_and_cost_unavailability_prune(self):
        cases = (
            ("confidence_below_min", make_provider(SIMPLE_WEIGHTS, confidence=0.2), PathSearchLimits(min_confidence=0.5)),
            ("capability_unavailable", make_provider(SIMPLE_WEIGHTS, capability_available=False), PathSearchLimits()),
            ("tool_unavailable", make_provider(SIMPLE_WEIGHTS, tool_available=False), PathSearchLimits()),
            ("cost_unavailable", lambda edge: None, PathSearchLimits()),
        )
        for reason, provider, limits in cases:
            with self.subTest(reason=reason):
                result = search_simple(
                    cost_provider=provider,
                    limits=limits,
                )
                self.assertEqual(result.status, "no_path")
                self.assertEqual(result.reason, reason)
                self.assertTrue(result.pruned)
                self.assertTrue(all(item.reason == reason for item in result.pruned))

        def unavailable(edge):
            raise CostUnavailableError("no cost", reason="weird_reason")

        result = search_simple(cost_provider=unavailable)
        self.assertEqual(result.reason, "cost_unavailable")
        self.assertEqual(
            {item.reason for item in result.pruned},
            {"cost_unavailable"},
        )

    def test_mixed_pruning_reason_is_aggregated(self):
        graph = make_graph(
            [node_payload("s"), node_payload("a"), node_payload("t", "Service")],
            [edge_payload("e-sa", "s", "a"), edge_payload("e-sb", "s", "a")],
        )
        weights = {"e-sa": 0.1, "e-sb": 0.1}
        provider = make_provider(weights, tier=2)
        result = search_simple(graph=graph, goal=make_goal(max_risk_tier=0), cost_provider=provider)
        self.assertEqual(result.status, "no_path")
        self.assertEqual(result.reason, "risk_tier_exceeded")
        graph2 = make_graph(
            [node_payload("s"), node_payload("a"), node_payload("t", "Service")],
            [
                edge_payload("e-sa", "s", "a"),
                edge_payload("e-st", "s", "t"),
            ],
        )
        def mixed_provider(edge):
            if edge.id == "e-sa":
                return None
            return CostInputs(action_id="act", tier=2, exposure=0.1)

        result2 = search_path(
            graph2,
            goal=make_goal(max_risk_tier=0),
            source_id="s",
            cost_provider=mixed_provider,
            engine=make_engine(),
        )
        self.assertEqual(result2.status, "no_path")
        self.assertEqual(result2.reason, "all_paths_pruned")
        self.assertEqual(
            [item.to_dict() for item in result2.pruned],
            [
                {"edge_id": "e-sa", "reason": "cost_unavailable"},
                {"edge_id": "e-st", "reason": "risk_tier_exceeded"},
            ],
        )

    def test_path_limits_prune_hops_and_total_cost(self):
        graph = make_graph(
            [node_payload("s"), node_payload("a"), node_payload("t", "Service")],
            [edge_payload("e-sa", "s", "a"), edge_payload("e-at", "a", "t")],
        )
        weights = {"e-sa": 0.2, "e-at": 0.2}
        hops_result = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
            limits=PathSearchLimits(max_hops=1),
        )
        self.assertEqual(hops_result.status, "no_path")
        self.assertEqual(hops_result.reason, "max_hops_exceeded")
        self.assertEqual(
            [item.to_dict() for item in hops_result.pruned],
            [{"edge_id": "e-at", "reason": "max_hops_exceeded"}],
        )
        cost_result = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(weights),
            engine=make_engine(),
            limits=PathSearchLimits(max_total_cost=0.3),
        )
        self.assertEqual(cost_result.status, "no_path")
        self.assertEqual(cost_result.reason, "max_total_cost_exceeded")
        self.assertEqual(
            [item.to_dict() for item in cost_result.pruned],
            [{"edge_id": "e-at", "reason": "max_total_cost_exceeded"}],
        )

    def test_expansion_limit_returns_degraded_result(self):
        graph = make_graph(
            [
                node_payload("s"),
                node_payload("a"),
                node_payload("b"),
                node_payload("t", "Service"),
            ],
            [
                edge_payload("e-sa", "s", "a"),
                edge_payload("e-ab", "a", "b"),
                edge_payload("e-bt", "b", "t"),
            ],
        )
        result = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider({"e-sa": 0.1, "e-ab": 0.1, "e-bt": 0.1}),
            engine=make_engine(),
            limits=PathSearchLimits(max_expansions=2),
        )
        self.assertEqual(result.status, "limit_exceeded")
        self.assertTrue(result.degraded)
        self.assertEqual(result.reason, "max_expansions_exceeded")
        self.assertEqual(result.paths, ())
        self.assertEqual(result.expansions, 2)
        self.assertTrue(result.to_dict()["degraded"])

    def test_k_shortest_expansion_limit_is_bounded(self):
        graph = make_graph(
            [
                node_payload("s"),
                node_payload("a"),
                node_payload("b"),
                node_payload("t", "Service"),
            ],
            [
                edge_payload("e-sa", "s", "a"),
                edge_payload("e-at", "a", "t"),
                edge_payload("e-sb", "s", "b"),
                edge_payload("e-bt", "b", "t"),
            ],
        )
        result = search_path(
            graph,
            goal=make_goal(),
            source_id="s",
            cost_provider=make_provider(
                {"e-sa": 0.1, "e-at": 0.1, "e-sb": 0.2, "e-bt": 0.2}
            ),
            engine=make_engine(),
            algorithm=K_SHORTEST_ALGORITHM,
            k=2,
            limits=PathSearchLimits(max_expansions=2),
        )
        self.assertEqual(result.status, "limit_exceeded")
        self.assertTrue(result.degraded)
        self.assertEqual(result.expansions, 2)


class InvalidInputTests(unittest.TestCase):
    def test_invalid_graph_goal_and_endpoints_fail_closed(self):
        graph = simple_graph()
        with self.assertRaises(PathSearchError):
            search_path(
                "not-a-graph",
                goal=make_goal(),
                source_id="s",
                cost_provider=make_provider(SIMPLE_WEIGHTS),
            )
        with self.assertRaises(PathSearchError):
            search_simple(goal={"selector_id": "bad"})
        with self.assertRaises(PathSearchError):
            search_simple(source_id="")
        with self.assertRaises(PathSearchError):
            search_simple(source_id="missing")
        with self.assertRaises(PathSearchError):
            search_simple(goal=make_goal("missing"))
        with self.assertRaises(PathSearchError):
            search_simple(goal=make_goal(target_type="Host"))

    def test_invalid_algorithm_k_engine_and_provider_fail_closed(self):
        graph = simple_graph()
        base = {
            "graph": graph,
            "goal": make_goal(),
            "source_id": "s",
            "cost_provider": make_provider(SIMPLE_WEIGHTS),
            "engine": make_engine(),
        }
        for overrides in (
            {"algorithm": "bogus"},
            {"algorithm": 1},
            {"k": 0},
            {"k": MAX_K + 1},
            {"k": True},
            {"limits": "bad"},
            {"heuristic": "bad"},
            {"cost_provider": "bad"},
            {"engine": "bad"},
            {"engine": make_engine(graph_version=2)},
            {"algorithm": DIJKSTRA_ALGORITHM, "k": 2},
            {"algorithm": ASTAR_ALGORITHM, "k": 2, "heuristic": lambda node_id: 0.0},
        ):
            with self.subTest(overrides=overrides):
                values = dict(base)
                values.update(overrides)
                with self.assertRaises(PathSearchError):
                    search_path(**values)

    def test_cost_provider_and_engine_errors_fail_closed_without_secrets(self):
        graph = simple_graph()
        secret = "AKIAIOSFODNN7EXAMPLE"

        def raising_provider(edge):
            raise RuntimeError("provider failure")

        def secret_provider(edge):
            return CostInputs(action_id=secret, exposure=0.1)

        def invalid_provider(edge):
            return {"action_id": "act", "exposure": 2.0}

        cases = (
            raising_provider,
            invalid_provider,
            secret_provider,
        )
        for provider in cases:
            with self.subTest(provider=provider):
                with self.assertRaises(PathSearchError) as error:
                    search_simple(cost_provider=provider)
                self.assertNotIn(secret, str(error.exception))

        with self.assertRaises(PathSearchError):
            search_simple(engine=BrokenEvaluateEngine(
                policy=weighted_policy(),
                graph_version=1,
                scope_fingerprint="scope-a",
            ))
        with self.assertRaises(PathSearchError):
            search_simple(engine=WrongVersionEngine(
                policy=weighted_policy(),
                graph_version=1,
                scope_fingerprint="scope-a",
            ))

    def test_cost_provider_may_return_cost_inputs_instance(self):
        result = search_simple(
            cost_provider=lambda edge: CostInputs(
                action_id="act",
                exposure=SIMPLE_WEIGHTS[edge.id],
            )
        )
        self.assertTrue(result.found)
        self.assertEqual(result.path.total_cost, 0.4)
        self.assertEqual(result.path.steps[0].action_id, "act")

    def test_inactive_target_edge_is_pruned(self):
        graph = simple_graph()
        # AssetGraph invariants prevent active edges to inactive nodes; use a
        # wrapper only to exercise the defensive branch without mutating it.
        original_get_node = graph.get_node
        target_checks = {"count": 0}

        def fake_get_node(node_id, **kwargs):
            if node_id == "t":
                target_checks["count"] += 1
                if target_checks["count"] > 1:
                    raise KeyError("inactive")
            return original_get_node(node_id, **kwargs)

        graph.get_node = fake_get_node
        try:
            result = search_simple(graph=graph)
        finally:
            graph.get_node = original_get_node
        self.assertEqual(result.status, "no_path")
        self.assertEqual(
            {item.reason for item in result.pruned},
            {"target_inactive"},
        )


class LargeGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        count = 600
        nodes = [node_payload(f"n{index:04d}") for index in range(count - 1)]
        nodes.append(node_payload(f"n{count - 1:04d}", "Service"))
        edges = []
        for index in range(count - 1):
            edges.append(
                edge_payload(
                    f"c{index:04d}",
                    f"n{index:04d}",
                    f"n{index + 1:04d}",
                )
            )
        for index in range(count - 2):
            edges.append(
                edge_payload(
                    f"j{index:04d}",
                    f"n{index:04d}",
                    f"n{index + 2:04d}",
                )
            )
        cls.graph = make_graph(nodes, edges)
        cls.target = f"n{count - 1:04d}"

    def test_large_graph_returns_optimal_path_and_enforces_limit(self):
        def provider(edge):
            exposure = 0.001 if edge.id.startswith("c") else 0.005
            return CostInputs(action_id="step", exposure=exposure)

        goal = make_goal(self.target)
        result = search_path(
            self.graph,
            goal=goal,
            source_id="n0000",
            cost_provider=provider,
            engine=make_engine(),
        )
        self.assertTrue(result.found)
        self.assertEqual(result.path.hops, 599)
        self.assertEqual(result.path.total_cost, 0.599)
        self.assertEqual(result.expansions, 600)
        self.assertEqual(result.path.node_ids[0], "n0000")
        self.assertEqual(result.path.node_ids[-1], self.target)

        limited = search_path(
            self.graph,
            goal=goal,
            source_id="n0000",
            cost_provider=provider,
            engine=make_engine(),
            limits=PathSearchLimits(max_expansions=25),
        )
        self.assertEqual(limited.status, "limit_exceeded")
        self.assertTrue(limited.degraded)
        self.assertEqual(limited.expansions, 25)
        self.assertEqual(limited.reason, "max_expansions_exceeded")


if __name__ == "__main__":
    unittest.main()
