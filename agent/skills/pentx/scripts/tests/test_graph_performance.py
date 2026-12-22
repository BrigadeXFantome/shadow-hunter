#!/usr/bin/env python3
from __future__ import annotations

import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from asset_graph import AssetGraph
from benchmark_graph import synthetic_snapshot
from graph_events import GraphSecretError
from graph_loader import GraphLoader
from graph_performance import PerformanceBudget, is_termux
from planner import Planner, PlannerCostCache, PlannerPolicy


def planner_state():
    return SimpleNamespace(
        target="https://example.com",
        completed_actions=[],
        safe_mode=False,
        no_exploit=False,
    )


class PerformanceBudgetTests(unittest.TestCase):
    def test_ci_and_termux_defaults(self):
        self.assertFalse(is_termux({}))
        self.assertTrue(is_termux({"TERMUX_VERSION": "0.118"}))
        self.assertTrue(
            is_termux({"PREFIX": "/data/data/com.termux/files/usr"})
        )
        self.assertEqual(
            PerformanceBudget.from_environment({}).graph_load_plan_ms,
            750.0,
        )
        self.assertEqual(
            PerformanceBudget.from_environment(
                {"PREFIX": "/data/data/com.termux/files/usr"}
            ).graph_load_plan_ms,
            1000.0,
        )

    def test_environment_overrides_and_invalid_fallbacks(self):
        budget = PerformanceBudget.from_environment(
            {
                "PENTX_GRAPH_LOAD_PLAN_BUDGET_MS": "750",
                "PENTX_PLANNER_DECISION_BUDGET_MS": "90",
                "PENTX_GATE_DECISION_BUDGET_MS": "15",
                "PENTX_GRAPH_MAX_MEMORY_MB": "256",
            }
        )
        self.assertEqual(budget.graph_load_plan_ms, 750.0)
        self.assertEqual(budget.planner_decision_ms, 90.0)
        self.assertEqual(budget.gate_decision_ms, 15.0)
        self.assertEqual(budget.max_memory_mb, 256.0)

        fallback = PerformanceBudget.from_environment(
            {
                "PENTX_GRAPH_LOAD_PLAN_BUDGET_MS": "not-a-number",
                "PENTX_PLANNER_DECISION_BUDGET_MS": "-5",
                "PENTX_GATE_DECISION_BUDGET_MS": "nan",
                "PENTX_GRAPH_MAX_MEMORY_MB": "0",
            }
        )
        self.assertEqual(fallback.graph_load_plan_ms, 750.0)
        self.assertEqual(fallback.planner_decision_ms, 100.0)
        self.assertEqual(fallback.gate_decision_ms, 20.0)
        self.assertEqual(fallback.max_memory_mb, 512.0)

    def test_invalid_budget_is_rejected(self):
        for kwargs in (
            {"graph_load_plan_ms": 0},
            {"graph_load_plan_ms": -1},
            {"graph_load_plan_ms": float("inf")},
            {"graph_load_plan_ms": True},
            {"graph_load_plan_ms": 500, "max_memory_mb": 0},
        ):
            with self.assertRaises(ValueError):
                PerformanceBudget(**kwargs)

    def test_exceeded_helpers(self):
        budget = PerformanceBudget(graph_load_plan_ms=100.0)
        self.assertEqual(budget.graph_exceeded(60.0, 40.0), (False, ""))
        exceeded, message = budget.graph_exceeded(60.0, 50.0)
        self.assertTrue(exceeded)
        self.assertIn("110.0 ms", message)
        self.assertEqual(budget.planner_exceeded(100.0), (False, ""))
        exceeded, message = budget.planner_exceeded(100.1)
        self.assertTrue(exceeded)
        self.assertIn("100.1 ms", message)
        self.assertIn("graph_load_plan_ms", budget.to_dict())


class PlannerCostCacheTests(unittest.TestCase):
    def test_bounded_lru_eviction_and_ttl(self):
        now = [100.0]
        cache = PlannerCostCache(
            ttl_seconds=10.0,
            max_entries=2,
            clock=lambda: now[0],
        )
        key_a = cache.make_key("a", policy_version="1", graph_version="1")
        key_b = cache.make_key("b", policy_version="1", graph_version="1")
        key_c = cache.make_key("c", policy_version="1", graph_version="1")
        self.assertTrue(cache.put(key_a, 0.5, policy_version="1", graph_version="1"))
        self.assertTrue(cache.put(key_b, 0.6, policy_version="1", graph_version="1"))
        self.assertEqual(cache.get(key_a, policy_version="1", graph_version="1"), 0.5)
        self.assertTrue(cache.put(key_c, 0.7, policy_version="1", graph_version="1"))
        self.assertEqual(cache.evictions, 1)
        self.assertIsNone(cache.get(key_b, policy_version="1", graph_version="1"))
        self.assertEqual(cache.size, 2)
        now[0] += 10.0
        self.assertIsNone(cache.get(key_a, policy_version="1", graph_version="1"))
        self.assertGreaterEqual(cache.expirations, 1)
        stats = cache.stats()
        self.assertEqual(stats["max_entries"], 2)
        self.assertGreaterEqual(stats["hits"], 1)
        self.assertGreaterEqual(stats["misses"], 2)

    def test_metadata_mismatch_and_corruption_are_fail_safe(self):
        cache = PlannerCostCache(ttl_seconds=30.0)
        key = cache.make_key(
            "a", policy_version="1", graph_version="2", scope_fingerprint="x"
        )
        cache.put(
            key,
            0.25,
            policy_version="1",
            graph_version="2",
            scope_fingerprint="x",
        )
        self.assertIsNone(
            cache.get(
                key,
                policy_version="1",
                graph_version="3",
                scope_fingerprint="x",
            )
        )
        cache.put(
            key,
            0.25,
            policy_version="1",
            graph_version="2",
            scope_fingerprint="x",
        )
        entry = cache._entries[key]
        object.__setattr__(entry, "cost", float("nan"))
        self.assertIsNone(
            cache.get(
                key,
                policy_version="1",
                graph_version="2",
                scope_fingerprint="x",
            )
        )
        self.assertGreaterEqual(cache.corruptions, 2)
        self.assertFalse(cache.put(key, -1.0))
        self.assertFalse(cache.put(key, float("inf")))

    def test_invalidation_and_stats(self):
        cache = PlannerCostCache()
        key = cache.make_key("a")
        cache.put(key, 0.4)
        self.assertEqual(cache.get(key), 0.4)
        cache.invalidate("graph_version_changed")
        self.assertEqual(cache.size, 0)
        stats = cache.stats()
        self.assertEqual(stats["invalidations"], 1)
        self.assertEqual(stats["last_invalidation_reason"], "graph_version_changed")
        cache.clear()
        self.assertEqual(cache.stats()["last_invalidation_reason"], "clear")

    def test_planner_uses_and_invalidates_cache(self):
        cache = PlannerCostCache()
        planner = Planner(cost_cache=cache)
        state = planner_state()
        first = planner.plan(
            state,
            detection_score={"score": 0.2},
            graph_version="1",
            scope_fingerprint="scope-a",
        )
        second = planner.plan(
            state,
            detection_score={"score": 0.2},
            graph_version="1",
            scope_fingerprint="scope-a",
        )
        self.assertIsNotNone(first)
        self.assertEqual(first.to_dict(), second.to_dict())
        stats = planner.cost_cache_stats()
        self.assertGreaterEqual(stats["hits"], 1)
        self.assertGreaterEqual(stats["misses"], 1)

        changed_graph = planner.plan(
            state,
            detection_score={"score": 0.2},
            graph_version="2",
            scope_fingerprint="scope-a",
        )
        self.assertIsNotNone(changed_graph)
        changed_scope = planner.plan(
            state,
            detection_score={"score": 0.2},
            graph_version="2",
            scope_fingerprint="scope-b",
        )
        self.assertIsNotNone(changed_scope)
        self.assertGreaterEqual(planner.cost_cache_stats()["misses"], 3)
        changed_policy = planner.plan(
            state,
            detection_score={"score": 0.2},
            policy=PlannerPolicy(version="2.0"),
            graph_version="2",
            scope_fingerprint="scope-b",
        )
        self.assertIsNotNone(changed_policy)
        self.assertEqual(changed_policy.policy_version, "2.0")
        planner.invalidate_cost_cache("scope_changed")
        self.assertEqual(planner.cost_cache_stats()["size"], 0)

    def test_degraded_mode_preserves_confidence_safety_checks(self):
        planner = Planner(cost_cache=PlannerCostCache())
        low = {"status": "Confirmed", "confidence": 0.5}
        plan = planner.plan(
            planner_state(),
            [low],
            detection_score={"score": 0.0},
            degraded_mode=True,
        )
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.action_id, "recon.surface")
        self.assertIn("degraded_fallback", plan.rationale)
        rejected = [
            item
            for item in plan.alternatives
            if item.action_id == "exploit.validate"
        ]
        self.assertEqual(rejected[0].reason_rejected, "confidence_below_minimum")


class GraphExportTests(unittest.TestCase):
    TS = "2026-12-21T12:00:00Z"

    def snapshot(self):
        return {
            "schema_version": 1,
            "mission_id": "mission-export-test",
            "graph_version": 1,
            "last_event_hash": "sha256:" + "a" * 64,
            "policy_version": "1.0",
            "nodes": [
                {
                    "id": "host-1",
                    "type": "Host",
                    "version": 1,
                    "confidence": 0.8,
                    "source": "recon",
                    "created_at": self.TS,
                    "updated_at": self.TS,
                },
                {
                    "id": "finding-1",
                    "type": "Finding",
                    "version": 1,
                    "confidence": 0.7,
                    "source": "scanner",
                    "created_at": self.TS,
                    "updated_at": self.TS,
                },
            ],
            "edges": [
                {
                    "id": "edge-1",
                    "from": "host-1",
                    "to": "finding-1",
                    "type": "related_to",
                    "dimension": "contextual",
                    "version": 1,
                    "confidence": 0.7,
                    "source": "scanner",
                    "created_at": self.TS,
                    "updated_at": self.TS,
                }
            ],
        }

    def test_asset_graph_export_roundtrip_and_atomic_write(self):
        graph = AssetGraph.from_snapshot(self.snapshot())
        exported = graph.export_snapshot()
        self.assertEqual(exported, graph.to_dict())
        self.assertEqual(json.loads(graph.export_json()), exported)
        self.assertEqual(AssetGraph.from_snapshot(exported).to_dict(), exported)

        with tempfile.TemporaryDirectory() as tempdir:
            target = Path(tempdir) / "nested" / "graph-export.json"
            target.parent.mkdir(parents=True)
            target.write_text("stale")
            result = graph.write_export(target)
            self.assertEqual(result["path"], str(target))
            self.assertEqual(result["format"], "canonical-json")
            self.assertEqual(result["mission_id"], "mission-export-test")
            self.assertEqual(result["graph_version"], 1)
            self.assertEqual(result["nodes"], 2)
            self.assertEqual(result["edges"], 1)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(json.loads(target.read_text()), exported)
            leftovers = [
                path.name
                for path in target.parent.iterdir()
                if path.name != target.name
            ]
            self.assertEqual(leftovers, [])

    def test_export_rejects_secret_and_keeps_existing_file(self):
        graph = AssetGraph.from_snapshot(self.snapshot())
        tainted = graph.to_dict()
        tainted["nodes"][0]["properties"] = {
            "note": "Authorization: Bearer abcdef1234567890"
        }
        with tempfile.TemporaryDirectory() as tempdir:
            target = Path(tempdir) / "graph-export.json"
            target.write_text("previous")
            with mock.patch.object(graph, "to_dict", return_value=tainted):
                with self.assertRaises(GraphSecretError):
                    graph.write_export(target)
            self.assertEqual(target.read_text(), "previous")
            self.assertEqual(
                [path.name for path in Path(tempdir).iterdir()],
                ["graph-export.json"],
            )

    def test_loader_export_returns_snapshot_and_writes_file(self):
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            loader = GraphLoader(
                root / "mission" / "graph-events.jsonl",
                root / "mission" / "graph-snapshot.sqlite3",
                mission_id="mission-export-test",
            )
            loader.load()
            result = loader.export()
            self.assertEqual(result["graph_version"], 0)
            self.assertEqual(result["snapshot"]["nodes"], [])
            target = root / "out" / "export.json"
            written = loader.export(target)
            self.assertEqual(written["nodes"], 0)
            self.assertTrue(target.exists())
            self.assertEqual(
                stat.S_IMODE(target.stat().st_mode),
                0o600,
            )
            self.assertEqual(
                json.loads(target.read_text())["mission_id"],
                "mission-export-test",
            )


class BenchmarkGraphValidationTests(unittest.TestCase):
    def test_synthetic_snapshot_is_deterministic_and_valid(self):
        first = synthetic_snapshot(120, 400, seed=7)
        second = synthetic_snapshot(120, 400, seed=7)
        different = synthetic_snapshot(120, 400, seed=8)
        self.assertEqual(first, second)
        self.assertNotEqual(first["last_event_hash"], different["last_event_hash"])
        self.assertEqual(len(first["nodes"]), 120)
        self.assertEqual(len(first["edges"]), 400)
        self.assertEqual(
            [node["id"] for node in first["nodes"]],
            sorted(node["id"] for node in first["nodes"]),
        )
        self.assertEqual(
            [edge["id"] for edge in first["edges"]],
            sorted(edge["id"] for edge in first["edges"]),
        )
        graph = AssetGraph.from_snapshot(first)
        self.assertEqual(len(graph.nodes()), 120)
        self.assertEqual(len(graph.edges()), 400)

    def test_invalid_fixture_arguments(self):
        for args in (
            (0, 0),
            (-1, 10),
            (10, -1),
            (True, 10),
            (10.5, 10),
            (10, "5"),
        ):
            with self.assertRaises(ValueError):
                synthetic_snapshot(*args)


if __name__ == "__main__":
    unittest.main()
