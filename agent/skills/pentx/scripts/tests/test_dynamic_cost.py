#!/usr/bin/env python3
from __future__ import annotations

import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from dynamic_cost import (
    BLAST_RADIUS_SCORES,
    CostBreakdown,
    CostEstimate,
    CostInputError,
    CostInputs,
    CostPolicyError,
    CostUnavailableError,
    DynamicCostCache,
    DynamicCostEngine,
    DynamicCostError,
    DynamicCostPolicy,
)


def cost_inputs(**overrides):
    values = {"action_id": "recon.surface", "tier": 1}
    values.update(overrides)
    return CostInputs(**values)


def zero_weight_policy(**overrides):
    values = {
        "base_cost": 0.0,
        "exposure_weight": 0.0,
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
    }
    values.update(overrides)
    return DynamicCostPolicy(**values)


class CountingCostEngine(DynamicCostEngine):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.computations = 0

    def _compute_breakdown(self, inputs):
        self.computations += 1
        return super()._compute_breakdown(inputs)


class DynamicCostPolicyTests(unittest.TestCase):
    def test_defaults_and_mapping_roundtrip(self):
        policy = DynamicCostPolicy()
        self.assertEqual(policy.version, "1.0")
        self.assertGreater(policy.minimum_cost, 0.0)
        self.assertEqual(DynamicCostPolicy.from_value(None), policy)
        self.assertEqual(DynamicCostPolicy.from_value(policy), policy)
        self.assertEqual(DynamicCostPolicy.from_value(policy.to_dict()), policy)
        updated = DynamicCostPolicy.from_value(
            {"version": "2.0", "exposure_weight": 0.5, "minimum_cost": 0.02}
        )
        self.assertEqual(updated.version, "2.0")
        self.assertEqual(updated.exposure_weight, 0.5)
        self.assertEqual(updated.minimum_cost, 0.02)
        payload = updated.to_dict()
        self.assertEqual(payload["version"], "2.0")
        self.assertEqual(payload["exposure_weight"], 0.5)

    def test_invalid_policy_values_fail_closed(self):
        invalid_values = (
            ("version", ""),
            ("version", "   "),
            ("version", "v" * 65),
            ("version", 1),
            ("base_cost", -0.1),
            ("base_cost", float("nan")),
            ("base_cost", float("inf")),
            ("base_cost", True),
            ("base_cost", "0.5"),
            ("exposure_weight", -1.0),
            ("information_gain_weight", -0.01),
            ("minimum_cost", 0.0),
            ("minimum_cost", -1.0),
            ("minimum_cost", 1_000_001.0),
        )
        for name, value in invalid_values:
            with self.subTest(name=name, value=value):
                with self.assertRaises(CostPolicyError):
                    DynamicCostPolicy(**{name: value})

    def test_policy_from_value_rejects_invalid_shapes_and_unknown_fields(self):
        for value in ("bad", [], 1, object()):
            with self.subTest(value=value):
                with self.assertRaises(CostPolicyError):
                    DynamicCostPolicy.from_value(value)
        with self.assertRaises(CostPolicyError) as error:
            DynamicCostPolicy.from_value({"unknown": 1})
        self.assertIn("unknown dynamic cost policy field", str(error.exception))


class CostInputsTests(unittest.TestCase):
    def test_defaults_mapping_roundtrip_and_fingerprint(self):
        inputs = CostInputs(action_id=" recon.surface ")
        self.assertEqual(inputs.action_id, "recon.surface")
        self.assertEqual(inputs.tier, 0)
        self.assertEqual(inputs.confidence, 1.0)
        self.assertEqual(inputs.blast_radius, "none")
        self.assertTrue(inputs.tool_available)
        self.assertTrue(inputs.capability_available)
        self.assertEqual(CostInputs.from_value(inputs), inputs)
        self.assertEqual(CostInputs.from_value(inputs.to_dict()), inputs)
        fingerprint = inputs.cache_fingerprint()
        self.assertEqual(fingerprint, inputs.cache_fingerprint())
        self.assertEqual(len(fingerprint), 14)
        changed = replace(inputs, exposure=0.5)
        self.assertNotEqual(inputs.cache_fingerprint(), changed.cache_fingerprint())

    def test_invalid_inputs_fail_closed(self):
        invalid_values = (
            {"action_id": ""},
            {"action_id": "   "},
            {"action_id": "a" * 129},
            {"action_id": 1},
            {"tier": -1},
            {"tier": 4},
            {"tier": True},
            {"tier": 1.0},
            {"path_length": -1},
            {"path_length": 1001},
            {"path_length": True},
            {"requests": 0},
            {"requests": 100_001},
            {"requests": True},
            {"exposure": -0.1},
            {"exposure": 1.1},
            {"exposure": float("nan")},
            {"resistance_score": float("inf")},
            {"confidence": -0.1},
            {"confidence": True},
            {"information_gain": 1.1},
            {"business_impact": "0.5"},
            {"blast_radius": "planet"},
            {"blast_radius": 1},
            {"budget_pressure": -0.1},
            {"destructive_potential": float("nan")},
            {"tool_available": 1},
            {"capability_available": None},
        )
        for values in invalid_values:
            with self.subTest(values=values):
                with self.assertRaises(CostInputError):
                    CostInputs(**{"action_id": "valid", **values})

    def test_from_value_requires_object_and_action_id_and_rejects_unknown(self):
        for value in (None, [], "bad", 1):
            with self.subTest(value=value):
                with self.assertRaises(CostInputError):
                    CostInputs.from_value(value)
        with self.assertRaises(CostInputError) as missing:
            CostInputs.from_value({"tier": 1})
        self.assertIn("action_id", str(missing.exception))
        with self.assertRaises(CostInputError) as unknown:
            CostInputs.from_value({"action_id": "a", "unknown": 1})
        self.assertIn("unknown cost input field", str(unknown.exception))

    def test_blast_radius_scores_are_monotonic(self):
        ordered = ("none", "single_target", "target_set", "global")
        scores = [BLAST_RADIUS_SCORES[name] for name in ordered]
        self.assertEqual(scores, sorted(scores))
        self.assertEqual(len(set(scores)), len(scores))


class DynamicCostEngineTests(unittest.TestCase):
    def test_breakdown_aggregates_all_cost_factors(self):
        policy = DynamicCostPolicy(
            version="test",
            base_cost=1.0,
            exposure_weight=2.0,
            path_length_weight=0.5,
            resistance_weight=1.0,
            uncertainty_weight=1.0,
            information_gain_weight=1.0,
            impact_weight=1.0,
            blast_radius_weight=1.0,
            budget_weight=1.0,
            tier_weight=1.0,
            request_weight=1.0,
            destructive_weight=1.0,
            minimum_cost=0.01,
        )
        engine = DynamicCostEngine(policy, graph_version="g1", scope_fingerprint="s1")
        data = CostInputs(
            action_id="exploit.validate",
            tier=2,
            exposure=0.5,
            path_length=3,
            resistance_score=0.4,
            confidence=0.7,
            information_gain=0.2,
            business_impact=0.3,
            blast_radius="target_set",
            budget_pressure=0.5,
            requests=2,
            destructive_potential=0.1,
        )

        estimate = engine.evaluate(data)
        breakdown = estimate.breakdown
        self.assertIsInstance(breakdown, CostBreakdown)
        self.assertAlmostEqual(estimate.cost, 9.5, places=6)
        self.assertAlmostEqual(breakdown.base, 1.0)
        self.assertAlmostEqual(breakdown.exposure, 1.0)
        self.assertAlmostEqual(breakdown.path_length, 1.5)
        self.assertAlmostEqual(breakdown.resistance, 0.4)
        self.assertAlmostEqual(breakdown.uncertainty, 0.3)
        self.assertAlmostEqual(breakdown.information_gain_discount, 0.2)
        self.assertAlmostEqual(breakdown.impact, 0.3)
        self.assertAlmostEqual(breakdown.blast_radius, 0.6)
        self.assertAlmostEqual(breakdown.budget, 0.5)
        self.assertAlmostEqual(breakdown.tier, 2.0)
        self.assertAlmostEqual(breakdown.requests, 2.0)
        self.assertAlmostEqual(breakdown.destructive, 0.1)
        self.assertAlmostEqual(breakdown.subtotal, 9.5)
        self.assertAlmostEqual(breakdown.total, 9.5)
        self.assertFalse(breakdown.floor_applied)

        payload = estimate.to_dict()
        self.assertEqual(payload["action_id"], "exploit.validate")
        self.assertEqual(payload["cost"], 9.5)
        self.assertEqual(payload["policy_version"], "test")
        self.assertEqual(payload["graph_version"], "g1")
        self.assertEqual(payload["scope_fingerprint"], "s1")
        self.assertEqual(payload["inputs"], data.to_dict())
        self.assertFalse(payload["degraded"])
        self.assertEqual(payload["breakdown"]["total"], 9.5)

    def test_each_cost_factor_is_monotonic(self):
        engine = DynamicCostEngine()
        base = cost_inputs()
        base_cost = engine.cost(base)
        higher_cost_cases = (
            ("exposure", replace(base, exposure=1.0)),
            ("path_length", replace(base, path_length=5)),
            ("resistance_score", replace(base, resistance_score=1.0)),
            ("lower confidence", replace(base, confidence=0.0)),
            ("business_impact", replace(base, business_impact=1.0)),
            ("blast_radius", replace(base, blast_radius="target_set")),
            ("budget_pressure", replace(base, budget_pressure=1.0)),
            ("tier", replace(base, tier=3)),
            ("requests", replace(base, requests=10)),
            ("destructive_potential", replace(base, destructive_potential=1.0)),
        )
        for name, changed in higher_cost_cases:
            with self.subTest(factor=name):
                self.assertGreater(engine.cost(changed), base_cost)

        without_gain = replace(base, information_gain=0.0)
        with_gain = replace(base, information_gain=1.0)
        self.assertLess(engine.cost(with_gain), engine.cost(without_gain))
        self.assertLess(
            engine.cost(replace(base, exposure=0.2)),
            engine.cost(replace(base, exposure=0.8)),
        )
        self.assertLess(
            engine.cost(replace(base, confidence=0.9)),
            engine.cost(replace(base, confidence=0.2)),
        )

        blast_costs = [
            engine.cost(replace(base, blast_radius=name))
            for name in ("none", "single_target", "target_set", "global")
        ]
        self.assertEqual(blast_costs, sorted(blast_costs))
        self.assertEqual(len(set(blast_costs)), len(blast_costs))

    def test_minimum_cost_floor_and_information_gain_discount(self):
        policy = zero_weight_policy(information_gain_weight=2.0, minimum_cost=0.5)
        engine = DynamicCostEngine(policy)
        estimate = engine.evaluate(
            CostInputs(action_id="floor", information_gain=1.0)
        )
        self.assertEqual(estimate.breakdown.information_gain_discount, 2.0)
        self.assertEqual(estimate.breakdown.subtotal, 0.0)
        self.assertEqual(estimate.cost, 0.5)
        self.assertTrue(estimate.breakdown.floor_applied)

    def test_unavailable_tool_or_capability_fails_closed(self):
        engine = CountingCostEngine()
        with self.assertRaises(CostUnavailableError) as tool_error:
            engine.evaluate(cost_inputs(tool_available=False))
        self.assertEqual(tool_error.exception.reason, "tool_unavailable")
        self.assertEqual(tool_error.exception.action_id, "recon.surface")
        with self.assertRaises(CostUnavailableError) as capability_error:
            engine.evaluate(cost_inputs(capability_available=False))
        self.assertEqual(capability_error.exception.reason, "capability_unavailable")
        self.assertEqual(engine.computations, 0)
        self.assertEqual(engine.cache_stats()["size"], 0)

    def test_lazy_evaluation_and_cache_hit(self):
        engine = CountingCostEngine(graph_version="g1", max_entries=4)
        data = cost_inputs(exposure=0.5, resistance_score=0.2)
        self.assertEqual(engine.computations, 0)
        first = engine.evaluate(data)
        self.assertEqual(engine.computations, 1)
        second = engine.evaluate(data)
        self.assertEqual(engine.computations, 1)
        self.assertEqual(first.to_dict(), second.to_dict())
        stats = engine.cache_stats()
        self.assertEqual(stats["hits"], 1)
        self.assertEqual(stats["misses"], 1)
        self.assertEqual(stats["size"], 1)

    def test_policy_graph_and_scope_changes_invalidate_cache(self):
        policy = DynamicCostPolicy(version="1.0", exposure_weight=0.2)
        engine = CountingCostEngine(
            policy,
            graph_version="g1",
            scope_fingerprint="scope-a",
        )
        data = cost_inputs(exposure=1.0)
        first = engine.evaluate(data)
        self.assertEqual(engine.computations, 1)
        engine.evaluate(data)
        self.assertEqual(engine.computations, 1)

        self.assertTrue(engine.set_policy({"version": "2.0", "exposure_weight": 0.5}))
        self.assertEqual(engine.cache_stats()["last_invalidation_reason"], "policy_changed")
        self.assertEqual(engine.cache_stats()["size"], 0)
        self.assertFalse(engine.set_policy(engine.policy))
        second = engine.evaluate(data)
        self.assertEqual(engine.computations, 2)
        self.assertEqual(second.policy_version, "2.0")
        self.assertGreater(second.cost, first.cost)

        self.assertFalse(engine.set_policy(DynamicCostPolicy(version="2.0", exposure_weight=0.5)))
        self.assertTrue(
            engine.set_policy(DynamicCostPolicy(version="2.0", exposure_weight=0.6))
        )
        self.assertEqual(engine.cache_stats()["last_invalidation_reason"], "policy_changed")

        self.assertTrue(engine.set_graph_version("g2"))
        self.assertEqual(
            engine.cache_stats()["last_invalidation_reason"], "graph_version_changed"
        )
        third = engine.evaluate(data)
        self.assertEqual(third.graph_version, "g2")
        self.assertFalse(engine.set_graph_version("g2"))

        self.assertTrue(engine.set_scope_fingerprint("scope-b"))
        self.assertEqual(engine.cache_stats()["last_invalidation_reason"], "scope_changed")
        fourth = engine.evaluate(data)
        self.assertEqual(fourth.scope_fingerprint, "scope-b")
        self.assertFalse(engine.set_scope_fingerprint("scope-b"))

        engine.invalidate("manual")
        self.assertEqual(engine.cache_stats()["last_invalidation_reason"], "manual")
        self.assertEqual(engine.cache_stats()["size"], 0)

    def test_invalid_engine_updates_fail_closed_without_changing_state(self):
        engine = DynamicCostEngine(graph_version="g1")
        engine.evaluate(cost_inputs())
        with self.assertRaises(CostInputError):
            engine.set_graph_version(-1)
        with self.assertRaises(CostPolicyError):
            engine.set_policy({"version": ""})
        with self.assertRaises(CostInputError):
            engine.set_scope_fingerprint(1)
        self.assertEqual(engine.graph_version, "g1")
        self.assertEqual(engine.scope_fingerprint, "")
        self.assertEqual(engine.cache_stats()["size"], 1)
        with self.assertRaises(CostInputError):
            DynamicCostEngine(graph_version=-1)
        with self.assertRaises(CostInputError):
            DynamicCostEngine(graph_version=True)
        with self.assertRaises(CostInputError):
            DynamicCostEngine(cache=object())

    def test_cache_keys_include_versions_scope_and_inputs(self):
        engine = DynamicCostEngine(graph_version="g1", scope_fingerprint="s1")
        data = cost_inputs(exposure=0.5)
        base_key = engine.cache_key(data)
        self.assertEqual(base_key, engine.cache_key(replace(data)))
        self.assertNotEqual(base_key, engine.cache_key(replace(data, exposure=0.6)))
        self.assertNotEqual(
            base_key,
            engine.cache_key(replace(data, action_id="scan.discovery")),
        )
        cache = DynamicCostCache()
        self.assertNotEqual(
            DynamicCostCache.make_key(
                data, policy_version="1.0", graph_version="g1", scope_fingerprint="s1"
            ),
            DynamicCostCache.make_key(
                data, policy_version="2.0", graph_version="g1", scope_fingerprint="s1"
            ),
        )
        self.assertNotEqual(
            cache.make_key(
                data, policy_version="1.0", graph_version="g1", scope_fingerprint="s1"
            ),
            cache.make_key(
                data, policy_version="1.0", graph_version="g2", scope_fingerprint="s1"
            ),
        )
        self.assertNotEqual(
            cache.make_key(
                data, policy_version="1.0", graph_version="g1", scope_fingerprint="s1"
            ),
            cache.make_key(
                data, policy_version="1.0", graph_version="g1", scope_fingerprint="s2"
            ),
        )


class DynamicCostCacheTests(unittest.TestCase):
    def _estimate(self, action_id="cache.action"):
        engine = DynamicCostEngine(graph_version="g1", scope_fingerprint="scope")
        return engine.evaluate(cost_inputs(action_id=action_id))

    def test_bounded_lru_eviction_and_ttl(self):
        now = [100.0]
        cache = DynamicCostCache(
            ttl_seconds=10.0,
            max_entries=2,
            clock=lambda: now[0],
        )
        engine = DynamicCostEngine(graph_version="g1", cache=cache)
        first = cost_inputs(action_id="a")
        second = cost_inputs(action_id="b")
        third = cost_inputs(action_id="c")
        engine.evaluate(first)
        engine.evaluate(second)
        self.assertEqual(cache.size, 2)
        engine.evaluate(first)
        self.assertEqual(cache.stats()["hits"], 1)
        engine.evaluate(third)
        self.assertEqual(cache.size, 2)
        self.assertEqual(cache.stats()["evictions"], 1)
        self.assertIsNone(
            cache.get(
                cache.make_key(
                    second,
                    policy_version=engine.policy.version,
                    graph_version="g1",
                    scope_fingerprint="",
                ),
                policy_version=engine.policy.version,
                graph_version="g1",
                scope_fingerprint="",
                expected_inputs=second,
            )
        )

        now[0] = 120.0
        engine.evaluate(first)
        self.assertGreaterEqual(cache.stats()["expirations"], 1)
        self.assertEqual(cache.size, 1)

        many = DynamicCostCache(ttl_seconds=10.0, max_entries=3)
        bounded_engine = DynamicCostEngine(graph_version="g1", cache=many)
        for index in range(10):
            bounded_engine.evaluate(cost_inputs(action_id=f"action-{index}"))
        self.assertEqual(many.size, 3)
        self.assertEqual(many.stats()["max_entries"], 3)
        self.assertGreaterEqual(many.stats()["evictions"], 7)

    def test_explicit_now_expires_entries(self):
        cache = DynamicCostCache(ttl_seconds=10.0, max_entries=4)
        engine = DynamicCostEngine(graph_version="g1", cache=cache)
        data = cost_inputs(action_id="ttl.action")
        first = engine.evaluate(data, now=100.0)
        self.assertEqual(engine.evaluate(data, now=105.0), first)
        self.assertEqual(cache.stats()["hits"], 1)
        self.assertEqual(engine.evaluate(data, now=110.0), first)
        self.assertGreaterEqual(cache.stats()["expirations"], 1)
        stats = cache.stats()
        self.assertEqual(stats["size"], 1)
        self.assertEqual(stats["misses"], 2)

    def test_invalid_cache_configuration_is_rejected_and_clamped(self):
        cache = DynamicCostCache(ttl_seconds=999_999.0, max_entries=99_999)
        self.assertEqual(cache.ttl_seconds, 3600.0)
        self.assertEqual(cache.max_entries, 4096)
        for kwargs in (
            {"ttl_seconds": 0},
            {"ttl_seconds": -1},
            {"ttl_seconds": float("nan")},
            {"ttl_seconds": True},
            {"max_entries": 0},
            {"max_entries": -1},
            {"max_entries": True},
            {"max_entries": 1.5},
            {"clock": "bad"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    DynamicCostCache(**kwargs)

    def test_metadata_mismatch_and_corruption_are_fail_safe(self):
        estimate = self._estimate()
        cache = DynamicCostCache()
        kwargs = {
            "policy_version": estimate.policy_version,
            "graph_version": estimate.graph_version,
            "scope_fingerprint": estimate.scope_fingerprint,
        }
        key = cache.make_key(estimate.inputs, **kwargs)
        self.assertTrue(cache.put(key, estimate, **kwargs))
        self.assertEqual(
            cache.get(key, expected_inputs=estimate.inputs, **kwargs),
            estimate,
        )
        self.assertIsNone(
            cache.get(
                key,
                policy_version="9.9",
                graph_version=estimate.graph_version,
                scope_fingerprint=estimate.scope_fingerprint,
                expected_inputs=estimate.inputs,
            )
        )
        self.assertGreaterEqual(cache.corruptions, 1)

        self.assertTrue(cache.put(key, estimate, **kwargs))
        self.assertIsNone(
            cache.get(
                key,
                expected_inputs=replace(estimate.inputs, exposure=0.5),
                **kwargs,
            )
        )
        self.assertGreaterEqual(cache.corruptions, 2)

        self.assertTrue(cache.put(key, estimate, **kwargs))
        entry = cache._entries[key]
        object.__setattr__(entry, "expires_at", "not-a-number")
        self.assertIsNone(cache.get(key, **kwargs))
        self.assertGreaterEqual(cache.corruptions, 3)

        self.assertTrue(cache.put(key, estimate, **kwargs))
        cache._entries[key] = "corrupt"
        self.assertIsNone(cache.get(key, **kwargs))
        self.assertGreaterEqual(cache.corruptions, 4)

    def test_put_rejects_invalid_estimates_metadata_and_ttl(self):
        estimate = self._estimate()
        kwargs = {
            "policy_version": estimate.policy_version,
            "graph_version": estimate.graph_version,
            "scope_fingerprint": estimate.scope_fingerprint,
        }
        cache = DynamicCostCache()
        key = cache.make_key(estimate.inputs, **kwargs)
        self.assertFalse(cache.put(key, object(), **kwargs))
        self.assertFalse(
            cache.put(
                key,
                estimate,
                policy_version="wrong",
                graph_version=estimate.graph_version,
                scope_fingerprint=estimate.scope_fingerprint,
            )
        )
        self.assertFalse(cache.put(key, estimate, ttl_seconds=0.0, **kwargs))
        self.assertFalse(cache.put(key, estimate, ttl_seconds=float("nan"), **kwargs))

        corrupted_estimate = replace(estimate)
        object.__setattr__(corrupted_estimate, "cost", -1.0)
        self.assertFalse(cache.put(key, corrupted_estimate, **kwargs))

        broken_breakdown = replace(estimate.breakdown)
        broken_estimate = replace(estimate, breakdown=broken_breakdown)
        object.__setattr__(broken_estimate.breakdown, "total", float("nan"))
        self.assertFalse(cache.put(key, broken_estimate, **kwargs))
        self.assertEqual(cache.size, 0)
        self.assertGreaterEqual(cache.corruptions, 6)

    def test_invalidation_clear_and_stats(self):
        cache = DynamicCostCache()
        estimate = self._estimate()
        kwargs = {
            "policy_version": estimate.policy_version,
            "graph_version": estimate.graph_version,
            "scope_fingerprint": estimate.scope_fingerprint,
        }
        key = cache.make_key(estimate.inputs, **kwargs)
        cache.put(key, estimate, **kwargs)
        cache.get(key, **kwargs)
        cache.get(key, policy_version="missing", graph_version="g1", scope_fingerprint="scope")
        stats = cache.stats()
        self.assertEqual(stats["hits"], 1)
        self.assertEqual(stats["misses"], 1)
        self.assertAlmostEqual(stats["hit_rate"], 0.5)
        cache.invalidate("graph_version_changed")
        self.assertEqual(cache.size, 0)
        self.assertEqual(cache.stats()["last_invalidation_reason"], "graph_version_changed")
        cache.clear()
        self.assertEqual(cache.stats()["last_invalidation_reason"], "clear")
        self.assertEqual(cache.stats()["invalidations"], 2)
        self.assertEqual(len(cache), cache.size)

    def test_estimate_and_breakdown_validation(self):
        estimate = self._estimate()
        with self.assertRaises(DynamicCostError):
            replace(estimate, action_id="other.action")
        with self.assertRaises(DynamicCostError):
            replace(estimate, policy_version="")
        with self.assertRaises(DynamicCostError):
            replace(estimate, graph_version="")
        with self.assertRaises(DynamicCostError):
            replace(estimate, degraded="no")
        with self.assertRaises(DynamicCostError):
            replace(estimate, breakdown="bad")
        with self.assertRaises(DynamicCostError):
            replace(estimate.breakdown, total=float("nan"))
        with self.assertRaises(DynamicCostError):
            replace(estimate.breakdown, floor_applied=1)
        with self.assertRaises(DynamicCostError):
            replace(estimate, cost=estimate.breakdown.total + 1.0)
        inputs = CostInputs(action_id="a")
        with self.assertRaises(DynamicCostError):
            CostEstimate(
                action_id="a",
                cost=0.5,
                breakdown=estimate.breakdown,
                inputs=inputs,
                policy_version="1.0",
                graph_version="g1",
            )

    def test_cache_key_rejects_invalid_inputs(self):
        cache = DynamicCostCache()
        with self.assertRaises(CostInputError):
            cache.make_key({"action_id": ""}, policy_version="1.0", graph_version="g1")


if __name__ == "__main__":
    unittest.main()
