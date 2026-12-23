#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from action_registry import ActionRegistry, ActionSpec
from business_impact import (
    BusinessImpact,
    BusinessImpactLoadError,
    BusinessImpactResolver,
    BusinessImpactSecretError,
    BusinessImpactValidationError,
    BusinessImpactWeighting,
    CostModel,
    CostModelCatalog,
    DEFAULT_COST_MODELS_PATH,
    ImpactCriterion,
    ImpactWeightingTrace,
    clear_cost_model_cache,
    coerce_business_impact_weighting,
    load_cost_models,
    resolve_business_impact,
)
from decision_rationale import (
    DECISION_RATIONALE_VERSION,
    DecisionRationale,
    DecisionRationaleError,
)
from dynamic_cost import CostInputs, CostUnavailableError, DynamicCostEngine
from planner import Planner
from report_gen import _describe_impact
from test_path_search import (
    edge_payload,
    make_engine,
    make_goal,
    make_graph,
    make_provider,
    node_payload,
    weighted_policy,
)


def model_payload(
    *,
    model_id="criticality-model",
    version="1.0.0",
    low=0.4,
    high=0.6,
    unit="score",
):
    return {
        "model_id": model_id,
        "version": version,
        "source": "local reference",
        "source_date": "2026-01-15",
        "region": "global",
        "currency": "USD",
        "unit": unit,
        "low": low,
        "high": high,
        "confidence": 0.5,
        "assumptions": ["local test assumption"],
        "limitations": ["not a measured value"],
    }


def catalog_payload(*models):
    return {
        "schema_version": "1.0",
        "models": list(models) if models else [model_payload()],
    }


def impact_graph(*, target_context=None):
    target = node_payload("t", "Data")
    if target_context is not None:
        target["properties"] = {"business_context": target_context}
    nodes = [
        node_payload("s", "Host"),
        node_payload("a", "BusinessAsset"),
        node_payload("b", "Host"),
        target,
    ]
    edges = [
        edge_payload("e-sa", "s", "a"),
        edge_payload("e-at", "a", "t"),
        edge_payload("e-sb", "s", "b"),
        edge_payload("e-bt", "b", "t"),
    ]
    return make_graph(nodes, edges)


IMPACT_WEIGHTS = {
    "e-sa": 0.2,
    "e-at": 0.2,
    "e-sb": 0.4,
    "e-bt": 0.61,
}


def impact_goal():
    return make_goal(
        "t",
        target_type="Data",
        kind="validate_impact",
        selector_id="goal-impact",
    )


def plan_state(**overrides):
    values = {
        "target": "https://example.com",
        "completed_actions": [],
        "safe_mode": False,
        "no_exploit": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class CostModelCatalogTests(unittest.TestCase):
    def test_default_config_is_versioned_and_schema_shaped(self):
        path = Path(DEFAULT_COST_MODELS_PATH)
        self.assertTrue(path.is_file())
        raw = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(set(raw), {"schema_version", "models"})
        self.assertEqual(raw["schema_version"], "1.0")
        catalog = load_cost_models()
        self.assertEqual(catalog.schema_version, "1.0")
        self.assertTrue(catalog.models)
        model = catalog.models[0]
        self.assertEqual(
            set(model.to_dict()),
            {
                "model_id",
                "version",
                "source",
                "source_date",
                "region",
                "currency",
                "unit",
                "low",
                "high",
                "confidence",
                "assumptions",
                "limitations",
            },
        )
        self.assertLessEqual(model.low, model.high)
        self.assertGreaterEqual(model.confidence, 0.0)
        self.assertLessEqual(model.confidence, 1.0)
        self.assertEqual(
            CostModel.from_value(model.to_dict()).to_dict(), model.to_dict()
        )
        self.assertEqual(
            CostModelCatalog.from_value(catalog.to_dict()).to_dict(),
            catalog.to_dict(),
        )

    def test_catalog_load_and_validation_fail_closed(self):
        payload = catalog_payload()
        catalog = CostModelCatalog.from_value(payload)
        self.assertEqual(catalog.get("criticality-model").version, "1.0.0")
        self.assertIsNone(catalog.get("missing"))
        self.assertEqual(len(catalog.fingerprint), 64)

        invalid_models = (
            model_payload(low=-1),
            model_payload(low=0.8, high=0.2),
            model_payload(low=1.2, high=1.3),
            model_payload(unit="score", low=0.2, high=1.5),
            {**model_payload(), "currency": "usd"},
            {**model_payload(), "source_date": "2026-13-99"},
            {**model_payload(), "unknown": 1},
            {**model_payload(), "model_id": ""},
        )
        for item in invalid_models:
            with self.subTest(item=item):
                with self.assertRaises(BusinessImpactValidationError):
                    CostModel.from_value(item)
        with self.assertRaises(BusinessImpactValidationError):
            CostModelCatalog.from_value({"schema_version": "2.0", "models": []})
        with self.assertRaises(BusinessImpactValidationError):
            CostModelCatalog.from_value(
                {
                    "schema_version": "1.0",
                    "models": [model_payload(), model_payload()],
                }
            )
        with tempfile.TemporaryDirectory() as folder:
            broken = Path(folder) / "cost_models.json"
            broken.write_text("{", encoding="utf-8")
            with self.assertRaises(BusinessImpactLoadError):
                load_cost_models(broken)
            broken.write_text(
                json.dumps({"schema_version": "9", "models": []}),
                encoding="utf-8",
            )
            with self.assertRaises(BusinessImpactLoadError):
                load_cost_models(broken)


class BusinessImpactResolverTests(unittest.TestCase):
    def setUp(self):
        self.catalog = CostModelCatalog.from_value(catalog_payload())

    def test_operator_context_overrides_model_estimate_and_is_labeled(self):
        resolver = BusinessImpactResolver(
            self.catalog,
            operator_contexts={
                "asset-a": {
                    "low": 0.9,
                    "high": 1.0,
                    "unit": "score",
                    "currency": "USD",
                }
            },
            model_assignments={"asset-a": "criticality-model"},
        )
        impact = resolver.resolve("asset-a", "scope-a")
        self.assertEqual(impact.impact_label, "Operator-Provided")
        self.assertEqual(impact.label, "Operator-Provided")
        self.assertEqual(impact.source, "Operator")
        self.assertEqual(impact.low, 0.9)
        self.assertEqual(impact.high, 1.0)
        self.assertEqual(impact.deterministic_score(), 0.9)
        self.assertEqual(impact.score_range(), (0.9, 1.0))
        self.assertEqual(impact.to_dict()["impact_label"], "Operator-Provided")
        self.assertNotIn("model_id", impact.to_dict())

        fallback = resolver.resolve("asset-b", "scope-a", model_id="criticality-model")
        self.assertEqual(fallback.impact_label, "Model-Based-Estimate")
        self.assertEqual(fallback.model_id, "criticality-model")
        self.assertEqual(fallback.version, "1.0.0")
        self.assertEqual(fallback.source, "local reference")
        self.assertEqual(fallback.source_date, "2026-01-15")
        self.assertEqual(fallback.region, "global")
        self.assertEqual(fallback.low, 0.4)
        self.assertEqual(fallback.high, 0.6)
        self.assertEqual(fallback.to_dict()["version"], "1.0.0")

    def test_unmapped_asset_is_not_quantified_not_zero(self):
        resolver = BusinessImpactResolver(
            self.catalog,
            operator_contexts={
                "not-q": {"impact_label": "Not-Quantified"},
            },
        )
        for asset_id in ("unmapped", "not-q"):
            with self.subTest(asset_id=asset_id):
                impact = resolver.resolve(asset_id)
                self.assertEqual(impact.impact_label, "Not-Quantified")
                self.assertIsNone(impact.low)
                self.assertIsNone(impact.high)
                self.assertIsNone(impact.deterministic_score())
                self.assertEqual(
                    impact.to_dict(),
                    {"asset_id": asset_id, "impact_label": "Not-Quantified"},
                )

    def test_node_context_and_impact_bearing_types(self):
        context = {
            **model_payload(),
            "impact_label": "Model-Based-Estimate",
            "asset_id": "source-asset-id",
        }
        data = SimpleNamespace(
            id="data-1",
            type="Data",
            properties={"business_context": context},
        )
        host = SimpleNamespace(
            id="host-1",
            type="Host",
            properties={"business_context": context},
        )
        resolver = BusinessImpactResolver(self.catalog)
        resolved = resolver.resolve_node(data, "scope-a")
        self.assertEqual(resolved.asset_id, "data-1")
        self.assertEqual(resolved.scope, "scope-a")
        self.assertEqual(resolved.impact_label, "Model-Based-Estimate")
        self.assertEqual(resolved.version, "1.0.0")
        host_impact = resolver.resolve_node(host, "scope-a")
        self.assertEqual(host_impact.impact_label, "Not-Quantified")
        self.assertIsNone(host_impact.deterministic_score())

    def test_model_change_invalidates_resolver_and_dependent_cost_cache(self):
        resolver = BusinessImpactResolver(
            self.catalog,
            model_assignments={("asset-a", "scope-a"): "criticality-model"},
        )
        engine = DynamicCostEngine()
        first = resolver.resolve("asset-a", "scope-a")
        second = resolver.resolve("asset-a", "scope-a")
        self.assertEqual(first.to_dict(), second.to_dict())
        stats = resolver.cache_stats()
        self.assertEqual(stats["misses"], 1)
        self.assertEqual(stats["hits"], 1)
        first_inputs = CostInputs(
            action_id="scan.surface",
            business_impact=first.deterministic_score(),
        )
        first_estimate = engine.evaluate(first_inputs)
        self.assertEqual(engine.cache_stats()["misses"], 1)

        changed = CostModelCatalog.from_value(
            catalog_payload(
                model_payload(version="2.0.0", low=0.8, high=0.9)
            )
        )
        old_fingerprint = resolver.catalog_fingerprint
        resolver.set_catalog(changed)
        self.assertNotEqual(resolver.catalog_fingerprint, old_fingerprint)
        stats = resolver.cache_stats()
        self.assertEqual(stats["size"], 0)
        self.assertEqual(stats["last_invalidation_reason"], "model_catalog_changed")
        third = resolver.resolve("asset-a", "scope-a")
        self.assertEqual(third.version, "2.0.0")
        self.assertEqual(third.deterministic_score(), 0.8)
        changed_inputs = CostInputs(
            action_id="scan.surface",
            business_impact=third.deterministic_score(),
        )
        changed_estimate = engine.evaluate(changed_inputs)
        self.assertNotEqual(first_estimate.cost, changed_estimate.cost)
        self.assertEqual(engine.cache_stats()["misses"], 2)

    def test_default_resolution_does_not_make_network_calls(self):
        resolver = BusinessImpactResolver(self.catalog)
        with mock.patch(
            "socket.socket", side_effect=AssertionError("network used")
        ):
            impact = resolver.resolve("asset-a", model_id="criticality-model")
        self.assertEqual(impact.impact_label, "Model-Based-Estimate")

    def test_invalid_impact_inputs_fail_closed(self):
        invalid = (
            {"asset_id": "a", "impact_label": "Made-Up", "low": 0.5},
            {
                "asset_id": "a",
                "impact_label": "Not-Quantified",
                "low": 0.0,
            },
            {"asset_id": "a", "impact_label": "Operator-Provided"},
            {
                "asset_id": "a",
                "impact_label": "Model-Based-Estimate",
                "low": 0.4,
            },
            {
                "asset_id": "a",
                "impact_label": "Operator-Provided",
                "low": 1.2,
                "unit": "score",
            },
            {
                "asset_id": "a",
                "impact_label": "Operator-Provided",
                "low": 2.0,
                "high": 1.0,
            },
        )
        for payload in invalid:
            with self.subTest(payload=payload):
                with self.assertRaises(BusinessImpactValidationError):
                    BusinessImpact.from_value(payload)
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpactResolver(
                self.catalog,
                operator_contexts={"a": {"impact_label": "Operator-Provided"}},
            )
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpactResolver(self.catalog).resolve(
                "a", context={"impact_label": "Operator-Provided", "unknown": 1}
            )


class BusinessImpactWeightingTests(unittest.TestCase):
    def setUp(self):
        self.catalog = CostModelCatalog.from_value(catalog_payload())

    def test_score_weight_trace_roundtrip(self):
        resolver = BusinessImpactResolver(
            self.catalog,
            operator_contexts={
                "asset-a": {
                    "low": 0.8,
                    "high": 0.9,
                    "unit": "score",
                }
            },
            model_assignments={"asset-b": "criticality-model"},
        )
        weighting = BusinessImpactWeighting(resolver=resolver, weight=0.5)
        target = weighting.for_asset("asset-b")
        path = weighting.for_asset("asset-a")
        self.assertIsInstance(target, ImpactCriterion)
        self.assertEqual(target.score, 0.4)
        self.assertEqual(target.weighted_score, 0.2)
        self.assertTrue(target.applied)
        self.assertEqual(path.weighted_score, 0.4)
        trace = weighting.trace(target=target, path=(path,))
        self.assertTrue(trace.applied)
        self.assertEqual(trace.missing_required, ())
        payload = trace.to_dict()
        self.assertEqual(payload["catalog_fingerprint"], self.catalog.fingerprint)
        restored = ImpactWeightingTrace.from_value(payload)
        self.assertEqual(restored.to_dict(), payload)
        self.assertEqual(restored.criteria, (target, path))

    def test_non_score_unit_is_kept_without_invented_score(self):
        resolver = BusinessImpactResolver(
            self.catalog,
            operator_contexts={
                "asset-a": {
                    "low": 100,
                    "high": 250,
                    "currency": "USD",
                    "unit": "USD/hour",
                }
            },
        )
        criterion = BusinessImpactWeighting(resolver).for_asset("asset-a")
        self.assertEqual(criterion.impact_label, "Operator-Provided")
        self.assertEqual(criterion.low, 100)
        self.assertEqual(criterion.high, 250)
        self.assertEqual(criterion.unit, "USD/hour")
        self.assertIsNone(criterion.score)
        self.assertIsNone(criterion.weighted_score)
        self.assertFalse(criterion.applied)
        self.assertTrue(criterion.missing)
        trace = BusinessImpactWeighting(resolver).trace(target=criterion)
        self.assertEqual(len(trace.missing_required), 1)

    def test_trace_validation_rejects_inconsistent_payloads(self):
        resolver = BusinessImpactResolver(
            self.catalog,
            operator_contexts={
                "asset-a": {"low": 0.8, "high": 0.9, "unit": "score"}
            },
        )
        weighting = BusinessImpactWeighting(resolver=resolver, weight=0.5)
        criterion = weighting.for_asset("asset-a")
        valid = weighting.trace(target=criterion).to_dict()
        broken = dict(valid)
        broken["applied"] = False
        with self.assertRaises(BusinessImpactValidationError):
            ImpactWeightingTrace.from_value(broken)
        broken = dict(valid)
        broken["weight"] = 0.25
        with self.assertRaises(BusinessImpactValidationError):
            ImpactWeightingTrace.from_value(broken)
        broken = dict(valid)
        broken["unknown"] = 1
        with self.assertRaises(BusinessImpactValidationError):
            ImpactWeightingTrace.from_value(broken)


class PlannerBusinessImpactTests(unittest.TestCase):
    def test_high_impact_changes_path_choice_and_is_traced(self):
        target_context = {
            "impact_label": "Operator-Provided",
            "low": 0.1,
            "high": 0.2,
            "unit": "score",
        }
        graph = impact_graph(target_context=target_context)
        baseline = Planner().plan(
            plan_state(),
            graph=graph,
            goal=impact_goal(),
            source_id="s",
            cost_provider=make_provider(IMPACT_WEIGHTS),
            path_engine=make_engine(),
            path_k=2,
        )
        self.assertIsNotNone(baseline)
        self.assertEqual(baseline.decision_rationale.path.node_ids, ("s", "a", "t"))
        self.assertIsNone(baseline.decision_rationale.impact_weighting)

        weighting = BusinessImpactWeighting(
            resolver=BusinessImpactResolver(
                CostModelCatalog.from_value(catalog_payload()),
                operator_contexts={
                    "a": {
                        "low": 0.9,
                        "high": 1.0,
                        "unit": "score",
                    },
                    "t": target_context,
                },
            ),
            weight=1.0,
        )
        weighted = Planner().plan(
            plan_state(),
            graph=graph,
            goal=impact_goal(),
            source_id="s",
            cost_provider=make_provider(IMPACT_WEIGHTS),
            path_engine=make_engine(
                policy=weighted_policy(impact_weight=1.0)
            ),
            path_k=2,
            business_impact=weighting,
        )
        self.assertIsNotNone(weighted)
        self.assertFalse(weighted.degraded)
        self.assertEqual(weighted.decision_rationale.path.node_ids, ("s", "b", "t"))
        rationale = weighted.decision_rationale
        self.assertEqual(rationale.version, DECISION_RATIONALE_VERSION)
        self.assertIsNotNone(rationale.impact_weighting)
        self.assertTrue(rationale.impact_weighting.applied)
        self.assertEqual(rationale.impact_weighting.target.asset_id, "t")
        self.assertEqual(
            rationale.impact_weighting.target.impact_label,
            "Operator-Provided",
        )
        self.assertIn("impact_weighting=applied", weighted.rationale)
        payload = rationale.to_dict()
        self.assertEqual(
            DecisionRationale.from_value(payload).to_dict(), payload
        )

    def test_missing_impact_degrades_greedy_without_path_or_invented_score(self):
        graph = impact_graph()
        weighting = BusinessImpactWeighting(
            resolver=BusinessImpactResolver(
                CostModelCatalog.from_value(catalog_payload()),
                operator_contexts={
                    "a": {"low": 0.9, "high": 1.0, "unit": "score"}
                },
            ),
            weight=1.0,
        )
        plan = Planner().plan(
            plan_state(),
            graph=graph,
            goal=impact_goal(),
            source_id="s",
            cost_provider=make_provider(IMPACT_WEIGHTS),
            path_engine=make_engine(
                policy=weighted_policy(impact_weight=1.0)
            ),
            path_k=2,
            business_impact=weighting,
        )
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.fallback_reason, "cost_unavailable")
        self.assertIsNone(plan.decision_rationale.path)
        self.assertIsNone(plan.decision_rationale.path_search)
        trace = plan.decision_rationale.impact_weighting
        self.assertIsNotNone(trace)
        self.assertIsNotNone(trace.target)
        self.assertEqual(trace.target.impact_label, "Not-Quantified")
        self.assertIsNone(trace.target.score)
        self.assertIsNone(trace.target.low)

    def test_non_normalized_unit_degrades_instead_of_converting(self):
        target_context = {
            "impact_label": "Operator-Provided",
            "low": 100,
            "high": 250,
            "currency": "USD",
            "unit": "USD/hour",
        }
        graph = impact_graph(target_context=target_context)
        weighting = BusinessImpactWeighting(
            resolver=BusinessImpactResolver(
                CostModelCatalog.from_value(catalog_payload())
            ),
            weight=0.5,
        )
        plan = Planner().plan(
            plan_state(),
            graph=graph,
            goal=impact_goal(),
            source_id="s",
            cost_provider=make_provider(IMPACT_WEIGHTS),
            path_engine=make_engine(
                policy=weighted_policy(impact_weight=1.0)
            ),
            path_k=2,
            business_impact=weighting,
        )
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.fallback_reason, "cost_unavailable")
        self.assertIsNone(plan.decision_rationale.path)
        criterion = weighting.for_node(graph.get_node("t"), "")
        self.assertEqual(criterion.impact_label, "Operator-Provided")
        self.assertIsNone(criterion.score)
        self.assertEqual(criterion.unit, "USD/hour")
        self.assertEqual(criterion.low, 100)

    def test_impact_weighting_never_bypasses_budget_or_applicability(self):
        target_context = {
            "impact_label": "Operator-Provided",
            "low": 0.9,
            "high": 1.0,
            "unit": "score",
        }
        graph = impact_graph(target_context=target_context)
        weighting = {
            "operator_contexts": {"a": target_context},
            "weight": 1.0,
        }
        denied = Planner().plan(
            plan_state(),
            graph=graph,
            goal=impact_goal(),
            source_id="s",
            cost_provider=make_provider(IMPACT_WEIGHTS),
            path_engine=make_engine(),
            path_k=2,
            budget={"state": "ok", "requests_remaining": 0},
            business_impact=weighting,
        )
        self.assertIsNone(denied)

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
        findings = [{"status": "Confirmed", "confidence": 0.95}]
        plan = Planner(registry).plan(
            plan_state(no_exploit=True),
            findings,
            business_impact=weighting,
        )
        self.assertIsNotNone(plan)
        self.assertNotEqual(plan.action_id, "exploit.validate")
        rejected = [
            item
            for item in plan.alternatives
            if item.action_id == "exploit.validate"
        ]
        self.assertEqual(rejected[0].reason_rejected, "not_applicable")

    def test_graph_degraded_keeps_greedy_action_and_traces_target(self):
        target_context = {
            "impact_label": "Model-Based-Estimate",
            "model_id": "criticality-model",
            "version": "1.0.0",
            "source": "local reference",
            "source_date": "2026-01-15",
            "region": "global",
            "currency": "USD",
            "unit": "score",
            "low": 0.4,
            "high": 0.6,
            "confidence": 0.5,
        }
        graph = impact_graph(target_context=target_context)
        weighting = {
            "catalog": catalog_payload(),
            "weight": 0.5,
        }
        plan = Planner().plan(
            plan_state(),
            graph=graph,
            goal=impact_goal(),
            source_id="s",
            cost_provider=make_provider(IMPACT_WEIGHTS),
            path_engine=make_engine(),
            path_k=2,
            graph_degraded=True,
            business_impact=weighting,
        )
        self.assertIsNotNone(plan)
        self.assertEqual(plan.fallback_reason, "graph_degraded")
        self.assertTrue(plan.degraded)
        self.assertIsNone(plan.decision_rationale.path)
        trace = plan.decision_rationale.impact_weighting
        self.assertIsNotNone(trace)
        self.assertEqual(trace.target.impact_label, "Model-Based-Estimate")
        self.assertEqual(trace.target.model_version, "1.0.0")
        self.assertEqual(trace.target.weighted_score, 0.2)

    def test_legacy_rationale_versions_remain_readable(self):
        plan = Planner().plan(plan_state())
        payload = plan.decision_rationale.to_dict()
        payload["version"] = "1.1"
        payload.pop("impact_weighting", None)
        legacy = DecisionRationale.from_value(payload)
        self.assertEqual(legacy.version, "1.1")
        self.assertIsNone(legacy.impact_weighting)
        payload["version"] = "1.0"
        self.assertEqual(DecisionRationale.from_value(payload).version, "1.0")

        target_context = {
            "impact_label": "Operator-Provided",
            "low": 0.4,
            "high": 0.5,
            "unit": "score",
        }
        graph = impact_graph(target_context=target_context)
        weighting = {
            "operator_contexts": {"t": target_context},
            "weight": 0.5,
        }
        weighted = Planner().plan(
            plan_state(),
            graph=graph,
            goal=impact_goal(),
            source_id="s",
            cost_provider=make_provider(IMPACT_WEIGHTS),
            path_engine=make_engine(
                policy=weighted_policy(impact_weight=1.0)
            ),
            path_k=2,
            business_impact=weighting,
        )
        weighted_payload = weighted.decision_rationale.to_dict()
        weighted_payload["version"] = "1.1"
        with self.assertRaises(DecisionRationaleError):
            DecisionRationale.from_value(weighted_payload)

    def test_report_description_keeps_model_label_and_range(self):
        impact = BusinessImpactResolver(
            CostModelCatalog.from_value(catalog_payload()),
            model_assignments={"asset-a": "criticality-model"},
        ).resolve("asset-a")
        text, _ = _describe_impact({"business_impact": impact.to_dict()})
        self.assertIn("Model-Based-Estimate", text)
        self.assertIn("range=USD 0.4\u20130.6 score", text)
        self.assertIn("source_date=2026-01-15", text)
        self.assertIn("version=1.0.0", text)
        missing, _ = _describe_impact(
            {
                "business_impact": BusinessImpact.not_quantified(
                    "asset-b"
                ).to_dict()
            }
        )
        self.assertEqual(missing, "Not-Quantified")


class BusinessImpactValidationEdgeTests(unittest.TestCase):
    def test_cost_models_fail_closed_on_bad_and_secret_data(self):
        with self.assertRaises(BusinessImpactValidationError):
            CostModel.from_value([])
        with self.assertRaises(BusinessImpactSecretError):
            CostModel.from_value(
                {**model_payload(), "source": "AKIAABCDEFGHIJKLMNOP"}
            )
        invalid_models = (
            {**model_payload(), "source_date": "2026/01/15"},
            {**model_payload(), "low": "0.4"},
            {**model_payload(), "low": True},
            {**model_payload(), "assumptions": "not-a-list"},
            {**model_payload(), "assumptions": ["item"] * 65},
            {**model_payload(), "assumptions": [1]},
            {**model_payload(), "limitations": ["AKIAABCDEFGHIJKLMNOP"]},
            {**model_payload(), "source": 1},
        )
        for payload in invalid_models:
            with self.subTest(payload=payload):
                with self.assertRaises(BusinessImpactValidationError):
                    CostModel.from_value(payload)

        invalid_catalogs = (
            [],
            {},
            {"schema_version": "1.0", "models": {}},
            {"schema_version": "1.0", "models": [model_payload()], "extra": 1},
            {
                "schema_version": "1.0",
                "models": [{**model_payload(), "notes": "AKIAABCDEFGHIJKLMNOP"}],
            },
        )
        for payload in invalid_catalogs:
            with self.subTest(payload=payload):
                with self.assertRaises(BusinessImpactValidationError):
                    CostModelCatalog.from_value(payload)

        clear_cost_model_cache()
        self.assertEqual(
            load_cost_models().schema_version, "1.0"
        )
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with self.assertRaises(BusinessImpactLoadError):
                load_cost_models(root / "missing.json")
            oversize = root / "oversize.json"
            oversize.write_bytes(b" " * 262_145)
            with self.assertRaises(BusinessImpactLoadError):
                load_cost_models(oversize)
            invalid_utf8 = root / "invalid-utf8.json"
            invalid_utf8.write_bytes(b"\xff")
            with self.assertRaises(BusinessImpactLoadError):
                load_cost_models(invalid_utf8)
            invalid_schema = root / "invalid-schema.json"
            invalid_schema.write_text("[]", encoding="utf-8")
            with self.assertRaises(BusinessImpactLoadError):
                load_cost_models(invalid_schema)

    def test_business_impact_aliases_and_required_field_contracts(self):
        alias = BusinessImpact.from_value(
            {
                "asset_id": "a",
                "label": "Operator-Provided",
                "low": 0.3,
                "unit": "score",
            }
        )
        self.assertEqual(alias.impact_label, "Operator-Provided")
        self.assertEqual(alias.source, "Operator")
        self.assertEqual(alias.score_range(), (0.3, 0.3))
        operator = BusinessImpact(
            asset_id="a",
            impact_label="Operator-Provided",
            low=0.4,
            unit="score",
        )
        self.assertEqual(operator.source, "Operator")
        self.assertEqual(operator.score_range(), (0.4, 0.4))
        model = BusinessImpact.from_value(
            {
                **model_payload(),
                "asset_id": "m",
                "impact_label": "Model-Based-Estimate",
            }
        )
        self.assertEqual(model.score_range(), (0.4, 0.6))
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpact.from_value([])
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpact.from_value({"asset_id": "a"})
        with self.assertRaises(BusinessImpactSecretError):
            BusinessImpact.from_value(
                {
                    "asset_id": "a",
                    "impact_label": "Not-Quantified",
                    "notes": "AKIAABCDEFGHIJKLMNOP",
                }
            )
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpact(
                asset_id="a",
                impact_label="Model-Based-Estimate",
                high=0.5,
            )
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpact(
                asset_id="a",
                impact_label="Not-Quantified",
                low=0.5,
            )
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpact(
                asset_id="a",
                impact_label="Operator-Provided",
                low=None,
            )
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpact(
                asset_id="a",
                impact_label="Operator-Provided",
                low=0.5,
                high=0.4,
            )
        model_required = {
            **model_payload(),
            "asset_id": "m",
            "impact_label": "Model-Based-Estimate",
        }
        for field in (
            "model_id",
            "version",
            "source",
            "source_date",
            "region",
            "currency",
            "unit",
        ):
            payload = dict(model_required)
            payload[field] = ""
            with self.subTest(field=field):
                with self.assertRaises(BusinessImpactValidationError):
                    BusinessImpact.from_value(payload)
        missing_low = dict(model_required)
        missing_low["low"] = None
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpact.from_value(missing_low)
        missing_confidence = dict(model_required)
        missing_confidence["confidence"] = None
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpact.from_value(missing_confidence)

    def test_resolver_context_variants_scopes_and_model_assignment_apis(self):
        catalog = catalog_payload()
        resolver = BusinessImpactResolver(
            catalog,
            operator_contexts=[
                {
                    "asset_id": "a",
                    "scope": "s1",
                    "low": 0.7,
                    "unit": "score",
                },
                {
                    "asset_id": "a",
                    "scope": "s2",
                    "impact_label": "Not-Quantified",
                },
                BusinessImpact(
                    asset_id="b",
                    impact_label="Operator-Provided",
                    scope="s3",
                    low=0.4,
                    high=0.6,
                    unit="score",
                ),
            ],
            model_assignments={
                ("m", "s1"): "criticality-model",
                "m2": "criticality-model",
            },
        )
        self.assertEqual(resolver.operator_context_count, 3)
        self.assertEqual(resolver.resolve("a", "s1").low, 0.7)
        self.assertEqual(resolver.resolve("a", "s2").impact_label, "Not-Quantified")
        self.assertEqual(resolver.resolve("b", "s3").high, 0.6)
        self.assertEqual(resolver.resolve("m", "s1").model_id, "criticality-model")
        self.assertEqual(resolver.resolve("m2").version, "1.0.0")
        self.assertEqual(resolver.resolve("m2", "unscoped").version, "1.0.0")

        mapped = BusinessImpactResolver(
            catalog,
            operator_contexts={
                "d": {"scope": "sx", "low": 0.5, "unit": "score"}
            },
        )
        self.assertEqual(mapped.resolve("d", "sx").low, 0.5)
        registered = resolver.register_operator_context(
            "c", {"scope": "sx", "low": 0.3, "unit": "score"}
        )
        self.assertEqual(registered.scope, "sx")
        self.assertEqual(resolver.resolve("c", "sx").low, 0.3)
        resolver.assign_model("assigned", "criticality-model")
        self.assertEqual(resolver.resolve("assigned").model_id, "criticality-model")

        direct_model = resolver.resolve(
            "d",
            context=BusinessImpact(
                asset_id="d",
                impact_label="Model-Based-Estimate",
                **{
                    key: value
                    for key, value in model_payload().items()
                    if key != "model_id"
                },
                model_id="criticality-model",
            ),
        )
        self.assertEqual(direct_model.impact_label, "Operator-Provided")
        direct_not_quantified = resolver.resolve(
            "d", context=BusinessImpact.not_quantified("d")
        )
        self.assertEqual(direct_not_quantified.impact_label, "Not-Quantified")
        with self.assertRaises(BusinessImpactValidationError):
            resolver.resolve("d", context=[])
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpactResolver(catalog, operator_contexts="not-a-list")
        for bad in (
            [1],
            [{"scope": "s"}],
            [{"asset_id": "x", "low": 0.5, "unknown": 1}],
            [{"asset_id": "x", "low": 2, "unit": "score"}],
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(BusinessImpactValidationError):
                    BusinessImpactResolver(catalog, operator_contexts=bad)

    def test_resolver_node_contexts_override_priority_and_helpers(self):
        catalog = CostModelCatalog.from_value(catalog_payload())
        model_context = {
            **model_payload(),
            "asset_id": "asset-1",
            "impact_label": "Model-Based-Estimate",
        }
        data = SimpleNamespace(
            id="asset-1",
            type="Data",
            properties={"business_context": model_context},
        )
        resolver = BusinessImpactResolver(
            catalog,
            operator_contexts={
                "asset-1": {"low": 0.85, "unit": "score"}
            },
            model_assignments={"asset-2": "criticality-model"},
        )
        resolved = resolver.resolve_node(data)
        self.assertEqual(resolved.impact_label, "Operator-Provided")
        self.assertEqual(resolved.deterministic_score(), 0.85)

        no_operator = BusinessImpactResolver(catalog)
        self.assertEqual(
            no_operator.resolve_node(data).impact_label,
            "Model-Based-Estimate",
        )
        not_quantified = SimpleNamespace(
            id="asset-nq",
            type="BusinessAsset",
            properties={
                "business_context": {"impact_label": "Not-Quantified"}
            },
        )
        self.assertEqual(
            no_operator.resolve_node(not_quantified).impact_label,
            "Not-Quantified",
        )
        model_property = SimpleNamespace(
            id="asset-prop",
            type="BusinessAsset",
            properties={"model_id": "criticality-model"},
        )
        self.assertEqual(
            no_operator.resolve_node(model_property).version, "1.0.0"
        )
        host = SimpleNamespace(id="host", type="Host", properties={})
        host_impact = resolver.resolve_node(host)
        self.assertEqual(host_impact.impact_label, "Not-Quantified")
        self.assertIsNone(host_impact.deterministic_score())
        standalone = resolve_business_impact(
            "asset-1", scope="", resolver=resolver
        )
        self.assertEqual(standalone.deterministic_score(), 0.85)
        self.assertEqual(
            resolve_business_impact("unmapped").impact_label, "Not-Quantified"
        )

    def test_criterion_and_trace_fail_closed_consistency_checks(self):
        catalog = CostModelCatalog.from_value(catalog_payload())
        operator = BusinessImpactResolver(
            catalog,
            operator_contexts={"a": {"low": 0.4, "unit": "score"}},
        ).resolve("a")
        base = ImpactCriterion.from_impact(operator).to_dict()
        invalid = []
        item = dict(base, score=0.5, weighted_score=0.125, applied=True)
        invalid.append(item)
        item = dict(base, score=None, weighted_score=0.1, applied=True)
        invalid.append(item)
        item = dict(base, score=None, weighted_score=None, applied=False)
        invalid.append(item)
        item = dict(base, weighted_score=0.3)
        invalid.append(item)
        item = dict(base, weighted_score=None, applied=False)
        invalid.append(item)
        item = dict(base, applied=False)
        invalid.append(item)
        item = dict(base, applied=1)
        invalid.append(item)
        item = dict(base, version="2.0")
        invalid.append(item)
        for payload in invalid:
            with self.subTest(payload=payload):
                with self.assertRaises(BusinessImpactValidationError):
                    ImpactCriterion.from_value(payload)
        with self.assertRaises(BusinessImpactValidationError):
            ImpactCriterion.from_value([])
        with self.assertRaises(BusinessImpactValidationError):
            ImpactCriterion.from_value({**base, "unknown": 1})
        criterion = ImpactCriterion.from_value(base)
        self.assertTrue(criterion.quantified)
        self.assertFalse(criterion.missing)

        weighting = BusinessImpactWeighting(
            resolver=BusinessImpactResolver(
                catalog,
                operator_contexts={"a": {"low": 0.4, "unit": "score"}},
            ),
            weight=0.5,
        )
        other = BusinessImpactWeighting(
            resolver=weighting.resolver, weight=0.25
        ).for_asset("a")
        path = weighting.for_asset("a")
        valid_trace = weighting.trace(target=path, path=[path]).to_dict()
        trace_invalid = (
            dict(valid_trace, weight=0.25),
            dict(
                valid_trace,
                path=[other.to_dict()],
            ),
            dict(valid_trace, target=other.to_dict()),
            dict(valid_trace, path=[path.to_dict()] * 65),
            dict(valid_trace, path_truncated="yes"),
            dict(valid_trace, path_truncated=True),
            dict(valid_trace, applied="yes"),
            dict(valid_trace, applied=False),
            dict(valid_trace, version="2.0"),
            dict(valid_trace, path="not-a-list"),
            dict(valid_trace, target={"asset_id": "a"}),
            dict(valid_trace, unknown=True),
        )
        for payload in trace_invalid:
            with self.subTest(payload=payload):
                with self.assertRaises(BusinessImpactValidationError):
                    ImpactWeightingTrace.from_value(payload)
        with self.assertRaises(BusinessImpactValidationError):
            ImpactWeightingTrace.from_value([])
        self.assertEqual(
            ImpactWeightingTrace.from_value(valid_trace).to_dict(), valid_trace
        )
        with self.assertRaises(BusinessImpactValidationError):
            weighting.trace(path=[1])
        truncated = weighting.trace(path=[path] * 65)
        self.assertTrue(truncated.path_truncated)
        self.assertEqual(len(truncated.path), 64)

    def test_weighting_application_requirements_and_coercion(self):
        catalog = CostModelCatalog.from_value(catalog_payload())
        resolver = BusinessImpactResolver(
            catalog,
            operator_contexts={"a": {"low": 0.8, "unit": "score"}},
        )
        weighting = BusinessImpactWeighting(resolver=resolver, weight=0.5)
        criterion = weighting.for_asset("a")
        missing_criterion = ImpactCriterion.from_impact(
            BusinessImpact.not_quantified("a"), weight=0.5
        )
        node = SimpleNamespace(id="a", type="Data", properties={})
        host = SimpleNamespace(id="h", type="Host", properties={})
        self.assertFalse(weighting.criterion_required(node, criterion))
        self.assertTrue(
            weighting.criterion_required(node, missing_criterion)
        )
        self.assertFalse(
            weighting.criterion_required(host, missing_criterion)
        )
        disabled = BusinessImpactWeighting(resolver=resolver, weight=0.0)
        self.assertFalse(disabled.criterion_required(node, missing_criterion))
        self.assertEqual(weighting.weighted_impact(node), 0.4)

        base = CostInputs(action_id="action")
        updated, used = weighting.apply_to_inputs(base, asset_id="a")
        self.assertEqual(updated.business_impact, 0.4)
        self.assertEqual(used.weighted_score, 0.4)
        high = CostInputs(action_id="action", business_impact=0.9)
        unchanged, _ = weighting.apply_to_inputs(high, asset_id="a")
        self.assertIs(unchanged, high)
        from_mapping, _ = weighting.apply_to_inputs(
            {"action_id": "action"}, asset_id="a"
        )
        self.assertIsInstance(from_mapping, CostInputs)
        self.assertEqual(from_mapping.business_impact, 0.4)
        disabled_result, _ = disabled.apply_to_inputs(base, asset_id="a")
        self.assertIs(disabled_result, base)
        missing = BusinessImpactWeighting(
            resolver=BusinessImpactResolver(catalog), weight=0.5
        )
        with self.assertRaises(CostUnavailableError):
            missing.apply_to_inputs(base, asset_id="unmapped")

        self.assertIsNone(coerce_business_impact_weighting(None))
        self.assertIsNone(coerce_business_impact_weighting(False))
        self.assertEqual(
            coerce_business_impact_weighting(resolver).resolver, resolver
        )
        from_map = coerce_business_impact_weighting(
            {
                "resolver": resolver,
                "weight": 0.25,
                "version": "1.0",
            }
        )
        self.assertEqual(from_map.weight, 0.25)
        from_path = coerce_business_impact_weighting(
            {
                "catalog_path": str(DEFAULT_COST_MODELS_PATH),
                "operator_contexts": [
                    {"asset_id": "a", "low": 0.5, "unit": "score"}
                ],
                "model_assignments": {"b": "criticality-model"},
                "weight": 0.5,
            }
        )
        self.assertEqual(from_path.resolver.resolve("a").low, 0.5)
        for bad in (
            [],
            "not-a-weighting",
            {"unknown": 1},
            {"resolver": "not-a-resolver"},
            {"resolver": resolver, "version": "2.0"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(BusinessImpactValidationError):
                    coerce_business_impact_weighting(bad)

        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpactWeighting(resolver="not-a-resolver")
        with self.assertRaises(BusinessImpactValidationError):
            BusinessImpactWeighting(resolver=resolver, version="2.0")


class PlannerBusinessImpactEdgeTests(unittest.TestCase):
    def test_invalid_weighting_degrades_without_trace(self):
        plan = Planner().plan(
            plan_state(), business_impact={"unknown": 1}
        )
        self.assertIsNotNone(plan)
        self.assertTrue(plan.degraded)
        self.assertEqual(plan.fallback_reason, "cost_unavailable")
        self.assertIsNone(plan.decision_rationale.impact_weighting)

    def test_cost_provider_wrapper_rejects_missing_or_invalid_impact(self):
        resolver = BusinessImpactResolver(
            CostModelCatalog.from_value(catalog_payload()),
            operator_contexts={"t": {"low": 0.2, "unit": "score"}},
        )
        weighting = BusinessImpactWeighting(resolver=resolver, weight=1.0)
        valid_graph = impact_graph(
            target_context={
                "impact_label": "Operator-Provided",
                "low": 0.2,
                "unit": "score",
            }
        )
        edge = SimpleNamespace(id="e", to_id="t")
        wrapper = Planner._impact_cost_provider(
            lambda item: None, valid_graph, weighting, ""
        )
        self.assertIsNone(wrapper(edge))
        raw = {"action_id": "action", "exposure": 0.3}
        wrapper = Planner._impact_cost_provider(
            lambda item: raw, valid_graph, weighting, ""
        )
        updated = wrapper(edge)
        self.assertIsInstance(updated, CostInputs)
        self.assertEqual(updated.business_impact, 0.2)
        missing_edge = SimpleNamespace(id="e", to_id="missing")
        self.assertIs(wrapper(missing_edge), raw)
        saturated = {"action_id": "action", "business_impact": 0.9}
        saturated_wrapper = Planner._impact_cost_provider(
            lambda item: saturated, valid_graph, weighting, ""
        )
        self.assertIs(saturated_wrapper(edge), saturated)

        invalid_graph = impact_graph(
            target_context={"impact_label": "Model-Based-Estimate"}
        )
        invalid_weighting = BusinessImpactWeighting(
            resolver=BusinessImpactResolver(
                CostModelCatalog.from_value(catalog_payload())
            ),
            weight=1.0,
        )
        invalid_wrapper = Planner._impact_cost_provider(
            lambda item: {"action_id": "action"},
            invalid_graph,
            invalid_weighting,
            "",
        )
        with self.assertRaises(CostUnavailableError):
            invalid_wrapper(edge)

    def test_trace_handles_missing_targets_missing_path_nodes_and_truncation(self):
        graph = impact_graph(
            target_context={
                "impact_label": "Operator-Provided",
                "low": 0.2,
                "unit": "score",
            }
        )
        weighting = BusinessImpactWeighting(
            resolver=BusinessImpactResolver(
                CostModelCatalog.from_value(catalog_payload()),
                operator_contexts={"t": {"low": 0.2, "unit": "score"}},
            ),
            weight=0.5,
        )
        missing_target_plan = Planner().plan(
            plan_state(),
            graph=graph,
            goal=make_goal(
                "missing",
                target_type="Data",
                kind="validate_impact",
                selector_id="goal-missing",
            ),
            source_id="s",
            cost_provider=make_provider(IMPACT_WEIGHTS),
            path_engine=make_engine(),
            graph_degraded=True,
            business_impact=weighting,
        )
        self.assertIsNotNone(missing_target_plan)
        trace = missing_target_plan.decision_rationale.impact_weighting
        self.assertIsNotNone(trace)
        self.assertIsNone(trace.target)
        self.assertEqual(trace.path, ())

        path_result = SimpleNamespace(
            found=True,
            path=SimpleNamespace(node_ids=("missing",) + ("t",) * 65),
        )
        truncated = Planner._impact_weighting_trace(
            graph, SimpleNamespace(target_id="t"), weighting, "", path_result
        )
        self.assertTrue(truncated.path_truncated)
        self.assertEqual(len(truncated.path), 64)
        self.assertEqual(truncated.target.asset_id, "t")

        bad_graph = impact_graph(
            target_context={"impact_label": "Model-Based-Estimate"}
        )
        bad_plan = Planner().plan(
            plan_state(),
            graph=bad_graph,
            goal=impact_goal(),
            source_id="s",
            cost_provider=make_provider(IMPACT_WEIGHTS),
            path_engine=make_engine(),
            graph_degraded=True,
            business_impact={"weight": 0.5},
        )
        self.assertIsNotNone(bad_plan)
        self.assertTrue(bad_plan.degraded)
        self.assertEqual(bad_plan.fallback_reason, "graph_degraded")
        self.assertIsNone(bad_plan.decision_rationale.impact_weighting)

    def test_rationale_rejects_invalid_impact_trace_inputs(self):
        plan = Planner().plan(plan_state())
        with self.assertRaises(DecisionRationaleError):
            replace(
                plan.decision_rationale,
                impact_weighting={"unknown": 1},
            )
        payload = plan.decision_rationale.to_dict()
        payload["impact_weighting"] = {"unknown": 1}
        with self.assertRaises(DecisionRationaleError):
            DecisionRationale.from_value(payload)


if __name__ == "__main__":
    unittest.main()
