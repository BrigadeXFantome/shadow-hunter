#!/usr/bin/env python3
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import confidence

TS = "2026-12-21T12:00:00Z"
WEEK_AGO = "2026-12-14T12:00:00Z"
TWO_WEEKS_AGO = "2026-12-07T12:00:00Z"
MONTH_AGO = "2026-11-21T12:00:00Z"


def signal(
    source="alpha",
    value=0.8,
    trust=1.0,
    observed_at=TS,
    *,
    artifact="",
    family="",
):
    return confidence.build_confidence_signal(
        source,
        value,
        trust,
        observed_at,
        artifact=artifact,
        family=family,
    )


class _FakeGraph:
    def __init__(self, nodes=(), edges=()):
        self._nodes = list(nodes)
        self._edges = list(edges)

    def nodes(self, node_type=None):
        if node_type is None:
            return list(self._nodes)
        return [node for node in self._nodes if node.type == node_type]

    def edges(self):
        return list(self._edges)

    def get_node(self, node_id):
        for node in self._nodes:
            if node.id == node_id:
                return node
        raise KeyError(node_id)


class ConfidenceModelTests(unittest.TestCase):
    def test_independent_signals_use_noisy_or_with_trust(self):
        result = confidence.compute_confidence(
            [
                signal("alpha", 0.8, 0.5),
                signal("beta", 0.6, 1.0),
            ],
            fact_type="Finding",
            now=TS,
        )

        self.assertAlmostEqual(result.confidence, 0.76, places=6)
        self.assertAlmostEqual(result.raw_confidence, 0.76, places=6)
        self.assertAlmostEqual(result.combined_confidence, 0.76, places=6)
        self.assertEqual(result.signal_count, 2)
        self.assertEqual(result.invalid_signals, 0)
        self.assertFalse(result.stale)
        self.assertEqual(result.conflict_state, "none")
        self.assertEqual(result.policy_version, "1.0")

    def test_duplicate_source_and_artifact_do_not_inflate_confidence(self):
        result = confidence.compute_confidence(
            [
                signal("scanner", 0.8, 1.0, artifact="sha256:abc"),
                signal("scanner", 0.6, 1.0, artifact="sha256:abc"),
            ],
            fact_type="Evidence",
            now=TS,
        )

        self.assertAlmostEqual(result.confidence, 0.8, places=6)
        self.assertEqual(result.signal_count, 1)
        self.assertAlmostEqual(result.raw_confidence, 0.8, places=6)

    def test_same_source_family_is_capped(self):
        result = confidence.compute_confidence(
            [
                signal("scanner.a", 0.8, 1.0),
                signal("scanner.b", 0.8, 1.0),
            ],
            fact_type="Finding",
            now=TS,
        )

        self.assertAlmostEqual(result.raw_confidence, 0.96, places=6)
        self.assertAlmostEqual(result.combined_confidence, 0.9, places=6)
        self.assertAlmostEqual(result.confidence, 0.9, places=6)
        capped = [item for item in result.family_contributions if item["capped"]]
        self.assertEqual(len(capped), 1)
        self.assertEqual(capped[0]["family"], "scanner")

    def test_freshness_decays_per_fact_type_and_marks_stale(self):
        seven_days = confidence.compute_confidence(
            [signal("alpha", 0.9, 1.0, observed_at=WEEK_AGO)],
            fact_type="Finding",
            now=TS,
        )
        two_weeks = confidence.compute_confidence(
            [signal("alpha", 0.9, 1.0, observed_at=TWO_WEEKS_AGO)],
            fact_type="Finding",
            now=TS,
        )

        self.assertAlmostEqual(seven_days.freshness, 0.5**0.5, places=5)
        self.assertAlmostEqual(
            seven_days.confidence, 0.9 * (0.5**0.5), places=5
        )
        self.assertFalse(seven_days.stale)
        self.assertAlmostEqual(two_weeks.freshness, 0.5, places=6)
        self.assertTrue(two_weeks.stale)

    def test_conflict_penalty_reduces_confidence(self):
        signals = [signal("alpha", 0.8), signal("beta", 0.8)]
        clean = confidence.compute_confidence(
            signals, fact_type="Finding", now=TS
        )
        conflicted = confidence.compute_confidence(
            signals,
            fact_type="Finding",
            now=TS,
            conflict_state="conflict",
        )

        self.assertAlmostEqual(clean.confidence, 0.96, places=6)
        self.assertEqual(conflicted.conflict_state, "conflict")
        self.assertAlmostEqual(conflicted.conflict_penalty, 0.25, places=6)
        self.assertAlmostEqual(conflicted.confidence, 0.72, places=6)
        self.assertLess(conflicted.confidence, clean.confidence)

    def test_missing_observed_at_and_invalid_signals_fail_closed(self):
        result = confidence.compute_confidence(
            [
                {
                    "type": "confidence_signal",
                    "source": "alpha",
                    "confidence": 0.9,
                    "trust": 1.0,
                },
                {
                    "type": "confidence_signal",
                    "source": "",
                    "confidence": 0.9,
                    "trust": 1.0,
                    "observed_at": TS,
                },
                {
                    "type": "confidence_signal",
                    "source": "beta",
                    "confidence": 2.0,
                    "trust": 1.0,
                    "observed_at": TS,
                },
                {
                    "type": "confidence_signal",
                    "source": "gamma",
                    "confidence": 0.5,
                    "trust": 2.0,
                    "observed_at": TS,
                },
            ],
            fact_type="Finding",
            now=TS,
        )

        self.assertAlmostEqual(result.confidence, 0.0, places=6)
        self.assertEqual(result.invalid_signals, 3)
        self.assertFalse(result.stale)
        self.assertEqual(result.signal_count, 1)
        self.assertEqual(result.contributions[0].source, "gamma")
        self.assertAlmostEqual(result.contributions[0].trust, 0.0, places=6)

        empty = confidence.compute_confidence(
            [{"type": "confidence_signal", "source": "alpha", "confidence": 0.9}],
            fact_type="Finding",
            now=TS,
        )
        self.assertEqual(empty.confidence, 0.0)
        self.assertEqual(empty.invalid_signals, 1)
        self.assertTrue(empty.stale)

        invalidated = signal("alpha", 0.9)
        invalidated["invalidated"] = True
        self.assertEqual(
            confidence.extract_confidence_signals([invalidated]), []
        )

    def test_policy_can_override_trust_half_life_and_version(self):
        policy = confidence.ConfidencePolicy.from_value(
            {
                "version": "2.0",
                "default_trust": 0.4,
                "source_trust": {"sqlmap": 0.8},
                "half_life_days": {"Finding": 1.0},
            }
        )
        result = confidence.compute_confidence(
            [
                signal("sqlmap", 0.9, None, observed_at=WEEK_AGO),
            ],
            fact_type="Finding",
            now=TS,
            policy=policy,
        )

        self.assertEqual(result.policy_version, "2.0")
        self.assertAlmostEqual(result.contributions[0].trust, 0.8, places=6)
        self.assertAlmostEqual(result.freshness, 0.5**7, places=6)
        self.assertTrue(result.stale)

        with self.assertRaises(ValueError):
            confidence.ConfidencePolicy.from_value({"unknown_field": True})

    def test_min_confidence_thresholds_and_overrides(self):
        self.assertEqual(
            confidence.min_confidence_for_action("SCAN_PORT"), 0.30
        )
        self.assertEqual(
            confidence.min_confidence_for_action("HTTP_PROBE"), 0.30
        )
        self.assertEqual(
            confidence.min_confidence_for_action("EXPLOIT_SQLI"), 0.80
        )
        self.assertEqual(
            confidence.min_confidence_for_action("EXPLOIT_RCE"), 0.90
        )
        self.assertEqual(
            confidence.min_confidence_for_action("PERSISTENCE"), 0.90
        )
        self.assertEqual(
            confidence.min_confidence_for_action("EXPLOIT_CUSTOM"), 0.80
        )
        self.assertEqual(
            confidence.min_confidence_for_action("UNKNOWN"), 0.30
        )
        self.assertEqual(
            confidence.min_confidence_for_action(
                {"risk_action": "EXPLOIT_SQLI", "min_confidence": 0.65}
            ),
            0.65,
        )
        self.assertEqual(
            confidence.min_confidence_for_action(
                {"risk_action": "EXPLOIT_SQLI", "min_confidence": 2.0}
            ),
            1.0,
        )
        self.assertEqual(
            confidence.min_confidence_for_action(
                {"risk_action": "EXPLOIT_SQLI", "min_confidence": "bad"}
            ),
            1.0,
        )

    def test_stale_fact_ids_recompute_from_current_time(self):
        old_node = SimpleNamespace(
            id="node:old",
            type="Finding",
            observed_at=MONTH_AGO,
            properties={
                "confidence_model": {"stale": False, "policy_version": "1.0"}
            },
        )
        marked_node = SimpleNamespace(
            id="node:marked",
            type="Finding",
            observed_at=TS,
            properties={"confidence_model": {"stale": True}},
        )
        fresh_node = SimpleNamespace(
            id="node:fresh",
            type="Finding",
            observed_at=TS,
            properties={"confidence_model": {"stale": False}},
        )
        old_edge = SimpleNamespace(
            id="edge:old",
            type="evidence_links",
            observed_at=MONTH_AGO,
            properties={},
        )
        fresh_edge = SimpleNamespace(
            id="edge:fresh",
            type="evidence_links",
            observed_at=TS,
            properties={},
        )
        graph = _FakeGraph(
            nodes=[old_node, marked_node, fresh_node],
            edges=[old_edge, fresh_edge],
        )

        stale = confidence.stale_fact_ids(graph, now=TS)

        self.assertEqual(stale["nodes"], ["node:marked", "node:old"])
        self.assertEqual(stale["edges"], ["edge:old"])

    def test_confidence_map_from_graph_recomputes_and_fails_closed(self):
        node = SimpleNamespace(
            id="finding:key",
            type="Finding",
            confidence=0.92,
            source="alpha",
            trust=0.8,
            observed_at=WEEK_AGO,
            conflict_state="none",
            signals=[signal("alpha", 0.8, 0.8, observed_at=WEEK_AGO)],
            provenance=[],
            properties={
                "key": "example.com:443:sqli:SQLi",
                "confidence_model": {"confidence": 0.92, "stale": False},
            },
        )
        missing_ts = SimpleNamespace(
            id="finding:missing",
            type="Finding",
            confidence=0.9,
            source="alpha",
            trust=0.8,
            observed_at="",
            conflict_state="none",
            signals=[],
            provenance=[],
            properties={
                "key": "example.com:443:sqli:Missing",
                "confidence_model": {"confidence": 0.9, "stale": False},
            },
        )
        graph = _FakeGraph(nodes=[node, missing_ts])
        findings = [
            {"key": "example.com:443:sqli:SQLi"},
            {"key": "example.com:443:sqli:Missing"},
        ]

        stored = confidence.confidence_map_from_graph(graph, findings)
        fresh = confidence.confidence_map_from_graph(
            graph, findings, now=TS
        )

        self.assertAlmostEqual(
            stored["example.com:443:sqli:SQLi"]["confidence"], 0.92, places=6
        )
        expected = 0.8 * 0.8 * (0.5**0.5)
        self.assertAlmostEqual(
            fresh["example.com:443:sqli:SQLi"]["confidence"],
            expected,
            places=5,
        )
        self.assertEqual(
            fresh["example.com:443:sqli:SQLi"]["finding_id"], "finding:key"
        )
        self.assertAlmostEqual(
            fresh["example.com:443:sqli:Missing"]["confidence"], 0.0, places=6
        )
        self.assertTrue(fresh["example.com:443:sqli:Missing"]["stale"])


if __name__ == "__main__":
    unittest.main()
