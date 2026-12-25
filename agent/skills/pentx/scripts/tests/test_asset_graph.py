#!/usr/bin/env python3
from __future__ import annotations

import sys
import unittest
from copy import deepcopy
from dataclasses import FrozenInstanceError
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from asset_graph import (
    DIRECTIONS,
    EDGE_DIMENSION_BY_TYPE,
    EDGE_DIMENSIONS,
    EDGE_TYPES,
    GRAPH_SCHEMA_VERSION,
    NODE_TYPES,
    AssetGraph,
    GraphEdge,
    GraphNode,
)
from graph_events import (
    GENESIS_PREV_HASH,
    GRAPH_EVENT_SCHEMA_VERSION,
    GraphIntegrityError,
    GraphNotFoundError,
    GraphReadOnlyError,
    GraphSecretError,
    GraphValidationError,
    compute_event_hash,
)

MISSION = "mission-graph-test"
TS = "2026-12-21T12:00:00Z"
TS_LATER = "2026-12-21T12:05:00Z"
TS_CUSTOM = "2026-12-21T12:02:00Z"


def make_event(
    graph,
    event_type,
    payload,
    *,
    event_id=None,
    timestamp=TS,
    actor="analyst",
    mission_id=MISSION,
    version=None,
    prev_hash=None,
):
    graph_version = graph.graph_version + 1 if version is None else version
    event = {
        "schema_version": GRAPH_EVENT_SCHEMA_VERSION,
        "event_id": event_id or f"evt-{graph_version}-{event_type}",
        "graph_version": graph_version,
        "mission_id": mission_id,
        "type": event_type,
        "payload": deepcopy(payload),
        "timestamp": timestamp,
        "actor": actor,
        "prev_hash": graph.last_event_hash if prev_hash is None else prev_hash,
    }
    event["hash"] = compute_event_hash(event)
    return event


def apply_event(graph, event_type, payload, **kwargs):
    event = make_event(graph, event_type, payload, **kwargs)
    graph.apply(event)
    return event


def upsert_node_event(
    graph,
    node_id="host-1",
    node_type="Host",
    *,
    timestamp=TS,
    actor="analyst",
    event_id=None,
    **node_fields,
):
    node = {"id": node_id, "type": node_type, "confidence": 0.8, "source": "recon"}
    node.update(node_fields)
    return apply_event(
        graph,
        "node_upserted",
        {"node": node},
        timestamp=timestamp,
        actor=actor,
        event_id=event_id,
    )


def upsert_edge_event(
    graph,
    edge_id="edge-1",
    from_id="host-1",
    to_id="service-1",
    edge_type="hosts",
    *,
    timestamp=TS,
    actor="analyst",
    event_id=None,
    **edge_fields,
):
    edge = {
        "id": edge_id,
        "from": from_id,
        "to": to_id,
        "type": edge_type,
        "confidence": 0.7,
        "source": "recon",
    }
    edge.update(edge_fields)
    return apply_event(
        graph,
        "edge_upserted",
        {"edge": edge},
        timestamp=timestamp,
        actor=actor,
        event_id=event_id,
    )


def full_node_row(**overrides):
    row = {
        "id": "host-1",
        "type": "Host",
        "version": 1,
        "confidence": 0.0,
        "source": "recon",
        "labels": [],
        "properties": {},
        "created_at": TS,
        "updated_at": TS,
        "observed_at": "",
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
    row.update(overrides)
    return row


def full_edge_row(**overrides):
    row = {
        "id": "e1",
        "from": "host-1",
        "to": "svc-1",
        "type": "hosts",
        "dimension": "structural",
        "version": 1,
        "confidence": 0.0,
        "source": "snapshot",
        "labels": [],
        "properties": {},
        "created_at": TS,
        "updated_at": TS,
        "observed_at": "",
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
    row.update(overrides)
    return row


def partial_node_row(row):
    return {
        key: row[key]
        for key in ("id", "type", "version", "source", "created_at", "updated_at")
    }


def partial_edge_row(row):
    return {
        key: row[key]
        for key in ("id", "from", "to", "type", "created_at", "updated_at")
    }


def capture_exception(call):
    try:
        call()
    except Exception as exc:
        return exc
    raise AssertionError("expected an exception")


def snapshot_with(nodes, edges):
    header_graph = AssetGraph(mission_id=MISSION)
    upsert_node_event(header_graph, "header-node", "Host")
    return {
        "schema_version": GRAPH_SCHEMA_VERSION,
        "mission_id": MISSION,
        "graph_version": 1,
        "last_event_hash": header_graph.last_event_hash,
        "policy_version": "",
        "nodes": deepcopy(nodes),
        "edges": deepcopy(edges),
    }


class AssetGraphModelTest(unittest.TestCase):
    def setUp(self):
        self.graph = AssetGraph(mission_id=MISSION)

    def test_contract_constants(self):
        self.assertEqual(
            NODE_TYPES,
            {
                "Host",
                "Service",
                "Endpoint",
                "Identity",
                "Data",
                "Finding",
                "Technique",
                "Evidence",
                "BusinessAsset",
            },
        )
        self.assertEqual(
            EDGE_DIMENSIONS,
            {
                "structural": (
                    "hosts",
                    "exposes",
                    "resolves_to",
                    "contains",
                ),
                "behavioral": (
                    "authenticates",
                    "reads",
                    "writes",
                    "triggers",
                    "depends_on",
                ),
                "contextual": (
                    "owned_by",
                    "impacts",
                    "related_to",
                    "observed_on",
                ),
            },
        )
        self.assertEqual(len(EDGE_TYPES), 13)
        for dimension, edge_types in EDGE_DIMENSIONS.items():
            for edge_type in edge_types:
                self.assertEqual(EDGE_DIMENSION_BY_TYPE[edge_type], dimension)
        self.assertEqual(DIRECTIONS, {"in", "out", "both"})
        self.assertEqual(GRAPH_SCHEMA_VERSION, 1)

    def test_node_upsert_update_and_queries(self):
        event = upsert_node_event(
            self.graph,
            "host-a",
            "Host",
            confidence=0.9,
            labels=["edge", "edge", "prod"],
            properties={"address": "10.0.0.5", "ports": [443, 8443]},
            observed_at=TS,
            evidence_ids=["ev-0"],
        )
        upsert_node_event(self.graph, "svc-b", "Service", confidence=0.5)
        last_node_event = upsert_node_event(
            self.graph, "host-c", "Host", confidence=0.2
        )

        host = self.graph.get_node("host-a")
        self.assertEqual(host.type, "Host")
        self.assertEqual(host.version, 1)
        self.assertEqual(host.confidence, 0.9)
        self.assertEqual(host.labels, ("edge", "prod"))
        self.assertEqual(host.properties["address"], "10.0.0.5")
        self.assertEqual(host.created_at, TS)
        self.assertEqual(host.updated_at, TS)
        self.assertEqual(host.observed_at, TS)
        self.assertEqual(host.source, "recon")
        self.assertEqual(host.evidence_ids, ("ev-0",))
        self.assertEqual(self.graph.graph_version, 3)
        self.assertEqual(self.graph.last_event_hash, last_node_event["hash"])

        self.assertEqual(
            [node.id for node in self.graph.nodes()],
            ["host-a", "host-c", "svc-b"],
        )
        self.assertEqual(
            [node.id for node in self.graph.nodes("Host")], ["host-a", "host-c"]
        )
        self.assertEqual(
            [node.id for node in self.graph.nodes("Service")], ["svc-b"]
        )

        updated = upsert_node_event(
            self.graph,
            "host-a",
            "Host",
            version=2,
            confidence=0.4,
            source="scanner",
            labels=["updated"],
            properties={"address": "10.0.0.6"},
            observed_at=TS_LATER,
        )
        host = self.graph.get_node("host-a")
        self.assertEqual(host.version, 2)
        self.assertEqual(host.confidence, 0.4)
        self.assertEqual(host.source, "scanner")
        self.assertEqual(host.labels, ("updated",))
        self.assertEqual(host.properties, {"address": "10.0.0.6"})
        self.assertEqual(host.created_at, TS)
        self.assertEqual(host.updated_at, TS)
        self.assertEqual(host.observed_at, TS_LATER)
        self.assertEqual(self.graph.last_event_hash, updated["hash"])

    def test_node_upsert_validation(self):
        upsert_node_event(self.graph, "host-1", "Host", confidence=1.0)

        bad_cases = [
            {"id": "host-1", "type": "Service"},
            {"id": "host-1", "type": "Host", "version": 3},
            {"id": "host-x", "type": "Unknown"},
            {"id": "host-x", "type": "Host", "confidence": 1.1},
            {"id": "host-x", "type": "Host", "confidence": True},
            {"id": "host-x", "type": "Host", "unknown": 1},
            {"type": "Host"},
            {"id": "", "type": "Host"},
            {"id": "host-x", "type": "Host", "labels": "not-a-list"},
            {"id": "host-x", "type": "Host", "properties": {"x": float("nan")}},
            {"id": "host-x", "type": "Host", "created_at": "not-a-timestamp"},
            {"id": "host-x", "type": "Host", "trust": -0.1},
            {"id": "host-x", "type": "Host", "conflict_state": "weird"},
        ]
        for raw_node in bad_cases:
            with self.subTest(raw_node=raw_node):
                with self.assertRaises(GraphValidationError):
                    apply_event(self.graph, "node_upserted", {"node": raw_node})
        self.assertEqual(self.graph.graph_version, 1)

        with self.assertRaises(GraphValidationError):
            apply_event(self.graph, "node_upserted", {"node": "not-an-object"})
        with self.assertRaises(GraphValidationError):
            apply_event(
                self.graph,
                "node_upserted",
                {"node": {"id": "n", "type": "Host"}, "x": 1},
            )

    def test_edge_upsert_filters_and_neighbors(self):
        for node_id, node_type in (
            ("host-1", "Host"),
            ("svc-1", "Service"),
            ("ep-1", "Endpoint"),
            ("user-1", "Identity"),
        ):
            upsert_node_event(self.graph, node_id, node_type, timestamp=TS)

        e1 = upsert_edge_event(self.graph, "e-host", "host-1", "svc-1", "hosts")
        e2 = upsert_edge_event(self.graph, "e-expose", "svc-1", "ep-1", "exposes")
        e3 = upsert_edge_event(
            self.graph, "e-auth", "user-1", "svc-1", "authenticates"
        )

        edge = self.graph.get_edge("e-host")
        self.assertEqual(edge.from_id, "host-1")
        self.assertEqual(edge.to_id, "svc-1")
        self.assertEqual(edge.dimension, "structural")
        self.assertEqual(edge.version, 1)
        self.assertEqual(edge.confidence, 0.7)
        self.assertEqual(self.graph.last_event_hash, e3["hash"])

        self.assertEqual(
            [item.id for item in self.graph.edges(dimension="structural")],
            ["e-expose", "e-host"],
        )
        self.assertEqual(
            [item.id for item in self.graph.edges(dimension="behavioral")],
            ["e-auth"],
        )
        self.assertEqual(
            [item.id for item in self.graph.edges(from_id="svc-1")], ["e-expose"]
        )
        self.assertEqual(
            [item.id for item in self.graph.edges(to_id="svc-1")],
            ["e-auth", "e-host"],
        )
        self.assertEqual(
            [item.id for item in self.graph.edges(edge_type="hosts")], ["e-host"]
        )

        self.assertEqual(
            [n.id for n in self.graph.neighbors("svc-1", direction="in")],
            ["host-1", "user-1"],
        )
        self.assertEqual(
            [n.id for n in self.graph.neighbors("svc-1", direction="out")],
            ["ep-1"],
        )
        self.assertEqual(
            [n.id for n in self.graph.neighbors("svc-1", direction="both")],
            ["ep-1", "host-1", "user-1"],
        )
        self.assertEqual(
            [
                n.id
                for n in self.graph.neighbors(
                    "svc-1", direction="in", edge_type="authenticates"
                )
            ],
            ["user-1"],
        )
        self.assertEqual(
            [
                n.id
                for n in self.graph.neighbors(
                    "svc-1", direction="out", dimension="behavioral"
                )
            ],
            [],
        )
        with self.assertRaises(GraphNotFoundError):
            self.graph.neighbors("missing")
        with self.assertRaises(GraphValidationError):
            self.graph.neighbors("svc-1", direction="sideways")
        with self.assertRaises(GraphValidationError):
            self.graph.edges(edge_type="unknown")
        with self.assertRaises(GraphValidationError):
            self.graph.edges(dimension="unknown")

        updated = upsert_edge_event(
            self.graph,
            "e-host",
            "host-1",
            "svc-1",
            "hosts",
            version=2,
            confidence=0.3,
            labels=["confirmed"],
        )
        edge = self.graph.get_edge("e-host")
        self.assertEqual(edge.version, 2)
        self.assertEqual(edge.confidence, 0.3)
        self.assertEqual(edge.labels, ("confirmed",))
        self.assertEqual(edge.updated_at, TS)
        self.assertEqual(self.graph.last_event_hash, updated["hash"])

    def test_edge_upsert_validation(self):
        upsert_node_event(self.graph, "host-1", "Host")
        upsert_node_event(self.graph, "svc-1", "Service")

        bad_cases = [
            {"id": "e1", "from": "host-1", "to": "missing", "type": "hosts"},
            {"id": "e1", "from": "host-1", "to": "svc-1", "type": "bogus"},
            {
                "id": "e1",
                "from": "host-1",
                "to": "svc-1",
                "type": "hosts",
                "dimension": "behavioral",
            },
            {
                "id": "e1",
                "from": "host-1",
                "to": "svc-1",
                "type": "hosts",
                "version": 2,
            },
            {
                "id": "e1",
                "from": "host-1",
                "to": "svc-1",
                "type": "hosts",
                "extra": True,
            },
        ]
        for raw_edge in bad_cases:
            with self.subTest(raw_edge=raw_edge):
                with self.assertRaises(GraphValidationError):
                    apply_event(self.graph, "edge_upserted", {"edge": raw_edge})
        self.assertEqual(self.graph.edges(), ())

        upsert_edge_event(self.graph, "e1", "host-1", "svc-1", "hosts")
        for change in (
            {"to": "host-1"},
            {"type": "depends_on"},
            {"dimension": "contextual"},
            {"version": 3},
        ):
            raw = {
                "id": "e1",
                "from": "host-1",
                "to": "svc-1",
                "type": "hosts",
                "version": 2,
            }
            raw.update(change)
            with self.subTest(change=change):
                with self.assertRaises(GraphValidationError):
                    apply_event(self.graph, "edge_upserted", {"edge": raw})

    def test_node_invalidation_cascades_and_preserves_history(self):
        upsert_node_event(self.graph, "host-1", "Host", timestamp=TS)
        upsert_node_event(self.graph, "svc-1", "Service", timestamp=TS)
        upsert_node_event(self.graph, "ep-1", "Endpoint", timestamp=TS)
        upsert_node_event(self.graph, "user-1", "Identity", timestamp=TS)
        upsert_edge_event(self.graph, "e-host", "host-1", "svc-1", "hosts")
        upsert_edge_event(self.graph, "e-expose", "svc-1", "ep-1", "exposes")
        upsert_edge_event(
            self.graph, "e-auth", "user-1", "svc-1", "authenticates"
        )
        upsert_edge_event(
            self.graph, "e-owner", "user-1", "host-1", "owned_by"
        )

        apply_event(
            self.graph,
            "node_invalidated",
            {
                "node_id": "svc-1",
                "reason": "service retired",
                "invalidated_at": TS_CUSTOM,
            },
            timestamp=TS_LATER,
            actor="operator",
        )

        with self.assertRaises(GraphNotFoundError):
            self.graph.get_node("svc-1")
        history_node = self.graph.get_node("svc-1", include_invalidated=True)
        self.assertTrue(history_node.invalidated)
        self.assertEqual(history_node.version, 2)
        self.assertEqual(history_node.updated_at, TS_LATER)
        self.assertEqual(history_node.invalidated_at, TS_CUSTOM)
        self.assertEqual(history_node.invalidated_by, "operator")
        self.assertEqual(history_node.invalidated_reason, "service retired")
        self.assertEqual(
            [n.id for n in self.graph.nodes()], ["ep-1", "host-1", "user-1"]
        )
        self.assertEqual(
            [n.id for n in self.graph.nodes(include_invalidated=True)],
            ["ep-1", "host-1", "svc-1", "user-1"],
        )
        self.assertEqual(
            [n.id for n in self.graph.nodes("Service")], []
        )
        self.assertEqual(
            [n.id for n in self.graph.nodes("Service", include_invalidated=True)],
            ["svc-1"],
        )

        self.assertEqual(
            [e.id for e in self.graph.edges()], ["e-owner"]
        )
        for edge_id in ("e-host", "e-expose", "e-auth"):
            with self.assertRaises(GraphNotFoundError):
                self.graph.get_edge(edge_id)
            edge = self.graph.get_edge(edge_id, include_invalidated=True)
            self.assertTrue(edge.invalidated)
            self.assertEqual(edge.version, 2)
            self.assertEqual(edge.invalidated_at, TS_CUSTOM)
            self.assertEqual(edge.invalidated_reason, "endpoint invalidated")
            self.assertEqual(edge.invalidated_by, "operator")
        self.assertEqual(
            [e.id for e in self.graph.edges(include_invalidated=True)],
            ["e-auth", "e-expose", "e-host", "e-owner"],
        )
        self.assertEqual(
            [n.id for n in self.graph.neighbors("host-1")], ["user-1"]
        )
        self.assertEqual(
            [e.id for e in self.graph.edges(from_id="svc-1")], []
        )

        with self.assertRaises(GraphValidationError):
            apply_event(
                self.graph,
                "node_invalidated",
                {"node_id": "svc-1", "reason": "again"},
            )
        with self.assertRaises(GraphValidationError):
            apply_event(
                self.graph,
                "node_upserted",
                {"node": {"id": "svc-1", "type": "Service", "version": 3}},
            )
        with self.assertRaises(GraphValidationError):
            apply_event(self.graph, "node_invalidated", {"node_id": "missing"})

        snapshot = self.graph.to_dict()
        restored = AssetGraph.from_snapshot(snapshot)
        self.assertEqual(restored.to_dict(), snapshot)
        self.assertEqual(
            [e.id for e in restored.edges(include_invalidated=True)],
            ["e-auth", "e-expose", "e-host", "e-owner"],
        )
        self.assertEqual([e.id for e in restored.edges()], ["e-owner"])

    def test_edge_invalidation_custom_timestamp(self):
        upsert_node_event(self.graph, "host-1", "Host")
        upsert_node_event(self.graph, "svc-1", "Service")
        upsert_edge_event(self.graph, "e1", "host-1", "svc-1", "hosts")

        apply_event(
            self.graph,
            "edge_invalidated",
            {"edge_id": "e1", "reason": "stale", "invalidated_at": TS_CUSTOM},
            timestamp=TS_LATER,
            actor="operator",
        )
        self.assertEqual(self.graph.edges(), ())
        edge = self.graph.get_edge("e1", include_invalidated=True)
        self.assertTrue(edge.invalidated)
        self.assertEqual(edge.version, 2)
        self.assertEqual(edge.updated_at, TS_LATER)
        self.assertEqual(edge.invalidated_at, TS_CUSTOM)
        self.assertEqual(edge.invalidated_by, "operator")
        self.assertEqual(edge.invalidated_reason, "stale")
        self.assertEqual(
            [e.id for e in self.graph.edges(include_invalidated=True)], ["e1"]
        )
        with self.assertRaises(GraphValidationError):
            apply_event(self.graph, "edge_invalidated", {"edge_id": "e1"})
        with self.assertRaises(GraphValidationError):
            apply_event(self.graph, "edge_invalidated", {"edge_id": "missing"})

    def test_confidence_updated_node_and_edge(self):
        upsert_node_event(self.graph, "host-1", "Host", timestamp=TS)
        upsert_node_event(self.graph, "svc-1", "Service", timestamp=TS)
        upsert_edge_event(self.graph, "e1", "host-1", "svc-1", "hosts")

        apply_event(
            self.graph,
            "confidence_updated",
            {
                "node_id": "host-1",
                "confidence": 0.95,
                "source": "validated",
                "trust": 0.7,
                "signals": [{"kind": "replay", "value": 2}],
                "provenance": [{"artifact": "art-1"}],
                "observed_at": TS_LATER,
                "conflict_state": "conflict",
            },
            timestamp=TS_LATER,
        )
        node = self.graph.get_node("host-1")
        self.assertEqual(node.version, 2)
        self.assertEqual(node.confidence, 0.95)
        self.assertEqual(node.source, "validated")
        self.assertEqual(node.trust, 0.7)
        self.assertEqual(node.signals, ({"kind": "replay", "value": 2},))
        self.assertEqual(node.provenance, ({"artifact": "art-1"},))
        self.assertEqual(node.observed_at, TS_LATER)
        self.assertEqual(node.conflict_state, "conflict")
        self.assertEqual(node.updated_at, TS_LATER)

        apply_event(
            self.graph,
            "confidence_updated",
            {
                "target_type": "edge",
                "target_id": "e1",
                "confidence": 0.25,
                "provenance": [{"artifact": "art-2"}],
                "conflict_state": "resolved",
            },
            timestamp=TS_LATER,
        )
        edge = self.graph.get_edge("e1")
        self.assertEqual(edge.version, 2)
        self.assertEqual(edge.confidence, 0.25)
        self.assertEqual(edge.provenance, ({"artifact": "art-2"},))
        self.assertEqual(edge.conflict_state, "resolved")
        self.assertEqual(edge.observed_at, TS_LATER)

        apply_event(
            self.graph,
            "confidence_updated",
            {"edge_id": "e1", "confidence": 0.1},
        )
        self.assertEqual(self.graph.get_edge("e1").version, 3)

        for payload in (
            {"node_id": "host-1", "confidence": 2.0},
            {"node_id": "host-1"},
            {"node_id": "host-1", "edge_id": "e1", "confidence": 0.5},
            {"node_id": "missing", "confidence": 0.5},
            {"node_id": "host-1", "confidence": 0.5, "conflict_state": "bad"},
            {
                "node_id": "host-1",
                "confidence": 0.5,
                "provenance": {"not": "a-list"},
            },
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(GraphValidationError):
                    apply_event(self.graph, "confidence_updated", payload)

    def test_evidence_linked(self):
        upsert_node_event(self.graph, "host-1", "Host")
        upsert_node_event(self.graph, "svc-1", "Service")
        upsert_node_event(self.graph, "ev-1", "Evidence")
        upsert_node_event(self.graph, "not-evidence", "Finding")
        upsert_edge_event(self.graph, "e1", "host-1", "svc-1", "hosts")

        apply_event(
            self.graph,
            "evidence_linked",
            {"evidence_id": "ev-1", "node_id": "host-1"},
        )
        node = self.graph.get_node("host-1")
        self.assertEqual(node.version, 2)
        self.assertEqual(node.evidence_ids, ("ev-1",))

        apply_event(
            self.graph,
            "evidence_linked",
            {
                "evidence_id": "ev-1",
                "target_type": "edge",
                "target_id": "e1",
            },
        )
        self.assertEqual(self.graph.get_edge("e1").version, 2)
        self.assertEqual(self.graph.get_edge("e1").evidence_ids, ("ev-1",))

        for payload in (
            {"evidence_id": "ev-1", "node_id": "host-1"},
            {"evidence_id": "ev-1", "edge_id": "e1"},
            {"evidence_id": "not-evidence", "node_id": "host-1"},
            {"evidence_id": "missing", "node_id": "host-1"},
            {"evidence_id": "ev-1", "node_id": "missing"},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(GraphValidationError):
                    apply_event(self.graph, "evidence_linked", payload)

    def test_fact_superseded(self):
        upsert_node_event(self.graph, "old-host", "Host")
        upsert_node_event(self.graph, "new-host", "Host")
        upsert_node_event(self.graph, "svc-1", "Service")
        upsert_edge_event(self.graph, "old-edge", "old-host", "svc-1", "hosts")
        upsert_edge_event(self.graph, "new-edge", "new-host", "svc-1", "hosts")

        apply_event(
            self.graph,
            "fact_superseded",
            {
                "edge_id": "old-edge",
                "superseded_by": "new-edge",
                "reason": "moved",
            },
        )
        old_edge = self.graph.get_edge("old-edge", include_invalidated=True)
        self.assertTrue(old_edge.invalidated)
        self.assertEqual(old_edge.superseded_by, "new-edge")
        self.assertEqual(old_edge.invalidated_reason, "moved")

        apply_event(
            self.graph,
            "fact_superseded",
            {
                "node_id": "old-host",
                "superseded_by": "new-host",
                "reason": "renamed",
            },
        )
        old = self.graph.get_node("old-host", include_invalidated=True)
        self.assertTrue(old.invalidated)
        self.assertEqual(old.superseded_by, "new-host")
        self.assertEqual(old.invalidated_reason, "renamed")
        self.assertEqual(
            [e.id for e in self.graph.edges()], ["new-edge"]
        )

        for payload in (
            {},
            {"node_id": "new-host", "superseded_by": "new-host"},
            {"node_id": "new-host", "superseded_by": "missing"},
            {"node_id": "old-host", "superseded_by": "new-host"},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(GraphValidationError):
                    apply_event(self.graph, "fact_superseded", payload)

    def test_policy_changed_and_budget_signal(self):
        upsert_node_event(self.graph, "host-1", "Host")
        apply_event(
            self.graph,
            "policy_changed",
            {"policy_version": "2026.12", "reason": "scope narrowed"},
        )
        self.assertEqual(self.graph.policy_version, "2026.12")
        self.assertEqual(self.graph.graph_version, 2)

        apply_event(
            self.graph,
            "budget_signal",
            {
                "action": "scan.web",
                "target": "example.com",
                "branch_id": "main",
                "mission_id": MISSION,
                "epoch": 1,
                "schema_version": 2,
                "policy_version": "2026.12",
                "detection_score": 0.4,
                "previous_score": 0.2,
                "signals": ["waf"],
                "resistance": False,
                "stable": True,
            },
        )
        self.assertEqual(self.graph.graph_version, 3)
        self.assertEqual(self.graph.policy_version, "2026.12")
        self.assertEqual([n.id for n in self.graph.nodes()], ["host-1"])

        for event_type, payload in (
            ("policy_changed", {"policy_version": ""}),
            ("policy_changed", {}),
            ("budget_signal", {"mission_id": "other-mission"}),
            ("budget_signal", {"resistance": "no"}),
            ("budget_signal", {"detection_score": 3}),
            ("budget_signal", {"epoch": -1}),
            ("budget_signal", {"signals": "waf"}),
            ("budget_signal", {"unknown": 1}),
        ):
            with self.subTest(event_type=event_type, payload=payload):
                with self.assertRaises(GraphValidationError):
                    apply_event(self.graph, event_type, payload)

    def test_envelope_validation_read_only_and_no_partial_mutation(self):
        first = upsert_node_event(self.graph, "host-1", "Host")
        valid = make_event(
            self.graph,
            "node_upserted",
            {"node": {"id": "svc-1", "type": "Service"}},
        )
        self.graph.validate_event(valid)
        self.assertEqual(self.graph.graph_version, 1)
        self.assertEqual(self.graph.last_event_hash, first["hash"])
        self.assertEqual([n.id for n in self.graph.nodes()], ["host-1"])

        tampered = deepcopy(valid)
        tampered["payload"]["node"]["type"] = "Host"
        with self.assertRaises(GraphIntegrityError) as caught:
            self.graph.apply(tampered)
        self.assertIn("Integrity-Error", str(caught.exception))

        wrong_prev = make_event(
            self.graph,
            "node_upserted",
            {"node": {"id": "svc-1", "type": "Service"}},
            prev_hash=GENESIS_PREV_HASH,
        )
        with self.assertRaises(GraphIntegrityError):
            self.graph.apply(wrong_prev)

        wrong_version = make_event(
            self.graph,
            "node_upserted",
            {"node": {"id": "svc-1", "type": "Service"}},
            version=3,
        )
        with self.assertRaises(GraphIntegrityError):
            self.graph.apply(wrong_version)

        other_mission = make_event(
            self.graph,
            "node_upserted",
            {"node": {"id": "svc-1", "type": "Service"}},
            mission_id="other",
        )
        with self.assertRaises(GraphValidationError):
            self.graph.apply(other_mission)

        bad_envelopes = []
        missing = deepcopy(valid)
        missing.pop("actor")
        bad_envelopes.append(missing)
        extra = deepcopy(valid)
        extra["extra"] = 1
        bad_envelopes.append(extra)
        wrong_schema = deepcopy(valid)
        wrong_schema["schema_version"] = "2.0"
        bad_envelopes.append(wrong_schema)
        bad_timestamp = deepcopy(valid)
        bad_timestamp["timestamp"] = "not-a-timestamp"
        bad_timestamp["hash"] = compute_event_hash(bad_timestamp)
        bad_envelopes.append(bad_timestamp)
        bad_type = deepcopy(valid)
        bad_type["type"] = "unknown_event"
        bad_type["hash"] = compute_event_hash(bad_type)
        bad_envelopes.append(bad_type)
        for envelope in bad_envelopes:
            with self.assertRaises(GraphValidationError):
                self.graph.apply(envelope)

        self.assertEqual(self.graph.graph_version, 1)
        self.assertEqual(self.graph.last_event_hash, first["hash"])
        self.assertEqual([n.id for n in self.graph.nodes()], ["host-1"])

        self.graph.apply(valid)
        self.assertEqual(self.graph.graph_version, 2)
        self.assertEqual(
            [n.id for n in self.graph.nodes()], ["host-1", "svc-1"]
        )
        self.graph.mark_read_only("corrupted state")
        self.assertTrue(self.graph.read_only)
        next_event = make_event(
            self.graph,
            "confidence_updated",
            {"node_id": "host-1", "confidence": 0.5},
        )
        with self.assertRaises(GraphReadOnlyError) as caught:
            self.graph.apply(next_event)
        self.assertIn("Integrity-Error", str(caught.exception))
        self.assertEqual(self.graph.graph_version, 2)
        self.assertTrue(self.graph.read_only)

    def test_secrets_rejected_without_leaking(self):
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
        cases = [
            (
                "node_upserted",
                {"node": {"id": "host-1", "type": "Host", "properties": {"password": "hunter2"}}},
                "hunter2",
            ),
            (
                "node_upserted",
                {"node": {"id": "host-1", "type": "Host", "properties": {"note": aws_key}}},
                aws_key,
            ),
            (
                "node_upserted",
                {"node": {"id": "host-1", "type": "Host", "source": f"Bearer {jwt}"}},
                jwt,
            ),
            (
                "node_upserted",
                {"node": {"id": "host-1", "type": "Host", "labels": ["token=abc123"]}},
                "abc123",
            ),
        ]
        for event_type, payload, secret_value in cases:
            with self.subTest(secret_value=secret_value):
                event = make_event(self.graph, event_type, payload)
                with self.assertRaises(GraphSecretError) as caught:
                    self.graph.apply(event)
                self.assertNotIn(secret_value, str(caught.exception))
        self.assertEqual(self.graph.graph_version, 0)
        self.assertEqual(self.graph.nodes(), ())

        with self.assertRaises(GraphSecretError):
            GraphNode(
                id="host-1",
                type="Host",
                version=1,
                confidence=0.5,
                source="recon",
                properties={"api_key": "abc"},
                created_at=TS,
                updated_at=TS,
            )
        with self.assertRaises(GraphSecretError):
            GraphNode(
                id="host-1",
                type="Host",
                version=1,
                confidence=0.5,
                source=f"Bearer {jwt}",
                created_at=TS,
                updated_at=TS,
            )
        with self.assertRaises(GraphSecretError):
            GraphEdge(
                id="e1",
                from_id="host-1",
                to_id="svc-1",
                type="hosts",
                source="recon",
                labels=["AKIAIOSFODNN7EXAMPLE"],
                created_at=TS,
                updated_at=TS,
            )

    def _assert_same_failure(self, reference_call, parsed_call):
        expected = capture_exception(reference_call)
        actual = capture_exception(parsed_call)
        self.assertIs(type(actual), type(expected))
        self.assertEqual(str(actual), str(expected))

    def test_snapshot_fast_paths_match_direct_model_validation(self):
        spaced_node = full_node_row(id="host rich", source="recon source")
        rich_node = full_node_row(
            id="host-rich",
            version=2,
            confidence=0.75,
            labels=["prod", "edge"],
            properties={"address": "10.0.0.5", "ports": [443, 8443]},
            updated_at=TS_LATER,
            observed_at=TS_CUSTOM,
            trust=0.8,
            provenance=[{"artifact": "art-1"}],
            signals=[{"kind": "replay", "value": 2}],
            conflict_state="resolved",
            evidence_ids=["ev-0"],
        )
        invalidated_node = full_node_row(
            id="host-old",
            version=2,
            confidence=0.4,
            labels=["legacy"],
            invalidated=True,
            invalidated_at=TS_CUSTOM,
            invalidated_by="analyst",
            invalidated_reason="gone",
            superseded_by="host-rich",
        )
        for row in (full_node_row(), spaced_node, rich_node, invalidated_node):
            with self.subTest(kind="node", row=row):
                parsed = AssetGraph._node_from_snapshot(deepcopy(row))
                reference = GraphNode(**deepcopy(row))
                self.assertEqual(parsed.to_dict(), reference.to_dict())

        default_node = GraphNode(
            id="host-1",
            type="Host",
            version=1,
            confidence=0.0,
            source="recon",
            created_at=TS,
            updated_at=TS,
        )
        full_default_node = default_node.to_dict()
        for row in (full_default_node, partial_node_row(full_default_node)):
            with self.subTest(kind="default-node", row=row):
                parsed = AssetGraph._node_from_snapshot(deepcopy(row))
                self.assertEqual(parsed.to_dict(), default_node.to_dict())

        spaced_edge = full_edge_row(
            id="e rich",
            **{"from": "host rich", "to": "svc 1"},
            source="recon source",
        )
        rich_edge = full_edge_row(
            id="e-rich",
            version=2,
            confidence=0.65,
            source="recon",
            labels=["prod"],
            properties={"port": 443},
            updated_at=TS_LATER,
            observed_at=TS_CUSTOM,
            trust=0.9,
            provenance=[{"artifact": "art-1"}],
            signals=[{"kind": "replay", "value": 2}],
            conflict_state="resolved",
            evidence_ids=["ev-0"],
        )
        invalidated_edge = full_edge_row(
            id="e-old",
            version=2,
            confidence=0.3,
            source="recon",
            invalidated=True,
            invalidated_at=TS_CUSTOM,
            invalidated_by="analyst",
            invalidated_reason="gone",
            superseded_by="e-rich",
        )

        def edge_reference(row):
            kwargs = deepcopy(row)
            kwargs["from_id"] = kwargs.pop("from")
            kwargs["to_id"] = kwargs.pop("to")
            return GraphEdge(**kwargs)

        for row in (
            full_edge_row(),
            spaced_edge,
            rich_edge,
            invalidated_edge,
        ):
            with self.subTest(kind="edge", row=row):
                parsed = AssetGraph._edge_from_snapshot(deepcopy(row))
                reference = edge_reference(row)
                self.assertEqual(parsed.to_dict(), reference.to_dict())

        default_edge = GraphEdge(
            id="e1",
            from_id="host-1",
            to_id="svc-1",
            type="hosts",
            source="snapshot",
            created_at=TS,
            updated_at=TS,
        )
        full_default_edge = default_edge.to_dict()
        for row in (full_default_edge, partial_edge_row(full_default_edge)):
            with self.subTest(kind="default-edge", row=row):
                parsed = AssetGraph._edge_from_snapshot(deepcopy(row))
                self.assertEqual(parsed.to_dict(), default_edge.to_dict())

        full_snapshot = snapshot_with(
            [
                full_node_row(),
                full_node_row(id="svc-1", type="Service"),
            ],
            [full_edge_row()],
        )
        partial_snapshot = snapshot_with(
            [
                partial_node_row(full_node_row()),
                partial_node_row(full_node_row(id="svc-1", type="Service")),
            ],
            [partial_edge_row(full_edge_row())],
        )
        restored_full = AssetGraph.from_snapshot(full_snapshot)
        restored_partial = AssetGraph.from_snapshot(partial_snapshot)
        self.assertEqual(restored_full.to_dict(), restored_partial.to_dict())
        self.assertEqual(
            restored_full.get_node("host-1").to_dict(), full_node_row()
        )
        self.assertEqual(restored_full.get_edge("e1").to_dict(), full_edge_row())

    def test_snapshot_invalid_rows_match_direct_model_validation(self):
        node_overrides = [
            {"id": ""},
            {"id": " bad id"},
            {"id": "x" * 300},
            {"id": 7},
            {"type": "Unknown"},
            {"type": None},
            {"version": 0},
            {"version": True},
            {"version": "1"},
            {"confidence": -0.1},
            {"confidence": 1.1},
            {"confidence": float("inf")},
            {"confidence": True},
            {"confidence": "0.5"},
            {"source": ""},
            {"source": " bad source"},
            {"created_at": "not-a-timestamp"},
            {"updated_at": "2026-12-20T12:00:00Z"},
            {"observed_at": "not-a-timestamp"},
            {"trust": -0.1},
            {"trust": True},
            {"labels": ["bad\nlabel"]},
            {"labels": "prod"},
            {"properties": {"bad": {1, 2}}},
            {"conflict_state": "unknown"},
            {"evidence_ids": [" bad id"]},
            {"invalidated": "yes"},
            {"invalidated": True},
            {"invalidated_at": "2026-12-20T12:00:00Z"},
            {"invalidated_by": 7},
            {"invalidated_by": " bad actor"},
            {"invalidated_reason": "bad\nreason"},
            {"superseded_by": " bad id"},
        ]
        node_reference = {
            "id": "host-1",
            "type": "Host",
            "version": 1,
            "confidence": 0.0,
            "source": "recon",
            "created_at": TS,
            "updated_at": TS,
        }
        for overrides in node_overrides:
            full_row = full_node_row()
            full_row.update(overrides)
            partial_row = partial_node_row(full_node_row())
            partial_row.update(overrides)
            direct_full = dict(node_reference)
            direct_full.update(overrides)
            direct_partial = dict(node_reference)
            direct_partial.update(overrides)
            with self.subTest(kind="node", overrides=overrides):
                self._assert_same_failure(
                    lambda: GraphNode(**deepcopy(direct_full)),
                    lambda: AssetGraph._node_from_snapshot(deepcopy(full_row)),
                )
                self._assert_same_failure(
                    lambda: GraphNode(**deepcopy(direct_partial)),
                    lambda: AssetGraph._node_from_snapshot(deepcopy(partial_row)),
                )

        edge_overrides = [
            {"id": ""},
            {"id": " bad id"},
            {"from": ""},
            {"from": " bad id"},
            {"to": ""},
            {"to": " bad id"},
            {"type": "Unknown"},
            {"dimension": "behavioral"},
            {"dimension": "unknown"},
            {"version": 0},
            {"version": True},
            {"confidence": -0.1},
            {"confidence": float("nan")},
            {"source": ""},
            {"source": " bad source"},
            {"created_at": "not-a-timestamp"},
            {"updated_at": "2026-12-20T12:00:00Z"},
            {"observed_at": "not-a-timestamp"},
            {"trust": 2.0},
            {"labels": ["bad\nlabel"]},
            {"properties": {"bad": {1, 2}}},
            {"conflict_state": "unknown"},
            {"evidence_ids": [" bad id"]},
            {"invalidated": "yes"},
            {"invalidated": True},
            {"invalidated_at": "2026-12-20T12:00:00Z"},
            {"invalidated_by": 7},
            {"invalidated_by": " bad actor"},
            {"invalidated_reason": "bad\nreason"},
            {"superseded_by": " bad id"},
        ]
        edge_reference = {
            "id": "e1",
            "from_id": "host-1",
            "to_id": "svc-1",
            "type": "hosts",
            "source": "snapshot",
            "created_at": TS,
            "updated_at": TS,
        }

        def direct_edge_kwargs(overrides):
            kwargs = deepcopy(edge_reference)
            for key, value in overrides.items():
                mapped = {"from": "from_id", "to": "to_id"}.get(key, key)
                kwargs[mapped] = deepcopy(value)
            return kwargs

        for overrides in edge_overrides:
            full_row = full_edge_row()
            full_row.update(overrides)
            partial_row = partial_edge_row(full_edge_row())
            partial_row.update(overrides)
            with self.subTest(kind="edge", overrides=overrides):
                self._assert_same_failure(
                    lambda: GraphEdge(**direct_edge_kwargs(overrides)),
                    lambda: AssetGraph._edge_from_snapshot(deepcopy(full_row)),
                )
                self._assert_same_failure(
                    lambda: GraphEdge(**direct_edge_kwargs(overrides)),
                    lambda: AssetGraph._edge_from_snapshot(deepcopy(partial_row)),
                )

    def test_snapshot_secret_scan_matches_complete_and_partial_rows(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        node_variants = [
            ("id", secret),
            ("source", secret),
            ("invalidated_by", secret),
            ("invalidated_reason", secret),
            ("superseded_by", secret),
            ("labels", [secret]),
            ("evidence_ids", [secret]),
            ("properties", {"note": secret}),
            ("provenance", [{"artifact": secret}]),
            ("signals", [{"kind": secret}]),
            ("properties", {"token": "abc"}),
        ]
        for field, value in node_variants:
            node_full = full_node_row(**{field: value})
            nodes_full = [
                node_full,
                full_node_row(id="svc-1", type="Service"),
            ]
            nodes_partial = [
                partial_node_row(full_node_row()),
                partial_node_row(full_node_row(id="svc-1", type="Service")),
            ]
            nodes_partial[0][field] = deepcopy(value)
            for label, snapshot in (
                (
                    "full",
                    snapshot_with(nodes_full, [full_edge_row()]),
                ),
                (
                    "partial",
                    snapshot_with(
                        nodes_partial,
                        [partial_edge_row(full_edge_row())],
                    ),
                ),
            ):
                with self.subTest(kind="node", field=field, value=value, label=label):
                    error = capture_exception(
                        lambda snapshot=snapshot: AssetGraph.from_snapshot(snapshot)
                    )
                    self.assertIsInstance(error, GraphSecretError)
                    self.assertNotIn(secret, str(error))

        edge_variants = [
            ("id", secret),
            ("from", secret),
            ("to", secret),
            ("source", secret),
            ("invalidated_by", secret),
            ("invalidated_reason", secret),
            ("superseded_by", secret),
            ("labels", [secret]),
            ("evidence_ids", [secret]),
            ("properties", {"note": secret}),
            ("provenance", [{"artifact": secret}]),
            ("signals", [{"kind": secret}]),
            ("properties", {"token": "abc"}),
        ]
        for field, value in edge_variants:
            edge_full = full_edge_row(**{field: value})
            nodes_full = [
                full_node_row(),
                full_node_row(id="svc-1", type="Service"),
            ]
            nodes_partial = [
                partial_node_row(full_node_row()),
                partial_node_row(full_node_row(id="svc-1", type="Service")),
            ]
            edge_partial = partial_edge_row(full_edge_row())
            edge_partial[field] = deepcopy(value)
            for label, snapshot in (
                (
                    "full",
                    snapshot_with(nodes_full, [edge_full]),
                ),
                (
                    "partial",
                    snapshot_with(nodes_partial, [edge_partial]),
                ),
            ):
                with self.subTest(kind="edge", field=field, value=value, label=label):
                    error = capture_exception(
                        lambda snapshot=snapshot: AssetGraph.from_snapshot(snapshot)
                    )
                    self.assertIsInstance(error, GraphSecretError)
                    self.assertNotIn(secret, str(error))

    def test_snapshot_roundtrip_and_validation(self):
        upsert_node_event(
            self.graph,
            "host-1",
            "Host",
            labels=["prod"],
            properties={"address": "10.0.0.5"},
        )
        upsert_node_event(self.graph, "svc-1", "Service")
        upsert_edge_event(self.graph, "e1", "host-1", "svc-1", "hosts")
        apply_event(
            self.graph,
            "policy_changed",
            {"policy_version": "p1", "reason": "initial"},
        )
        apply_event(
            self.graph,
            "node_invalidated",
            {"node_id": "svc-1", "reason": "gone"},
        )

        snapshot = self.graph.to_dict()
        self.assertEqual(
            list(snapshot),
            [
                "schema_version",
                "mission_id",
                "graph_version",
                "last_event_hash",
                "policy_version",
                "nodes",
                "edges",
            ],
        )
        self.assertEqual(
            [node["id"] for node in snapshot["nodes"]], ["host-1", "svc-1"]
        )
        self.assertEqual([edge["id"] for edge in snapshot["edges"]], ["e1"])
        self.assertEqual(snapshot["graph_version"], 5)
        self.assertEqual(snapshot["policy_version"], "p1")

        restored = AssetGraph.from_snapshot(snapshot)
        self.assertEqual(restored.to_dict(), snapshot)
        self.assertEqual(
            [n.id for n in restored.nodes()], ["host-1"]
        )
        self.assertEqual(
            [n.id for n in restored.nodes(include_invalidated=True)],
            ["host-1", "svc-1"],
        )
        self.assertEqual(restored.edges(), ())
        self.assertEqual(
            [e.id for e in restored.edges(include_invalidated=True)], ["e1"]
        )
        self.assertEqual(restored.policy_version, "p1")
        self.assertEqual(restored.last_event_hash, self.graph.last_event_hash)

        host = restored.get_node("host-1")
        self.assertEqual(host.properties, {"address": "10.0.0.5"})
        with self.assertRaises(FrozenInstanceError):
            host.confidence = 0.1
        with self.assertRaises(TypeError):
            host.properties["address"] = "changed"
        self.assertEqual(
            restored.get_node("host-1").properties["address"], "10.0.0.5"
        )

        def mutate(mutator):
            data = deepcopy(snapshot)
            mutator(data)
            return data

        invalid_snapshots = [
            mutate(lambda data: data.update({"unknown": 1})),
            mutate(lambda data: data.update({"schema_version": 2})),
            mutate(lambda data: data.update({"schema_version": True})),
            mutate(lambda data: data.update({"mission_id": ""})),
            mutate(lambda data: data.update({"graph_version": -1})),
            mutate(lambda data: data.update({"graph_version": "5"})),
            mutate(lambda data: data.update({"last_event_hash": "genesis"})),
            mutate(
                lambda data: data["nodes"].append(deepcopy(data["nodes"][0]))
            ),
            mutate(
                lambda data: data["edges"].append(deepcopy(data["edges"][0]))
            ),
            mutate(
                lambda data: data["edges"][0].update({"to": "missing-node"})
            ),
            mutate(
                lambda data: data["nodes"][0].update(
                    {"version": data["graph_version"] + 1}
                )
            ),
            mutate(
                lambda data: data["nodes"][0].update(
                    {"invalidated": True}
                )
            ),
            mutate(lambda data: data["nodes"][0].update({"source": ""})),
            mutate(
                lambda data: data["nodes"][0].update(
                    {"properties": {"token": "abc"}}
                )
            ),
            mutate(lambda data: data["nodes"][0].update({"id": "token=abc"})),
            mutate(lambda data: data["edges"][0].update({"id": "token=edge"})),
            mutate(
                lambda data: data.update(
                    {
                        "graph_version": 0,
                        "last_event_hash": GENESIS_PREV_HASH,
                        "nodes": [deepcopy(data["nodes"][0])],
                        "edges": [],
                    }
                )
            ),
        ]
        for invalid in invalid_snapshots:
            with self.subTest(invalid=invalid):
                with self.assertRaises((GraphValidationError, GraphSecretError)) as caught:
                    AssetGraph.from_snapshot(invalid)
                self.assertNotIn("token", str(caught.exception))
        with self.assertRaises(GraphValidationError):
            AssetGraph.from_snapshot([])

    def test_direct_model_validation_and_timestamp_normalization(self):
        node = GraphNode(
            id="n1",
            type="Host",
            version=1,
            confidence=0.5,
            source="recon",
            created_at="2026-12-21T14:00:00+02:00",
            updated_at="2026-12-21T14:00:00+02:00",
        )
        self.assertEqual(node.created_at, TS)
        self.assertEqual(node.updated_at, TS)

        bad_nodes = [
            {"type": "Nope"},
            {"id": "n", "type": "Host", "version": 0},
            {"id": "n", "type": "Host", "version": True},
            {"id": "n", "type": "Host", "confidence": -0.1},
            {"id": "n", "type": "Host", "confidence": float("inf")},
            {"id": "n", "type": "Host", "source": ""},
            {"id": "n", "type": "Host", "created_at": "no-zone"},
            {
                "id": "n",
                "type": "Host",
                "created_at": TS_LATER,
                "updated_at": TS,
            },
            {
                "id": "n",
                "type": "Host",
                "invalidated": True,
            },
            {
                "id": "n",
                "type": "Host",
                "invalidated_at": TS_CUSTOM,
                "created_at": TS_LATER,
                "updated_at": TS_LATER,
            },
            {"id": " n", "type": "Host"},
            {"id": "n", "type": "Host", "labels": ["bad\nlabel"]},
        ]
        for overrides in bad_nodes:
            kwargs = {
                "id": "n",
                "type": "Host",
                "version": 1,
                "confidence": 0.5,
                "source": "recon",
                "created_at": TS,
                "updated_at": TS,
            }
            kwargs.update(overrides)
            with self.subTest(overrides=overrides):
                with self.assertRaises(GraphValidationError):
                    GraphNode(**kwargs)

        bad_edges = [
            {"type": "bogus"},
            {"dimension": "behavioral"},
            {"from_id": ""},
            {"invalidated": True},
            {"confidence": 2.0},
        ]
        for overrides in bad_edges:
            kwargs = {
                "id": "e1",
                "from_id": "n1",
                "to_id": "n2",
                "type": "hosts",
                "version": 1,
                "confidence": 0.5,
                "source": "recon",
                "created_at": TS,
                "updated_at": TS,
            }
            kwargs.update(overrides)
            with self.subTest(overrides=overrides):
                with self.assertRaises(GraphValidationError):
                    GraphEdge(**kwargs)

    def test_from_snapshot_rejects_active_edges_to_invalidated_nodes(self):
        snapshot = {
            "schema_version": 1,
            "mission_id": MISSION,
            "graph_version": 3,
            "last_event_hash": "sha256:" + "a" * 64,
            "policy_version": "",
            "nodes": [
                {
                    "id": "host-1",
                    "type": "Host",
                    "version": 1,
                    "source": "recon",
                    "created_at": TS,
                    "updated_at": TS,
                    "invalidated": True,
                    "invalidated_at": TS,
                },
                {
                    "id": "svc-1",
                    "type": "Service",
                    "version": 1,
                    "source": "recon",
                    "created_at": TS,
                    "updated_at": TS,
                },
            ],
            "edges": [
                {
                    "id": "e1",
                    "from": "host-1",
                    "to": "svc-1",
                    "type": "hosts",
                    "source": "recon",
                    "created_at": TS,
                    "updated_at": TS,
                }
            ],
        }
        with self.assertRaises(GraphValidationError):
            AssetGraph.from_snapshot(snapshot)

    def test_bad_events_do_not_change_graph_or_hash(self):
        upsert_node_event(self.graph, "host-1", "Host")
        before = self.graph.to_dict()
        event = make_event(
            self.graph,
            "node_upserted",
            {"node": {"id": "bad", "type": "Unknown"}},
        )
        with self.assertRaises(GraphValidationError):
            self.graph.apply(event)
        self.assertEqual(self.graph.to_dict(), before)


if __name__ == "__main__":
    unittest.main()
