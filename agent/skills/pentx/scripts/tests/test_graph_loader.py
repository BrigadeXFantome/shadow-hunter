#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from graph_events import (
    GENESIS_PREV_HASH,
    GraphEventLog,
    GraphIntegrityError,
    GraphReadOnlyError,
    GraphSecretError,
    GraphValidationError,
    GraphWriteError,
    canonical_json,
    compute_checksum,
)
from graph_loader import (
    DEFAULT_SNAPSHOT_FILENAME,
    SNAPSHOT_V1_SCHEMA_VERSION,
    SNAPSHOT_SCHEMA_VERSION,
    GraphLoader,
    migrate_snapshot_v1_to_v2,
)

MISSION = "mission-loader-test"
TS = "2026-12-21T12:00:00Z"


def node_payload(node_id, node_type="Host", **fields):
    node = {
        "id": node_id,
        "type": node_type,
        "confidence": 0.8,
        "source": "recon",
        "properties": {"address": "10.0.0.1"},
    }
    node.update(fields)
    return {"node": node}


def edge_payload(
    edge_id, from_id, to_id, edge_type="hosts", **fields
):
    edge = {
        "id": edge_id,
        "from": from_id,
        "to": to_id,
        "type": edge_type,
        "confidence": 0.7,
        "source": "recon",
    }
    edge.update(fields)
    return {"edge": edge}


def append_root(loader, node_id="host-1"):
    return loader.append_event(
        "node_upserted", node_payload(node_id), event_id=f"evt-{node_id}", timestamp=TS
    )


class GraphLoaderTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.events_path = self.root / "mission" / "graph-events.jsonl"
        self.snapshot_path = self.root / "mission" / "graph-snapshot.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def make_loader(self, *, snapshot_path="default", mission_id=MISSION, log=None):
        kwargs = {"mission_id": mission_id}
        if log is not None:
            kwargs["log"] = log
        if snapshot_path == "default":
            return GraphLoader(self.events_path, self.snapshot_path, **kwargs)
        return GraphLoader(self.events_path, snapshot_path, **kwargs)

    def test_initialization_and_empty_load(self):
        loader = self.make_loader()
        self.assertEqual(loader.mission_id, MISSION)
        self.assertEqual(loader.events_path, self.events_path)
        self.assertEqual(loader.snapshot_path, self.snapshot_path)
        self.assertFalse(loader.loaded)
        self.assertEqual(loader.snapshot_status, "not_loaded")

        graph = loader.load()
        self.assertEqual(graph.mission_id, MISSION)
        self.assertEqual(graph.graph_version, 0)
        self.assertEqual(graph.last_event_hash, GENESIS_PREV_HASH)
        self.assertEqual(graph.nodes(), ())
        self.assertEqual(graph.edges(), ())
        self.assertTrue(loader.loaded)
        self.assertEqual(loader.snapshot_status, "missing")
        self.assertFalse(loader.snapshot_fallback)
        self.assertFalse(loader.truncated_tail)
        self.assertEqual(loader.snapshot_loaded_version, 0)
        self.assertEqual(loader.events, [])

        default = GraphLoader(self.events_path, mission_id=MISSION)
        self.assertEqual(
            default.snapshot_path,
            self.events_path.parent / DEFAULT_SNAPSHOT_FILENAME,
        )
        self.assertEqual(DEFAULT_SNAPSHOT_FILENAME, "graph-snapshot.sqlite3")

        with self.assertRaises(GraphValidationError):
            GraphLoader(self.events_path, mission_id="")
        mismatched = GraphEventLog(
            self.events_path, mission_id="other-mission"
        )
        with self.assertRaises(GraphValidationError):
            GraphLoader(
                self.events_path,
                self.snapshot_path,
                mission_id=MISSION,
                log=mismatched,
            )

    def test_append_event_persists_and_replays(self):
        loader = self.make_loader()
        loader.load()
        first = append_root(loader)
        self.assertEqual(first["graph_version"], 1)
        self.assertEqual(first["prev_hash"], GENESIS_PREV_HASH)
        self.assertEqual(first["mission_id"], MISSION)
        self.assertEqual(first["actor"], "graph")
        self.assertEqual(first["timestamp"], TS)
        self.assertEqual(loader.graph.graph_version, 1)
        self.assertEqual(loader.graph.get_node("host-1").confidence, 0.8)
        self.assertEqual(len(loader.events), 1)
        self.assertEqual(loader.graph.last_event_hash, first["hash"])

        first["payload"]["node"]["id"] = "mutated-copy"
        self.assertEqual(loader.events[0]["payload"]["node"]["id"], "host-1")
        self.assertEqual(
            loader.graph.get_node("host-1").id, "host-1"
        )

        second = loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            actor="analyst",
            event_id="evt-svc",
            timestamp=TS,
        )
        self.assertEqual(second["prev_hash"], first["hash"])
        self.assertEqual(second["actor"], "analyst")
        self.assertEqual(loader.graph.graph_version, 2)
        self.assertEqual(
            [node.id for node in loader.graph.nodes()],
            ["host-1", "svc-1"],
        )

        reopened = self.make_loader()
        graph = reopened.load()
        self.assertEqual(graph.to_dict(), loader.graph.to_dict())
        self.assertEqual(reopened.events, loader.events)
        self.assertEqual(reopened.snapshot_status, "missing")

    def test_preflight_failure_leaves_log_and_graph_untouched(self):
        loader = self.make_loader()
        append_root(loader)
        before_graph = loader.graph.to_dict()
        before_log = self.events_path.read_bytes()

        with self.assertRaises(GraphValidationError):
            loader.append_event(
                "node_upserted",
                {"node": {"id": "bad", "type": "Unknown"}},
            )
        self.assertEqual(loader.graph.to_dict(), before_graph)
        self.assertEqual(self.events_path.read_bytes(), before_log)
        self.assertEqual(len(loader.events), 1)

        secret = "AKIAIOSFODNN7EXAMPLE"
        with self.assertRaises(GraphSecretError) as caught:
            loader.append_event(
                "node_upserted",
                {
                    "node": {
                        "id": "secret-host",
                        "type": "Host",
                        "properties": {"note": secret},
                    }
                },
            )
        self.assertNotIn(secret, str(caught.exception))
        self.assertNotIn(secret, self.events_path.read_text(encoding="utf-8"))
        self.assertEqual(loader.graph.to_dict(), before_graph)

    def test_log_append_failure_leaves_graph_unchanged_and_retryable(self):
        loader = self.make_loader()
        loader.load()
        with mock.patch(
            "graph_events.os.write", side_effect=OSError("disk full")
        ):
            with self.assertRaises(GraphWriteError):
                append_root(loader)
        self.assertEqual(loader.graph.graph_version, 0)
        self.assertEqual(loader.events, [])
        self.assertEqual(make_log_replay(self.events_path), [])
        event = append_root(loader)
        self.assertEqual(loader.graph.graph_version, 1)
        self.assertEqual(make_log_replay(self.events_path), [event])

    def test_stale_loader_append_is_rejected_without_mutation(self):
        loader = self.make_loader()
        append_root(loader)
        other = self.make_loader()
        other.load()
        append_event_via(other, "svc-1", "Service")
        self.assertEqual(other.graph.graph_version, 2)

        before_graph = loader.graph.to_dict()
        before_events = self.events_path.read_bytes()
        with self.assertRaises((GraphValidationError, GraphIntegrityError)):
            append_root(loader, "late-host")
        self.assertEqual(loader.graph.to_dict(), before_graph)
        self.assertEqual(self.events_path.read_bytes(), before_events)

    def test_read_only_loader_refuses_mutations_and_snapshot(self):
        loader = self.make_loader()
        loader.load()
        loader.graph.mark_read_only("operator stop")
        with self.assertRaises(GraphReadOnlyError) as caught:
            append_root(loader)
        self.assertIn("Integrity-Error", str(caught.exception))
        with self.assertRaises(GraphReadOnlyError):
            loader.write_snapshot()
        self.assertFalse(self.snapshot_path.exists())
        self.assertEqual(loader.graph.graph_version, 0)

    def test_write_snapshot_format_permissions_and_checksum(self):
        loader = self.make_loader()
        first = append_root(loader)
        second = loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-svc",
            timestamp=TS,
        )
        loader.append_event(
            "node_upserted",
            node_payload("ep-1", "Endpoint"),
            event_id="evt-ep",
            timestamp=TS,
        )
        loader.append_event(
            "edge_upserted",
            edge_payload("e1", "host-1", "svc-1", "hosts"),
            event_id="evt-edge",
            timestamp=TS,
        )
        loader.append_event(
            "policy_changed",
            {"policy_version": "2026.12", "reason": "scope"},
            event_id="evt-policy",
            timestamp=TS,
        )
        self.assertEqual(loader.graph.graph_version, 5)
        result = loader.write_snapshot()
        self.assertTrue(self.snapshot_path.exists())
        self.assertEqual(
            os.stat(self.snapshot_path).st_mode & 0o777, 0o600
        )
        self.assertEqual(result["schema_version"], SNAPSHOT_SCHEMA_VERSION)
        self.assertEqual(result["mission_id"], MISSION)
        self.assertEqual(result["graph_version"], 5)
        self.assertEqual(result["last_event_hash"], loader.graph.last_event_hash)
        self.assertEqual(result["policy_version"], "2026.12")
        self.assertEqual(result["checkpoint_id"], "genesis")
        self.assertEqual(result["graph_schema_version"], 1)
        expected_payload = loader.graph.to_dict()
        expected_payload.update(
            {
                "snapshot_schema_version": SNAPSHOT_SCHEMA_VERSION,
                "graph_schema_version": 1,
                "checkpoint_id": "genesis",
            }
        )
        expected_payload.pop("schema_version", None)
        self.assertEqual(
            result["checksum_sha256"], compute_checksum(expected_payload)
        )
        self.assertEqual(
            [entry.name for entry in self.snapshot_path.parent.iterdir() if entry.name.startswith(".")],
            [],
        )
        self.assertFalse((self.snapshot_path.parent / "graph-snapshot.sqlite3-wal").exists())

        connection = sqlite3.connect(str(self.snapshot_path))
        try:
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            self.assertEqual(tables, {"meta", "nodes", "edges"})
            meta = dict(connection.execute("SELECT key, value FROM meta"))
            self.assertEqual(
                set(meta),
                {
                    "snapshot_schema_version",
                    "graph_schema_version",
                    "mission_id",
                    "graph_version",
                    "last_event_hash",
                    "policy_version",
                    "checkpoint_id",
                    "checksum_sha256",
                },
            )
            self.assertEqual(json.loads(meta["snapshot_schema_version"]), 2)
            self.assertEqual(json.loads(meta["graph_schema_version"]), 1)
            self.assertEqual(json.loads(meta["mission_id"]), MISSION)
            self.assertEqual(json.loads(meta["graph_version"]), 5)
            self.assertEqual(json.loads(meta["policy_version"]), "2026.12")
            self.assertEqual(json.loads(meta["checkpoint_id"]), "genesis")
            node_rows = connection.execute(
                "SELECT id, type, version, invalidated, payload FROM nodes ORDER BY id"
            ).fetchall()
            edge_rows = connection.execute(
                "SELECT id, type, dimension, from_id, to_id, version, invalidated, payload "
                "FROM edges ORDER BY id"
            ).fetchall()
        finally:
            connection.close()
        self.assertEqual(
            [row[0] for row in node_rows], ["ep-1", "host-1", "svc-1"]
        )
        self.assertEqual(
            [row[0] for row in edge_rows], ["e1"]
        )
        self.assertEqual(edge_rows[0][2], "structural")
        self.assertEqual(edge_rows[0][3:5], ("host-1", "svc-1"))
        self.assertEqual(
            json.loads(node_rows[1][4])["properties"], {"address": "10.0.0.1"}
        )
        self.assertEqual(second["graph_version"], 2)
        self.assertEqual(first["graph_version"], 1)

    def test_empty_graph_snapshot_roundtrip(self):
        loader = self.make_loader()
        loader.load()
        result = loader.write_snapshot()
        self.assertEqual(result["graph_version"], 0)
        self.assertEqual(result["last_event_hash"], GENESIS_PREV_HASH)
        reopened = self.make_loader()
        graph = reopened.load()
        self.assertEqual(reopened.snapshot_status, "valid")
        self.assertEqual(reopened.snapshot_loaded_version, 0)
        self.assertEqual(graph.graph_version, 0)
        self.assertEqual(graph.to_dict(), loader.graph.to_dict())

    def test_snapshot_plus_delta_equals_full_replay(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-svc",
            timestamp=TS,
        )
        snapshot_version = loader.write_snapshot()["graph_version"]
        self.assertEqual(snapshot_version, 2)

        loader.append_event(
            "edge_upserted",
            edge_payload("e1", "host-1", "svc-1", "hosts"),
            event_id="evt-edge",
            timestamp=TS,
        )
        loader.append_event(
            "confidence_updated",
            {"node_id": "host-1", "confidence": 0.95, "source": "validated"},
            event_id="evt-confidence",
            timestamp=TS,
        )
        loader.append_event(
            "node_invalidated",
            {"node_id": "svc-1", "reason": "gone"},
            event_id="evt-invalidate",
            timestamp=TS,
        )
        self.assertEqual(loader.graph.graph_version, 5)
        expected = loader.graph.to_dict()

        with_snapshot = self.make_loader()
        graph = with_snapshot.load()
        self.assertEqual(with_snapshot.snapshot_status, "valid")
        self.assertFalse(with_snapshot.snapshot_fallback)
        self.assertEqual(with_snapshot.snapshot_error, "")
        self.assertEqual(with_snapshot.snapshot_loaded_version, snapshot_version)
        self.assertEqual(graph.to_dict(), expected)
        self.assertEqual(graph.edges(), ())
        self.assertEqual(
            [node.id for node in graph.nodes()], ["host-1"]
        )
        self.assertEqual(
            [node.id for node in graph.nodes(include_invalidated=True)],
            ["host-1", "svc-1"],
        )

        full_only = self.make_loader(snapshot_path=self.root / "missing" / "snapshot.sqlite3")
        graph = full_only.load()
        self.assertEqual(full_only.snapshot_status, "missing")
        self.assertEqual(graph.to_dict(), expected)
        again = self.make_loader()
        self.assertEqual(again.load().to_dict(), expected)

    def test_snapshot_roundtrip_preserves_edges(self):
        loader = self.make_loader()
        append_root(loader)
        append_event_via(loader, "svc-1", "Service")
        loader.append_event(
            "edge_upserted",
            edge_payload("e1", "host-1", "svc-1", "hosts"),
            event_id="evt-e1",
            timestamp=TS,
        )
        loader.append_event(
            "edge_upserted",
            edge_payload("e2", "svc-1", "host-1", "depends_on"),
            event_id="evt-e2",
            timestamp=TS,
        )
        loader.append_event(
            "edge_invalidated",
            {"edge_id": "e2", "reason": "stale"},
            event_id="evt-e2-invalidated",
            timestamp=TS,
        )
        expected = loader.graph.to_dict()
        loader.write_snapshot()

        reopened = self.make_loader()
        graph = reopened.load()
        self.assertEqual(reopened.snapshot_status, "valid")
        self.assertEqual(reopened.snapshot_loaded_version, 5)
        self.assertEqual(graph.to_dict(), expected)
        self.assertEqual([edge.id for edge in graph.edges()], ["e1"])
        self.assertEqual(
            [edge.id for edge in graph.edges(include_invalidated=True)],
            ["e1", "e2"],
        )

    def test_snapshot_meta_and_edge_validation_fallbacks(self):
        loader = self.make_loader()
        append_root(loader)
        append_event_via(loader, "svc-1", "Service")
        loader.append_event(
            "edge_upserted",
            edge_payload("e1", "host-1", "svc-1", "hosts"),
            event_id="evt-e1",
            timestamp=TS,
        )
        expected = loader.graph.to_dict()
        loader.write_snapshot()
        original = self.snapshot_path.read_bytes()

        mutations = (
            (
                "UPDATE meta SET value = '{' WHERE key = 'mission_id'",
                "metadata is invalid",
            ),
            (
                "UPDATE meta SET value = '3' "
                "WHERE key = 'snapshot_schema_version'",
                "schema version",
            ),
            (
                "UPDATE meta SET value = '\"not-a-checksum\"' "
                "WHERE key = 'checksum_sha256'",
                "checksum metadata",
            ),
            (
                "UPDATE edges SET payload = 'not-json' WHERE id = 'e1'",
                "payload is not valid JSON",
            ),
            (
                "UPDATE edges SET payload = '[]' WHERE id = 'e1'",
                "payload must be an object",
            ),
            (
                "UPDATE edges SET payload = "
                "REPLACE(payload, '\"id\":\"e1\"', '\"id\":\"other\"') "
                "WHERE id = 'e1'",
                "payload id mismatch",
            ),
            (
                "UPDATE edges SET dimension = 'contextual' WHERE id = 'e1'",
                "row disagrees",
            ),
        )
        for sql, expected_error in mutations:
            with self.subTest(sql=sql):
                self.snapshot_path.write_bytes(original)
                connection = sqlite3.connect(str(self.snapshot_path))
                try:
                    with connection:
                        connection.execute(sql)
                finally:
                    connection.close()
                reopened = self.make_loader()
                graph = reopened.load()
                self.assertTrue(reopened.snapshot_fallback)
                self.assertIn(expected_error, reopened.snapshot_error)
                self.assertEqual(graph.to_dict(), expected)

        self.snapshot_path.unlink()
        self.snapshot_path.mkdir()
        reopened = self.make_loader()
        self.assertEqual(reopened.load().to_dict(), expected)
        self.assertTrue(reopened.snapshot_fallback)

    def test_corrupt_snapshot_falls_back_to_full_replay(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-svc",
            timestamp=TS,
        )
        expected = loader.graph.to_dict()
        loader.write_snapshot()

        self.snapshot_path.write_bytes(b"not a sqlite database")
        reopened = self.make_loader()
        graph = reopened.load()
        self.assertTrue(reopened.snapshot_fallback)
        self.assertEqual(reopened.snapshot_status, "fallback")
        self.assertIn("Integrity-Error", reopened.snapshot_error)
        self.assertFalse(graph.read_only)
        self.assertEqual(graph.to_dict(), expected)
        self.assertEqual(reopened.snapshot_loaded_version, 0)
        append_root(reopened, "host-2")
        self.assertEqual(reopened.graph.graph_version, 3)
        self.assertEqual(self.make_loader().load().graph_version, 3)

    def test_snapshot_checksum_tamper_and_secret_fallback(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        loader.write_snapshot()
        expected = loader.graph.to_dict()

        connection = sqlite3.connect(str(self.snapshot_path))
        try:
            with connection:
                connection.execute(
                    "UPDATE meta SET value = ? WHERE key = 'checksum_sha256'",
                    ('"sha256:' + "0" * 64 + '"',),
                )
        finally:
            connection.close()
        reopened = self.make_loader()
        self.assertEqual(reopened.load().to_dict(), expected)
        self.assertTrue(reopened.snapshot_fallback)
        self.assertIn("checksum", reopened.snapshot_error)

        secret = "AKIAIOSFODNN7EXAMPLE"
        connection = sqlite3.connect(str(self.snapshot_path))
        try:
            row = connection.execute(
                "SELECT payload FROM nodes WHERE id = 'host-1'"
            ).fetchone()
            payload = json.loads(row[0])
            payload["properties"]["note"] = secret
            with connection:
                connection.execute(
                    "UPDATE nodes SET payload = ? WHERE id = 'host-1'",
                    (canonical_json(payload).decode("utf-8"),),
                )
        finally:
            connection.close()
        reopened = self.make_loader()
        self.assertEqual(reopened.load().to_dict(), expected)
        self.assertTrue(reopened.snapshot_fallback)
        self.assertNotIn(secret, reopened.snapshot_error)
        self.assertNotIn(secret, str(reopened.snapshot_error))

    def test_snapshot_row_inconsistency_and_unknown_meta_fallback(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        loader.write_snapshot()
        expected = loader.graph.to_dict()

        connection = sqlite3.connect(str(self.snapshot_path))
        try:
            with connection:
                connection.execute(
                    "UPDATE nodes SET invalidated = 1 WHERE id = 'host-1'"
                )
        finally:
            connection.close()
        reopened = self.make_loader()
        self.assertEqual(reopened.load().to_dict(), expected)
        self.assertTrue(reopened.snapshot_fallback)
        self.assertIn("disagrees", reopened.snapshot_error)

        loader.write_snapshot()
        connection = sqlite3.connect(str(self.snapshot_path))
        try:
            with connection:
                connection.execute(
                    "INSERT INTO meta (key, value) VALUES ('extra', '1')"
                )
        finally:
            connection.close()
        reopened = self.make_loader()
        self.assertEqual(reopened.load().to_dict(), expected)
        self.assertTrue(reopened.snapshot_fallback)

    def test_snapshot_ahead_of_log_falls_back(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-svc",
            timestamp=TS,
        )
        state = loader.graph.to_dict()
        loader.write_snapshot()
        snapshot_bytes = self.snapshot_path.read_bytes()

        smaller_events = self.root / "mission" / "smaller" / "graph-events.jsonl"
        small_loader = GraphLoader(
            smaller_events,
            self.root / "mission" / "smaller" / "graph-snapshot.sqlite3",
            mission_id=MISSION,
        )
        small_loader.load()
        small_loader.append_event(
            "node_upserted",
            node_payload("host-1"),
            event_id="evt-host-1",
            timestamp=TS,
        )
        small_loader.snapshot_path.write_bytes(snapshot_bytes)
        first = small_loader.load()
        self.assertTrue(small_loader.snapshot_fallback)
        self.assertIn("ahead", small_loader.snapshot_error)
        self.assertEqual(first.graph_version, 1)
        self.assertEqual(
            [node.id for node in first.nodes()], ["host-1"]
        )
        self.assertEqual(state["graph_version"], 2)

    def test_snapshot_anchor_mismatch_fallback(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        event = loader.events[0]
        state = loader.graph.to_dict()
        state["last_event_hash"] = "sha256:" + "f" * 64
        self._write_raw_snapshot(self.snapshot_path, state)
        reopened = self.make_loader()
        graph = reopened.load()
        self.assertTrue(reopened.snapshot_fallback)
        self.assertIn("anchor", reopened.snapshot_error)
        self.assertEqual(graph.graph_version, 1)
        self.assertEqual(graph.last_event_hash, event["hash"])

        self.snapshot_path.unlink()
        loader.write_snapshot()
        connection = sqlite3.connect(str(self.snapshot_path))
        try:
            with connection:
                connection.execute(
                    "UPDATE meta SET value = ? WHERE key = 'mission_id'",
                    (json.dumps("other-mission"),),
                )
        finally:
            connection.close()
        # The checksum now mismatches too; either way the snapshot is rejected
        # and full replay succeeds.
        reopened = self.make_loader()
        self.assertEqual(reopened.load().to_dict(), loader.graph.to_dict())
        self.assertTrue(reopened.snapshot_fallback)

    def _write_raw_snapshot(self, path, state):
        path.parent.mkdir(parents=True, exist_ok=True)
        meta = {
            "schema_version": SNAPSHOT_V1_SCHEMA_VERSION,
            "mission_id": state["mission_id"],
            "graph_version": state["graph_version"],
            "last_event_hash": state["last_event_hash"],
            "policy_version": state["policy_version"],
            "checksum_sha256": compute_checksum(state),
        }
        connection = sqlite3.connect(str(path))
        try:
            with connection:
                connection.execute(
                    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE nodes ("
                    "id TEXT PRIMARY KEY, type TEXT NOT NULL, "
                    "version INTEGER NOT NULL, invalidated INTEGER NOT NULL, "
                    "payload TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE edges ("
                    "id TEXT PRIMARY KEY, type TEXT NOT NULL, "
                    "dimension TEXT NOT NULL, from_id TEXT NOT NULL, "
                    "to_id TEXT NOT NULL, version INTEGER NOT NULL, "
                    "invalidated INTEGER NOT NULL, payload TEXT NOT NULL)"
                )
                connection.executemany(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    [
                        (key, canonical_json(value).decode("utf-8"))
                        for key, value in meta.items()
                    ],
                )
                connection.executemany(
                    "INSERT INTO nodes (id, type, version, invalidated, payload) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        (
                            node["id"],
                            node["type"],
                            node["version"],
                            1 if node["invalidated"] else 0,
                            canonical_json(node).decode("utf-8"),
                        )
                        for node in state["nodes"]
                    ],
                )
                connection.executemany(
                    "INSERT INTO edges (id, type, dimension, from_id, to_id, "
                    "version, invalidated, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            edge["id"],
                            edge["type"],
                            edge["dimension"],
                            edge["from"],
                            edge["to"],
                            edge["version"],
                            1 if edge["invalidated"] else 0,
                            canonical_json(edge).decode("utf-8"),
                        )
                        for edge in state["edges"]
                    ],
                )
        finally:
            connection.close()

    def test_snapshot_write_failure_is_atomic_and_cleans_temp(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        first_snapshot = loader.write_snapshot()["checksum_sha256"]
        original = self.snapshot_path.read_bytes()

        loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-svc",
            timestamp=TS,
        )
        with mock.patch(
            "graph_loader.os.replace", side_effect=OSError("replace failed")
        ):
            with self.assertRaises(GraphWriteError) as caught:
                loader.write_snapshot()
        self.assertIn("replace failed", str(caught.exception))
        self.assertEqual(self.snapshot_path.read_bytes(), original)
        temp_files = [
            entry
            for entry in self.snapshot_path.parent.iterdir()
            if entry.name.startswith(f".{self.snapshot_path.name}.")
        ]
        self.assertEqual(temp_files, [])
        reopened = self.make_loader()
        graph = reopened.load()
        self.assertEqual(reopened.snapshot_status, "valid")
        self.assertEqual(reopened.snapshot_loaded_version, 1)
        self.assertEqual(graph.graph_version, 2)
        self.assertEqual(loader.load().graph_version, 2)

        second = loader.write_snapshot()
        self.assertNotEqual(second["checksum_sha256"], first_snapshot)
        reopened = self.make_loader()
        self.assertEqual(reopened.load().graph_version, 2)
        self.assertEqual(reopened.snapshot_loaded_version, 2)

    def test_semantically_invalid_log_event_fails_closed(self):
        log = GraphEventLog(self.events_path, mission_id=MISSION)
        log.append_event(
            log.build_event(
                "node_upserted",
                {"node": {"id": "broken", "type": "Unknown"}},
                1,
                event_id="evt-broken",
                timestamp=TS,
            )
        )
        loader = self.make_loader()
        with self.assertRaises(GraphIntegrityError) as caught:
            loader.load()
        self.assertIn("Integrity-Error", str(caught.exception))
        self.assertIn("graph event replay rejected", str(caught.exception))
        self.assertFalse(loader.loaded)
        self.assertTrue(loader.graph.read_only)
        self.assertEqual(loader.graph.graph_version, 0)
        self.assertEqual(loader.events, [])

    def test_append_apply_failure_after_append_marks_read_only(self):
        loader = self.make_loader()
        loader.load()
        with mock.patch.object(
            loader.graph, "apply", side_effect=RuntimeError("apply failed")
        ):
            with self.assertRaises(GraphIntegrityError) as caught:
                append_root(loader)
        self.assertIn("durable append", str(caught.exception))
        self.assertTrue(loader.graph.read_only)
        self.assertEqual(len(loader.events), 1)
        self.assertEqual(len(make_log_replay(self.events_path)), 1)
        self.assertEqual(loader.graph.graph_version, 0)
        with self.assertRaises(GraphReadOnlyError):
            append_event_via(loader, "host-2", "Host")
        with self.assertRaises(GraphReadOnlyError):
            loader.write_snapshot()

    def test_corrupt_event_log_fails_closed_even_with_valid_snapshot(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        loader.write_snapshot()
        loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-svc",
            timestamp=TS,
        )
        content = self.events_path.read_bytes()
        lines = content.splitlines()
        tampered = json.loads(lines[0])
        tampered["payload"]["node"]["id"] = "evil-host"
        self.events_path.write_bytes(
            canonical_json(tampered) + b"\n" + lines[1] + b"\n"
        )

        corrupted = self.make_loader()
        with self.assertRaises(GraphIntegrityError) as caught:
            corrupted.load()
        self.assertIn("Integrity-Error", str(caught.exception))
        self.assertTrue(corrupted.graph.read_only)
        self.assertIn("Integrity-Error", corrupted.graph.read_only_reason)
        self.assertFalse(corrupted.loaded)
        self.assertEqual(corrupted.graph.graph_version, 0)
        self.assertEqual(corrupted.events, [])
        with self.assertRaises(GraphIntegrityError):
            corrupted.append_event(
                "node_upserted",
                node_payload("new-host"),
            )

    def test_truncated_tail_read_only_and_repair_loads(self):
        loader = self.make_loader()
        loader.load()
        first = append_root(loader)
        loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-svc",
            timestamp=TS,
        )
        valid_bytes = self.events_path.read_bytes()
        tail = b'{"incomplete":'
        self.events_path.write_bytes(valid_bytes + tail)

        truncated = self.make_loader()
        graph = truncated.load()
        self.assertTrue(truncated.truncated_tail)
        self.assertTrue(graph.read_only)
        self.assertEqual(graph.graph_version, 2)
        self.assertEqual(truncated.snapshot_status, "missing")
        with self.assertRaises(GraphReadOnlyError):
            truncated.append_event(
                "node_upserted", node_payload("host-2")
            )
        with self.assertRaises(GraphReadOnlyError):
            truncated.write_snapshot()
        self.assertEqual(self.events_path.read_bytes(), valid_bytes + tail)

        removed = truncated.repair_truncated_tail()
        self.assertEqual(removed, len(tail))
        self.assertEqual(self.events_path.read_bytes(), valid_bytes)
        self.assertFalse(truncated.truncated_tail)
        self.assertFalse(truncated.graph.read_only)
        self.assertEqual(truncated.graph.graph_version, 2)
        self.assertEqual(truncated.events[0], first)
        third = truncated.append_event(
            "node_upserted",
            node_payload("host-3"),
            event_id="evt-host-3",
            timestamp=TS,
        )
        self.assertEqual(third["graph_version"], 3)
        self.assertEqual(self.make_loader().load().graph_version, 3)

    def test_truncated_tail_with_valid_snapshot_and_with_corrupt_snapshot(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-svc",
            timestamp=TS,
        )
        loader.write_snapshot()
        loader.append_event(
            "node_upserted",
            node_payload("ep-1", "Endpoint"),
            event_id="evt-ep",
            timestamp=TS,
        )
        valid_bytes = self.events_path.read_bytes()
        self.events_path.write_bytes(valid_bytes + b'{"partial":')

        truncated = self.make_loader()
        graph = truncated.load()
        self.assertTrue(truncated.truncated_tail)
        self.assertEqual(truncated.snapshot_status, "valid")
        self.assertEqual(truncated.snapshot_loaded_version, 2)
        self.assertTrue(graph.read_only)
        self.assertEqual(graph.graph_version, 3)
        self.assertTrue(graph.get_node("ep-1"))
        self.assertEqual(truncated.repair_truncated_tail(), len(b'{"partial":'))
        self.assertFalse(truncated.graph.read_only)
        self.assertEqual(truncated.graph.graph_version, 3)

        self.events_path.write_bytes(valid_bytes + b'{"partial":')
        self.snapshot_path.write_bytes(b"broken")
        fallback = self.make_loader()
        graph = fallback.load()
        self.assertTrue(fallback.truncated_tail)
        self.assertTrue(fallback.snapshot_fallback)
        self.assertTrue(graph.read_only)
        self.assertEqual(graph.graph_version, 3)
        self.assertEqual(fallback.repair_truncated_tail(), len(b'{"partial":'))
        self.assertFalse(fallback.graph.read_only)
        self.assertTrue(fallback.snapshot_fallback)

    def test_repair_on_corrupt_log_raises_and_marks_read_only(self):
        loader = self.make_loader()
        loader.load()
        append_root(loader)
        data = self.events_path.read_bytes()
        lines = data.splitlines()
        tampered = json.loads(lines[0])
        tampered["actor"] = "evil"
        self.events_path.write_bytes(canonical_json(tampered) + b"\n")
        corrupted = self.make_loader()
        with self.assertRaises(GraphIntegrityError):
            corrupted.repair_truncated_tail()
        self.assertTrue(corrupted.graph.read_only)

    def test_write_snapshot_lazily_loads(self):
        loader = self.make_loader()
        self.assertFalse(loader.loaded)
        result = loader.write_snapshot()
        self.assertTrue(loader.loaded)
        self.assertEqual(result["graph_version"], 0)
        reopened = self.make_loader()
        self.assertEqual(reopened.load().graph_version, 0)
        self.assertEqual(reopened.snapshot_status, "valid")

    def test_snapshot_path_with_special_characters(self):
        directory = self.root / "with space? #dir"
        directory.mkdir()
        snapshot = directory / "snap ?#.sqlite3"
        events = directory / "events?.jsonl"
        loader = GraphLoader(events, snapshot, mission_id=MISSION)
        loader.load()
        loader.append_event(
            "node_upserted",
            node_payload("host-1"),
            event_id="evt-1",
            timestamp=TS,
        )
        loader.write_snapshot()
        reopened = GraphLoader(events, snapshot, mission_id=MISSION)
        graph = reopened.load()
        self.assertEqual(reopened.snapshot_status, "valid")
        self.assertEqual(graph.graph_version, 1)
        self.assertEqual(graph.get_node("host-1").id, "host-1")


def make_log_replay(path):
    return GraphEventLog(path, mission_id=MISSION).replay()


def append_event_via(loader, node_id, node_type):
    return loader.append_event(
        "node_upserted",
        node_payload(node_id, node_type),
        event_id=f"evt-{node_id}",
        timestamp=TS,
    )


if __name__ == "__main__":
    unittest.main()
