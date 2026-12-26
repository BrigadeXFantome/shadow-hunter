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
    GRAPH_COMPACTION_ACTION,
    GraphEventLog,
    GraphIntegrityError,
    GraphValidationError,
    GraphWriteError,
    canonical_json,
    compute_checksum,
)
from graph_compaction import GraphCompactor, compact_graph
from graph_loader import (
    DEFAULT_SNAPSHOT_FILENAME,
    SNAPSHOT_V1_BACKUP_SUFFIX,
    SNAPSHOT_SCHEMA_VERSION,
    GraphLoader,
    migrate_snapshot_v1_to_v2,
)
from storage_retention import (
    RetentionAuditError,
    RetentionAuditLedger,
    StorageRetentionConfig,
)

MISSION = "mission-compaction-test"
TS = "2026-12-21T12:00:00Z"


def node_payload(node_id, node_type="Host"):
    return {
        "node": {
            "id": node_id,
            "type": node_type,
            "confidence": 0.8,
            "source": "recon",
            "properties": {"address": "10.0.0.1"},
        }
    }


def edge_payload(edge_id, from_id, to_id):
    return {
        "edge": {
            "id": edge_id,
            "from": from_id,
            "to": to_id,
            "type": "hosts",
            "confidence": 0.7,
            "source": "recon",
        }
    }


def tiny_config(threshold=1):
    return StorageRetentionConfig(
        ops_log_segment_bytes=1024,
        ops_log_keep_archives=0,
        graph_compact_threshold_bytes=threshold,
    )


class GraphCompactionTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.events_path = self.root / "mission" / "graph" / "graph-events.jsonl"
        self.snapshot_path = (
            self.root / "mission" / "graph" / DEFAULT_SNAPSHOT_FILENAME
        )

    def tearDown(self):
        self.temp.cleanup()

    def make_loader(self, *, threshold=1, mission_id=MISSION):
        return GraphLoader(
            self.events_path,
            self.snapshot_path,
            mission_id=mission_id,
            retention_config=tiny_config(threshold),
        )

    def append_events(self, loader, count=3, start=0):
        events = []
        for index in range(start, start + count):
            node_id = f"host-{index}"
            events.append(
                loader.append_event(
                    "node_upserted",
                    node_payload(node_id),
                    event_id=f"evt-{node_id}",
                    timestamp=TS,
                )
            )
        return events

    def test_explicit_compaction_reconstructs_graph_and_keeps_archives(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        events = self.append_events(loader, 3)
        self.assertIsNone(loader.log.latest_checkpoint())
        self.assertEqual(
            [path.name for path in self.events_path.parent.glob("*.segment-*")],
            [],
        )
        expected = loader.graph.to_dict()

        result = loader.compact()
        self.assertTrue(result["compacted"])
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["graph_version"], 3)
        checkpoint = loader.log.latest_checkpoint()
        self.assertIsNotNone(checkpoint)
        assert checkpoint is not None
        self.assertEqual(checkpoint["sequence"], 1)
        self.assertEqual(checkpoint["previous_checkpoint_id"], "genesis")
        self.assertEqual(checkpoint["checkpoint_id"], result["checkpoint_id"])
        self.assertEqual(checkpoint["graph_schema_version"], 1)
        self.assertEqual(checkpoint["snapshot_schema_version"], 2)
        self.assertEqual(checkpoint["snapshot_checksum"], result["snapshot_checksum"])
        self.assertEqual(
            checkpoint["snapshot_state_checksum"],
            compute_checksum(loader.graph.to_dict(), max_items=None),
        )
        archive_path = Path(result["archive_path"])
        self.assertTrue(archive_path.exists())
        self.assertEqual(
            archive_path.read_text(encoding="utf-8"),
            b"".join(canonical_json(event) + b"\n" for event in events).decode(
                "utf-8"
            ),
        )
        self.assertEqual(
            os.stat(archive_path).st_mode & 0o777, 0o600
        )
        self.assertEqual(
            os.stat(self.events_path).st_mode & 0o777, 0o600
        )
        self.assertEqual(self.events_path.read_bytes(), b"")
        ledger = RetentionAuditLedger(
            self.root / "mission" / "retention.jsonl", mission_id=MISSION
        )
        records = ledger.read()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["action"], GRAPH_COMPACTION_ACTION)
        self.assertEqual(
            records[0]["details"]["checkpoint"]["checkpoint_id"],
            result["checkpoint_id"],
        )

        reopened = self.make_loader(threshold=0)
        graph = reopened.load()
        self.assertEqual(reopened.snapshot_status, "valid")
        self.assertEqual(reopened.snapshot_loaded_schema_version, 2)
        self.assertEqual(graph.to_dict(), expected)
        self.assertEqual(reopened.events, events)
        self.assertFalse(reopened.snapshot_fallback)

        loader.append_event(
            "node_upserted",
            node_payload("host-3"),
            event_id="evt-host-3",
            timestamp=TS,
        )
        expected_second = loader.graph.to_dict()
        first_archive = archive_path.read_bytes()
        second = loader.compact()
        self.assertTrue(second["compacted"])
        self.assertEqual(len(loader.log.checkpoints()), 2)
        self.assertEqual(
            archive_path.read_bytes(), first_archive
        )
        self.assertEqual(
            len(list(self.events_path.parent.glob("*.segment-*"))), 2
        )
        self.assertEqual(
            self.make_loader(threshold=0).load().to_dict(),
            expected_second,
        )

    def test_automatic_threshold_compaction_and_disabled_zero(self):
        loader = self.make_loader(threshold=1)
        loader.load()
        first = loader.append_event(
            "node_upserted",
            node_payload("host-1"),
            event_id="evt-host-1",
            timestamp=TS,
        )
        self.assertEqual(first["graph_version"], 1)
        self.assertIsNotNone(loader.last_compaction_result)
        assert loader.last_compaction_result is not None
        self.assertTrue(loader.last_compaction_result["compacted"])
        self.assertEqual(len(loader.log.checkpoints()), 1)
        self.assertIsNotNone(loader.log.latest_checkpoint())
        self.assertEqual(
            self.make_loader(threshold=1).load().graph_version, 1
        )

        disabled = GraphLoader(
            self.root / "disabled" / "graph-events.jsonl",
            self.root / "disabled" / "graph-snapshot.sqlite3",
            mission_id=MISSION,
            retention_config=tiny_config(0),
        )
        disabled.append_event(
            "node_upserted",
            node_payload("host-disabled"),
            event_id="evt-disabled",
            timestamp=TS,
        )
        self.assertIsNone(disabled.log.latest_checkpoint())
        no_op = disabled.maybe_compact()
        self.assertFalse(no_op["compacted"])
        self.assertEqual(no_op["reason"], "disabled")
        explicit = disabled.compact()
        self.assertTrue(explicit["compacted"])

    def test_compaction_snapshot_plus_archive_matches_full_replay(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        self.append_events(loader, 2)
        loader.compact()
        events = self.append_events(loader, 2, start=2)
        expected = loader.graph.to_dict()
        full = self.make_loader(threshold=0)
        full_graph = full.load()
        self.assertEqual(full_graph.to_dict(), expected)
        self.assertEqual(full.events, loader.events)
        self.assertEqual(len(full.log.checkpoints()), 1)
        self.assertEqual(
            full.snapshot_status, "valid"
        )
        self.assertEqual(full.snapshot_loaded_version, 2)
        self.assertEqual(
            full_graph.to_dict(),
            self.make_loader(threshold=0).load().to_dict(),
        )
        self.assertEqual(len(events), 2)

    def test_crash_after_checkpoint_before_tail_switch_recovers(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        events = self.append_events(loader, 2)
        old_active = self.events_path.read_bytes()
        with mock.patch.object(
            GraphEventLog,
            "_write_active_atomic_unlocked",
            side_effect=GraphWriteError("injected crash"),
        ):
            with self.assertRaises(GraphWriteError):
                loader.compact()
        self.assertEqual(self.events_path.read_bytes(), old_active)
        self.assertEqual(len(loader.log.checkpoints()), 1)

        reopened = self.make_loader(threshold=0)
        graph = reopened.load()
        self.assertEqual(graph.graph_version, 2)
        self.assertEqual(reopened.events, events)
        self.assertEqual(len(reopened.log.checkpoints()), 1)
        self.assertTrue(reopened.log._active_pre_switch)
        next_event = reopened.append_event(
            "node_upserted",
            node_payload("host-2"),
            event_id="evt-host-2",
            timestamp=TS,
        )
        self.assertEqual(next_event["graph_version"], 3)
        self.assertEqual(reopened.log.latest_checkpoint()["graph_version"], 2)
        self.assertFalse(reopened.log._active_pre_switch)
        self.assertEqual(
            self.make_loader(threshold=0).load().to_dict(),
            reopened.graph.to_dict(),
        )

    def test_crash_before_checkpoint_falls_back_to_old_chain(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        events = self.append_events(loader, 2)
        expected = loader.graph.to_dict()
        with mock.patch.object(
            RetentionAuditLedger,
            "append",
            side_effect=RetentionAuditError("disk full"),
        ):
            with self.assertRaises(GraphWriteError):
                loader.compact()
        self.assertIsNone(loader.log.latest_checkpoint())
        self.assertTrue(list(self.events_path.parent.glob("*.segment-*")))
        reopened = self.make_loader(threshold=0)
        graph = reopened.load()
        self.assertTrue(reopened.snapshot_fallback)
        self.assertEqual(graph.to_dict(), expected)
        self.assertEqual(reopened.events, events)
        retried = reopened.compact()
        self.assertTrue(retried["compacted"])
        self.assertEqual(len(reopened.log.checkpoints()), 1)
        self.assertEqual(self.make_loader(threshold=0).load().to_dict(), expected)

    def test_second_compaction_crash_before_checkpoint_recovers_old_chain(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        self.append_events(loader, 2)
        first = loader.compact()
        self.append_events(loader, 2, start=2)
        expected = loader.graph.to_dict()
        with mock.patch.object(
            RetentionAuditLedger,
            "append",
            side_effect=RetentionAuditError("disk full"),
        ):
            with self.assertRaises(GraphWriteError):
                loader.compact()
        self.assertEqual(len(loader.log.checkpoints()), 1)
        reopened = self.make_loader(threshold=0)
        graph = reopened.load()
        self.assertTrue(reopened.snapshot_fallback)
        self.assertEqual(graph.to_dict(), expected)
        self.assertEqual(len(reopened.log.checkpoints()), 1)
        retried = reopened.compact()
        self.assertTrue(retried["compacted"])
        self.assertEqual(len(reopened.log.checkpoints()), 2)
        self.assertNotEqual(retried["checkpoint_id"], first["checkpoint_id"])
        self.assertEqual(self.make_loader(threshold=0).load().to_dict(), expected)

    def test_corrupt_snapshot_after_checkpoint_uses_full_replay(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        self.append_events(loader, 3)
        expected = loader.graph.to_dict()
        loader.compact()
        self.snapshot_path.write_bytes(b"not a sqlite database")
        reopened = self.make_loader(threshold=0)
        graph = reopened.load()
        self.assertTrue(reopened.snapshot_fallback)
        self.assertEqual(graph.to_dict(), expected)
        self.assertEqual(len(reopened.events), 3)
        self.assertEqual(len(reopened.log.checkpoints()), 1)

    def test_corrupt_snapshot_without_events_fails_closed(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        loader.write_snapshot()
        self.snapshot_path.write_bytes(b"not a sqlite database")
        reopened = self.make_loader(threshold=0)
        with self.assertRaises(GraphIntegrityError):
            reopened.load()
        self.assertFalse(reopened.loaded)
        self.assertTrue(reopened.graph.read_only)
        self.assertEqual(reopened.snapshot_status, "integrity_error")

    def test_corrupt_snapshot_and_missing_ledger_fails_closed(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        self.append_events(loader, 2)
        loader.compact()
        self.snapshot_path.write_bytes(b"not a sqlite database")
        (self.root / "mission" / "retention.jsonl").unlink()
        reopened = self.make_loader(threshold=0)
        with self.assertRaises(GraphIntegrityError):
            reopened.load()
        self.assertFalse(reopened.loaded)
        self.assertTrue(reopened.graph.read_only)

    def test_missing_tampered_archive_or_snapshot_fails_closed(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        self.append_events(loader, 2)
        result = loader.compact()
        archive_path = Path(result["archive_path"])

        archive_bytes = archive_path.read_bytes()
        archive_path.write_bytes(archive_bytes + b"\n")
        with self.assertRaises(GraphIntegrityError):
            self.make_loader(threshold=0).load()
        archive_path.write_bytes(archive_bytes)

        archive_path.unlink()
        with self.assertRaises(GraphIntegrityError):
            self.make_loader(threshold=0).load()
        archive_path.write_bytes(archive_bytes)

        self.snapshot_path.unlink()
        with self.assertRaises(GraphIntegrityError):
            self.make_loader(threshold=0).load()

    def test_missing_or_tampered_checkpoint_audit_fails_closed(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        self.append_events(loader, 2)
        loader.compact()
        ledger_path = self.root / "mission" / "retention.jsonl"
        original = ledger_path.read_bytes()
        ledger_path.write_bytes(original.replace(b'"sequence":1', b'"sequence":2'))
        with self.assertRaises(GraphIntegrityError):
            self.make_loader(threshold=0).load()
        ledger_path.unlink()
        with self.assertRaises(GraphIntegrityError):
            self.make_loader(threshold=0).load()

    def test_invalid_force_or_reason_rejected(self):
        loader = self.make_loader(threshold=0)
        loader.load()
        with self.assertRaises(GraphValidationError):
            loader.compact(force="yes")
        with self.assertRaises(GraphValidationError):
            loader.compact(reason="")

    def test_compactor_facade_and_module_helper(self):
        with self.assertRaises(GraphValidationError):
            GraphCompactor(object())
        loader = self.make_loader(threshold=0)
        loader.load()
        self.append_events(loader, 2)
        compactor = GraphCompactor(loader)
        self.assertEqual(compactor.mission_id, MISSION)
        self.assertEqual(compactor.maybe_compact(), {
            "compacted": False,
            "reason": "disabled",
            "threshold_bytes": 0,
        })
        result = compact_graph(loader)
        self.assertTrue(result["compacted"])
        self.assertIsNotNone(compactor.latest_checkpoint())
        self.assertEqual(len(compactor.checkpoints()), 1)
        with self.assertRaises(GraphValidationError):
            compactor.migrate_snapshot_v1_to_v2()


class SnapshotMigrationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.events_path = self.root / "mission" / "graph" / "graph-events.jsonl"
        self.snapshot_path = (
            self.root / "mission" / "graph" / DEFAULT_SNAPSHOT_FILENAME
        )

    def tearDown(self):
        self.temp.cleanup()

    def _write_v1_snapshot(self, state):
        self.snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        meta = {
            "schema_version": 1,
            "mission_id": state["mission_id"],
            "graph_version": state["graph_version"],
            "last_event_hash": state["last_event_hash"],
            "policy_version": state["policy_version"],
            "checksum_sha256": compute_checksum(state),
        }
        connection = sqlite3.connect(str(self.snapshot_path))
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

    def _make_v1(self):
        loader = GraphLoader(
            self.events_path,
            self.root / "v1-source.sqlite3",
            mission_id=MISSION,
        )
        loader.append_event(
            "node_upserted",
            node_payload("host-1"),
            event_id="evt-1",
            timestamp=TS,
        )
        loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-2",
            timestamp=TS,
        )
        loader.append_event(
            "edge_upserted",
            edge_payload("e1", "host-1", "svc-1"),
            event_id="evt-3",
            timestamp=TS,
        )
        state = loader.graph.to_dict()
        self._write_v1_snapshot(state)
        return loader, state

    def test_v1_read_does_not_auto_migrate_and_explicit_migration_backs_up(self):
        loader, expected = self._make_v1()
        source_bytes = self.snapshot_path.read_bytes()
        reopened = GraphLoader(
            self.events_path,
            self.snapshot_path,
            mission_id=MISSION,
        )
        graph = reopened.load()
        self.assertEqual(reopened.snapshot_loaded_schema_version, 1)
        self.assertEqual(reopened.snapshot_status, "valid")
        self.assertEqual(graph.to_dict(), expected)
        self.assertEqual(self.snapshot_path.read_bytes(), source_bytes)
        self.assertFalse(
            Path(str(self.snapshot_path) + SNAPSHOT_V1_BACKUP_SUFFIX).exists()
        )

        result = reopened.migrate_snapshot_v1_to_v2()
        self.assertTrue(result["migrated"])
        self.assertEqual(result["source_schema_version"], 1)
        self.assertEqual(result["destination_schema_version"], 2)
        self.assertEqual(result["graph_version"], 3)
        backup = Path(str(self.snapshot_path) + SNAPSHOT_V1_BACKUP_SUFFIX)
        self.assertTrue(backup.exists())
        self.assertEqual(backup.read_bytes(), source_bytes)
        self.assertEqual(
            os.stat(self.snapshot_path).st_mode & 0o777, 0o600
        )
        self.assertEqual(
            os.stat(backup).st_mode & 0o777, 0o600
        )
        migrated = GraphLoader(
            self.events_path,
            self.snapshot_path,
            mission_id=MISSION,
        )
        self.assertEqual(migrated.load().to_dict(), expected)
        self.assertEqual(migrated.snapshot_loaded_schema_version, 2)
        ledger = RetentionAuditLedger(
            self.root / "mission" / "retention.jsonl", mission_id=MISSION
        )
        records = ledger.read()
        self.assertEqual(records[-1]["action"], "snapshot_migration")
        self.assertEqual(
            records[-1]["details"]["destination_checksum"],
            result["checksum_sha256"],
        )

    def test_migration_module_function_and_failure_leaves_source_intact(self):
        loader, expected = self._make_v1()
        source_bytes = self.snapshot_path.read_bytes()
        bad_backup = Path(str(self.snapshot_path) + SNAPSHOT_V1_BACKUP_SUFFIX)
        bad_backup.write_bytes(b"different backup")
        with self.assertRaises(GraphIntegrityError):
            migrate_snapshot_v1_to_v2(self.snapshot_path, mission_id=MISSION)
        self.assertEqual(self.snapshot_path.read_bytes(), source_bytes)
        self.assertEqual(bad_backup.read_bytes(), b"different backup")
        bad_backup.unlink()
        with mock.patch.object(
            RetentionAuditLedger,
            "append",
            side_effect=RetentionAuditError("disk full"),
        ):
            with self.assertRaises(GraphWriteError):
                migrate_snapshot_v1_to_v2(
                    self.snapshot_path, mission_id=MISSION
                )
        self.assertEqual(self.snapshot_path.read_bytes(), source_bytes)
        self.assertFalse(bad_backup.exists())
        result = migrate_snapshot_v1_to_v2(
            self.snapshot_path, mission_id=MISSION
        )
        self.assertTrue(result["migrated"])
        self.assertEqual(
            GraphLoader(
                self.events_path,
                self.snapshot_path,
                mission_id=MISSION,
            ).load().to_dict(),
            expected,
        )

    def test_migration_rejects_corrupt_v1_and_v2_source(self):
        loader, _ = self._make_v1()
        self.snapshot_path.write_bytes(b"not sqlite")
        with self.assertRaises(GraphIntegrityError):
            loader.migrate_snapshot_v1_to_v2()
        self.assertEqual(self.snapshot_path.read_bytes(), b"not sqlite")
        self.assertFalse(
            Path(str(self.snapshot_path) + SNAPSHOT_V1_BACKUP_SUFFIX).exists()
        )

    def test_migration_reuses_identical_backup_and_uses_eligible_checkpoint(self):
        loader, expected = self._make_v1()
        loader.compact(force=True)
        checkpoint = loader.log.latest_checkpoint()
        assert checkpoint is not None
        source_bytes = self.snapshot_path.read_bytes()
        backup = Path(str(self.snapshot_path) + SNAPSHOT_V1_BACKUP_SUFFIX)
        backup.write_bytes(source_bytes)
        os.chmod(backup, 0o644)
        target = GraphLoader(
            self.events_path,
            self.snapshot_path,
            mission_id=MISSION,
        )
        result = target.migrate_snapshot_v1_to_v2()
        self.assertTrue(result["migrated"])
        self.assertEqual(result["checkpoint_id"], checkpoint["checkpoint_id"])
        self.assertEqual(backup.read_bytes(), source_bytes)
        self.assertEqual(os.stat(backup).st_mode & 0o777, 0o600)
        reopened = GraphLoader(
            self.events_path,
            self.snapshot_path,
            mission_id=MISSION,
        )
        self.assertEqual(reopened.load().to_dict(), expected)
        self.assertEqual(reopened.snapshot_status, "valid")
        self.assertEqual(reopened.snapshot_loaded_schema_version, 2)

    def test_migration_rejects_v1_snapshot_older_than_checkpoint(self):
        loader = GraphLoader(
            self.events_path,
            self.snapshot_path,
            mission_id=MISSION,
        )
        loader.load()
        loader.append_event(
            "node_upserted",
            node_payload("host-1"),
            event_id="evt-1",
            timestamp=TS,
        )
        self._write_v1_snapshot(loader.graph.to_dict())
        source_bytes = self.snapshot_path.read_bytes()
        loader.append_event(
            "node_upserted",
            node_payload("svc-1", "Service"),
            event_id="evt-2",
            timestamp=TS,
        )
        loader.compact(force=True)
        self.snapshot_path.write_bytes(source_bytes)
        with self.assertRaises(GraphIntegrityError) as raised:
            loader.migrate_snapshot_v1_to_v2()
        self.assertIn("predates", str(raised.exception))
        self.assertEqual(self.snapshot_path.read_bytes(), source_bytes)
        self.assertFalse(
            Path(str(self.snapshot_path) + SNAPSHOT_V1_BACKUP_SUFFIX).exists()
        )

    def test_v2_snapshot_is_not_remigrated(self):
        self._make_v1()
        loader = GraphLoader(
            self.events_path,
            self.snapshot_path,
            mission_id=MISSION,
        )
        loader.migrate_snapshot_v1_to_v2()
        current = self.snapshot_path.read_bytes()
        with self.assertRaises(GraphValidationError):
            loader.migrate_snapshot_v1_to_v2()
        self.assertEqual(self.snapshot_path.read_bytes(), current)


if __name__ == "__main__":
    unittest.main()
