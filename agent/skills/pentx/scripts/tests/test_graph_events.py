#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from graph_events import (
    EVENT_TYPES,
    GENESIS_PREV_HASH,
    GRAPH_EVENT_SCHEMA_VERSION,
    MAX_EVENT_BYTES,
    MAX_JSON_DEPTH,
    MAX_PAYLOAD_BYTES,
    GraphEvent,
    GraphEventLog,
    GraphIntegrityError,
    GraphReadOnlyError,
    GraphSecretError,
    GraphValidationError,
    GraphWriteError,
    canonical_json,
    compute_checksum,
    compute_event_hash,
    ensure_no_secrets,
    freeze_json,
    thaw_json,
    validate_event_envelope,
    validate_json_value,
)

MISSION = "mission-events-test"
TS = "2026-12-21T12:00:00Z"


def make_log(path, mission_id=MISSION, actor="graph"):
    return GraphEventLog(path, mission_id=mission_id, actor=actor)


def append_node(log, node_id, graph_version, **kwargs):
    event = log.build_event(
        "node_upserted",
        {"node": {"id": node_id, "type": "Host", "source": "recon"}},
        graph_version,
        **kwargs,
    )
    return log.append_event(event)


class GraphEventHelpersTest(unittest.TestCase):
    def test_constants_and_event_types(self):
        self.assertEqual(GRAPH_EVENT_SCHEMA_VERSION, "1.0")
        self.assertEqual(GENESIS_PREV_HASH, "genesis")
        self.assertEqual(
            EVENT_TYPES,
            {
                "node_upserted",
                "node_invalidated",
                "edge_upserted",
                "edge_invalidated",
                "confidence_updated",
                "evidence_linked",
                "fact_superseded",
                "budget_signal",
                "policy_changed",
            },
        )
        self.assertEqual(len(EVENT_TYPES), 9)

    def test_canonical_json_and_checksum_are_deterministic(self):
        first = {"b": [1, 2, {"z": True, "a": None}], "a": "é"}
        second = {"a": "é", "b": [1, 2, {"a": None, "z": True}]}
        self.assertEqual(canonical_json(first), canonical_json(second))
        self.assertEqual(
            canonical_json(first).decode("utf-8"),
            '{"a":"é","b":[1,2,{"a":null,"z":true}]}',
        )
        self.assertEqual(compute_checksum(first), compute_checksum(second))
        self.assertRegex(compute_checksum(first), r"^sha256:[0-9a-f]{64}$")
        self.assertNotEqual(
            compute_checksum({"a": 1}), compute_checksum({"a": 2})
        )
        self.assertEqual(
            compute_event_hash({"a": 1, "hash": "sha256:" + "0" * 64}),
            compute_event_hash({"a": 1}),
        )

    def test_json_validation_limits(self):
        valid_values = [
            None,
            True,
            False,
            0,
            1.5,
            "text",
            ["x", {"y": 1}],
        ]
        for value in valid_values:
            validate_json_value(value)
        deep = []
        current = deep
        for _ in range(MAX_JSON_DEPTH + 1):
            child = []
            current.append(child)
            current = child
        invalid_values = [
            float("nan"),
            float("inf"),
            {1: "key"},
            ("tuple",),
            {"x": ("tuple",)},
            deep,
            "\ud800",
            "x" * (32 * 1024 + 1),
            [[] for _ in range(2000)],
            {f"k{index}": [] for index in range(2000)},
        ]
        for value in invalid_values:
            with self.subTest(value=repr(value)[:80]):
                with self.assertRaises(GraphValidationError):
                    validate_json_value(value)
                with self.assertRaises(GraphValidationError):
                    canonical_json(value)

    def test_freeze_and_thaw_are_isolated(self):
        original = {"nested": {"items": [1, {"a": "b"}]}}
        frozen = freeze_json(original)
        self.assertEqual(thaw_json(frozen), original)
        with self.assertRaises(TypeError):
            frozen["new"] = 1
        with self.assertRaises(TypeError):
            frozen["nested"]["new"] = 1
        with self.assertRaises(TypeError):
            frozen["nested"]["items"][1]["a"] = "changed"
        original["nested"]["items"].append(2)
        self.assertNotIn(2, thaw_json(frozen)["nested"]["items"])

    def test_envelope_validation(self):
        base = {
            "schema_version": "1.0",
            "event_id": "evt-1",
            "graph_version": 1,
            "mission_id": MISSION,
            "type": "node_upserted",
            "payload": {"node": {"id": "host-1", "type": "Host"}},
            "timestamp": TS,
            "actor": "analyst",
            "prev_hash": "genesis",
        }
        base["hash"] = compute_event_hash(base)
        validated = validate_event_envelope(
            base, expected_mission_id=MISSION, verify_hash=True
        )
        self.assertEqual(validated, base)

        cases = []
        for field in (
            "schema_version",
            "event_id",
            "graph_version",
            "mission_id",
            "type",
            "payload",
            "timestamp",
            "actor",
            "prev_hash",
            "hash",
        ):
            missing = dict(base)
            missing.pop(field)
            cases.append(missing)
        expected = []
        mutated = dict(base)
        mutated["extra"] = "field"
        expected.append(mutated)
        mutated = dict(base)
        mutated["schema_version"] = "2.0"
        expected.append(mutated)
        mutated = dict(base)
        mutated["graph_version"] = True
        expected.append(mutated)
        mutated = dict(base)
        mutated["graph_version"] = -1
        expected.append(mutated)
        mutated = dict(base)
        mutated["event_id"] = ""
        expected.append(mutated)
        mutated = dict(base)
        mutated["mission_id"] = "other"
        expected.append(mutated)
        mutated = dict(base)
        mutated["type"] = "nope"
        expected.append(mutated)
        mutated = dict(base)
        mutated["payload"] = []
        expected.append(mutated)
        mutated = dict(base)
        mutated["timestamp"] = "2026-12-21T12:00:00"
        expected.append(mutated)
        mutated = dict(base)
        mutated["actor"] = ""
        expected.append(mutated)
        mutated = dict(base)
        mutated["prev_hash"] = "sha256:bad"
        expected.append(mutated)
        mutated = dict(base)
        mutated["hash"] = "sha256:" + "0" * 64
        expected.append(mutated)
        mutated = dict(base)
        mutated["payload"] = {"node": {"id": "h", "properties": {"password": "x"}}}
        mutated["hash"] = compute_event_hash(mutated)
        expected.append(mutated)
        for raw in expected:
            with self.subTest(raw={k: raw.get(k) for k in ("type", "hash", "payload")}):
                with self.assertRaises((GraphValidationError, GraphIntegrityError)):
                    validate_event_envelope(raw, expected_mission_id=MISSION)

        tampered = dict(base)
        tampered["payload"] = {"node": {"id": "host-2", "type": "Host"}}
        with self.assertRaises(GraphIntegrityError):
            validate_event_envelope(tampered, expected_mission_id=MISSION)
        unchecked = validate_event_envelope(dict(base), verify_hash=False)
        self.assertEqual(unchecked, base)

    def test_envelope_size_and_depth_limits(self):
        base = {
            "schema_version": "1.0",
            "event_id": "evt-1",
            "graph_version": 1,
            "mission_id": MISSION,
            "type": "budget_signal",
            "payload": {},
            "timestamp": TS,
            "actor": "analyst",
            "prev_hash": "genesis",
        }
        oversized = dict(base)
        oversized["payload"] = {"signals": ["x" * 30000] * 3}
        oversized["hash"] = compute_event_hash(oversized)
        with self.assertRaises(GraphValidationError):
            validate_event_envelope(oversized)
        nested_payload = []
        current = nested_payload
        for _ in range(MAX_JSON_DEPTH + 1):
            child = []
            current.append(child)
            current = child
        nested = dict(base)
        nested["payload"] = {"nested": nested_payload}
        nested["hash"] = "sha256:" + "0" * 64
        with self.assertRaises(GraphValidationError):
            validate_event_envelope(nested)
        self.assertGreater(MAX_EVENT_BYTES, MAX_PAYLOAD_BYTES)

    def test_secret_scan(self):
        bad_values = [
            {"token": "value"},
            {"nested": {"api_key": "abc"}},
            {"note": "AKIAIOSFODNN7EXAMPLE"},
            {"note": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"},
            {"note": "password=hunter2"},
            ["x", {"authorization": "Basic abc"}],
        ]
        for value in bad_values:
            with self.subTest(value=value):
                with self.assertRaises(GraphSecretError) as caught:
                    ensure_no_secrets(value)
                text = str(caught.exception)
                for forbidden in (
                    "AKIAIOSFODNN7EXAMPLE",
                    "eyJhbGciOiJIUzI1NiJ9",
                    "hunter2",
                    "Basic abc",
                ):
                    self.assertNotIn(forbidden, text)
        ensure_no_secrets(
            {
                "address": "10.0.0.5",
                "description": "public page",
                "redacted": "[REDACTED]",
            }
        )

    def test_graph_event_dataclass_is_frozen_and_hash_verified(self):
        log_path = Path(tempfile.mkdtemp()) / "events.jsonl"
        self.addCleanup(lambda: __import__("shutil").rmtree(log_path.parent))
        log = make_log(log_path)
        raw = log.build_event(
            "node_upserted",
            {"node": {"id": "host-1", "type": "Host", "properties": {"a": [1]}}},
            1,
        )
        event = GraphEvent.from_dict(raw, expected_mission_id=MISSION)
        self.assertEqual(event.to_dict(), raw)
        with self.assertRaises(Exception):
            event.event_id = "changed"
        with self.assertRaises(TypeError):
            event.payload["node"] = {}
        with self.assertRaises(TypeError):
            event.payload["node"]["properties"] = {}
        with self.assertRaises(TypeError):
            event.payload["node"]["properties"]["a"][0] = 2
        converted = event.to_dict()
        converted["payload"]["node"]["id"] = "mutated"
        self.assertEqual(event.to_dict()["payload"]["node"]["id"], "host-1")

        tampered = dict(raw)
        tampered["payload"] = {"node": {"id": "host-2", "type": "Host"}}
        with self.assertRaises(GraphIntegrityError):
            GraphEvent.from_dict(tampered, expected_mission_id=MISSION)
        with self.assertRaises(GraphValidationError):
            GraphEvent.from_dict(raw, expected_mission_id="other")


class GraphEventLogTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "mission" / "graph-events.jsonl"

    def tearDown(self):
        self.temp.cleanup()

    def test_nonexistent_log_is_empty_and_build_is_pure(self):
        log = make_log(self.path)
        self.assertEqual(log.replay(), [])
        self.assertEqual(log.verify(), 0)
        self.assertEqual(log.last_hash, GENESIS_PREV_HASH)
        self.assertEqual(log.last_graph_version, 0)
        self.assertFalse(log.read_only)
        event = log.build_event(
            "node_upserted",
            {"node": {"id": "host-1", "type": "Host"}},
            1,
        )
        self.assertEqual(event["prev_hash"], GENESIS_PREV_HASH)
        self.assertEqual(event["mission_id"], MISSION)
        self.assertEqual(event["timestamp"], event["timestamp"])
        self.assertEqual(event["schema_version"], "1.0")
        self.assertEqual(event["hash"], compute_event_hash(event))
        self.assertFalse(self.path.exists())
        self.assertEqual(log.replay(), [])

    def test_append_and_replay_chain(self):
        log = make_log(self.path, actor="analyst")
        first = append_node(log, "host-1", 1, event_id="evt-1", timestamp=TS)
        second = append_node(log, "host-2", 2, event_id="evt-2", timestamp=TS)
        self.assertEqual(first["prev_hash"], GENESIS_PREV_HASH)
        self.assertEqual(second["prev_hash"], first["hash"])
        self.assertEqual(second["actor"], "analyst")
        self.assertEqual(log.last_hash, second["hash"])
        self.assertEqual(log.last_graph_version, 2)
        self.assertTrue(self.path.read_bytes().endswith(b"\n"))
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(log.lock_path).st_mode & 0o777, 0o600)

        reopened = make_log(self.path)
        self.assertEqual(reopened.replay(), [first, second])
        self.assertEqual(reopened.verify(), 2)
        events = reopened.events
        events[0]["payload"]["node"]["id"] = "mutated"
        self.assertEqual(reopened.replay()[0]["payload"]["node"]["id"], "host-1")

        content = self.path.read_text(encoding="utf-8")
        self.assertEqual(len(content.splitlines()), 2)
        for line in content.splitlines():
            decoded = json.loads(line)
            self.assertEqual(decoded["hash"], compute_event_hash(decoded))
        self.assertFalse(log.read_only)

    def test_events_without_trailing_newline_are_kept_and_extended(self):
        log = make_log(self.path)
        first = append_node(log, "host-1", 1, event_id="evt-1", timestamp=TS)
        self.path.write_bytes(self.path.read_bytes().rstrip(b"\n"))
        reopened = make_log(self.path)
        self.assertEqual(reopened.replay(), [first])
        self.assertFalse(reopened.truncated_tail)
        second = append_node(reopened, "host-2", 2, event_id="evt-2", timestamp=TS)
        raw = self.path.read_bytes()
        self.assertIn(b"\n" + canonical_json(second) + b"\n", raw)
        self.assertEqual(make_log(self.path).replay(), [first, second])

    def test_build_and_append_validation(self):
        log = make_log(self.path)
        for event_type in EVENT_TYPES:
            payload = (
                {"node": {"id": "host-1", "type": "Host"}}
                if event_type == "node_upserted"
                else {}
            )
            event = log.build_event(event_type, payload, 1, timestamp=TS)
            self.assertEqual(event["type"], event_type)
        with self.assertRaises(GraphValidationError):
            log.build_event("unknown", {}, 1)
        with self.assertRaises(GraphValidationError):
            log.build_event("node_upserted", {}, 2)
        with self.assertRaises(GraphValidationError):
            log.build_event("node_upserted", {}, True)
        with self.assertRaises(GraphValidationError):
            log.build_event("node_upserted", [], 1)
        with self.assertRaises(GraphValidationError):
            log.build_event("node_upserted", {}, 1, timestamp="bad")
        with self.assertRaises(GraphValidationError):
            log.build_event("node_upserted", {}, 1, actor="")
        with self.assertRaises(GraphValidationError):
            log.build_event("node_upserted", {}, 1, event_id="")
        with self.assertRaises(GraphSecretError) as caught:
            log.build_event(
                "node_upserted",
                {"node": {"id": "h", "type": "Host", "properties": {"password": "x"}}},
                1,
            )
        self.assertNotIn("password", str(caught.exception))

        built = log.build_event(
            "node_upserted",
            {"node": {"id": "host-1", "type": "Host"}},
            1,
            event_id="evt-1",
            timestamp=TS,
        )
        self.assertEqual(log.replay(), [])
        for wrong_mission in ("other",):
            bad = dict(built)
            bad["mission_id"] = wrong_mission
            bad["hash"] = compute_event_hash(bad)
            with self.assertRaises(GraphValidationError):
                log.append_event(bad)
        bad = dict(built)
        bad["hash"] = "sha256:" + "0" * 64
        with self.assertRaises(GraphIntegrityError):
            log.append_event(bad)
        bad = dict(built)
        bad["prev_hash"] = "sha256:" + "f" * 64
        bad["hash"] = compute_event_hash(bad)
        with self.assertRaises(GraphIntegrityError):
            log.append_event(bad)
        bad = dict(built)
        bad["graph_version"] = 2
        bad["hash"] = compute_event_hash(bad)
        with self.assertRaises(GraphIntegrityError):
            log.append_event(bad)
        self.assertEqual(log.replay(), [])
        self.assertFalse(self.path.exists())

        appended = log.append_event(GraphEvent.from_dict(built))
        self.assertEqual(appended["payload"], built["payload"])
        duplicate = dict(built)
        with self.assertRaises(GraphIntegrityError):
            log.append_event(duplicate)
        self.assertEqual(log.replay(), [built])
        with self.assertRaises(GraphValidationError):
            log.append_event("not-an-event")

    def test_tampered_or_reordered_log_fails_closed(self):
        log = make_log(self.path)
        first = append_node(log, "host-1", 1, event_id="evt-1", timestamp=TS)
        second = append_node(log, "host-2", 2, event_id="evt-2", timestamp=TS)
        original = self.path.read_bytes()
        lines = original.splitlines()

        tampered_line = json.loads(lines[0])
        tampered_line["payload"]["node"]["id"] = "host-evil"
        self.path.write_bytes(
            canonical_json(tampered_line) + b"\n" + lines[1] + b"\n"
        )
        reopened = make_log(self.path)
        with self.assertRaises(GraphIntegrityError) as caught:
            reopened.replay()
        self.assertIn("Integrity-Error", str(caught.exception))
        self.assertTrue(reopened.read_only)
        with self.assertRaises(GraphIntegrityError):
            reopened.verify()
        with self.assertRaises(GraphIntegrityError):
            reopened.build_event("node_upserted", {}, 3)

        self.path.write_bytes(lines[1] + b"\n" + lines[0] + b"\n")
        with self.assertRaises(GraphIntegrityError):
            make_log(self.path).replay()

        duplicate = json.loads(lines[1])
        duplicate["event_id"] = first["event_id"]
        duplicate["hash"] = compute_event_hash(duplicate)
        self.path.write_bytes(lines[0] + b"\n" + canonical_json(duplicate) + b"\n")
        with self.assertRaises(GraphIntegrityError):
            make_log(self.path).replay()

        bad_utf8 = b"\xff\xfe\n"
        self.path.write_bytes(lines[0] + b"\n" + bad_utf8)
        with self.assertRaises(GraphIntegrityError):
            make_log(self.path).replay()

        nul_line = lines[0] + b"\x00"
        self.path.write_bytes(nul_line + b"\n" + lines[1] + b"\n")
        with self.assertRaises(GraphIntegrityError):
            make_log(self.path).replay()

        self.path.write_bytes(original)
        self.assertEqual(make_log(self.path).replay(), [first, second])

    def test_truncated_tail_read_only_and_explicit_repair(self):
        log = make_log(self.path)
        first = append_node(log, "host-1", 1, event_id="evt-1", timestamp=TS)
        valid_bytes = self.path.read_bytes()
        truncated = valid_bytes + b'{"incomplete":'
        self.path.write_bytes(truncated)

        reopened = make_log(self.path)
        self.assertEqual(reopened.replay(), [first])
        self.assertTrue(reopened.truncated_tail)
        self.assertTrue(reopened.read_only)
        with self.assertRaises(GraphReadOnlyError) as caught:
            reopened.build_event("node_upserted", {}, 2)
        self.assertIn("Integrity-Error", str(caught.exception))
        with self.assertRaises(GraphReadOnlyError):
            reopened.append_event(first)
        self.assertEqual(self.path.read_bytes(), truncated)

        removed = reopened.repair_truncated_tail()
        self.assertEqual(removed, len(b'{"incomplete":'))
        self.assertEqual(self.path.read_bytes(), valid_bytes)
        self.assertFalse(reopened.truncated_tail)
        self.assertFalse(reopened.read_only)
        self.assertEqual(reopened.repair_truncated_tail(), 0)
        second = append_node(reopened, "host-2", 2, event_id="evt-2", timestamp=TS)
        self.assertEqual(make_log(self.path).replay(), [first, second])

    def test_truncated_tail_variants(self):
        log = make_log(self.path)
        first = append_node(log, "host-1", 1, event_id="evt-1", timestamp=TS)
        valid_bytes = self.path.read_bytes()
        for tail in (
            b'{"schema_version":1}',
            b"\xff\xfe",
            b"\x00",
            b"   ",
        ):
            with self.subTest(tail=tail):
                self.path.write_bytes(valid_bytes + tail)
                reopened = make_log(self.path)
                self.assertEqual(reopened.replay(), [first])
                self.assertTrue(reopened.truncated_tail)
                self.assertEqual(reopened.repair_truncated_tail(), len(tail))
                self.assertEqual(self.path.read_bytes(), valid_bytes)

        for corrupt in (
            b'{"broken":\n',
            b"\xff\xfe\n",
            b"\x00\n",
        ):
            with self.subTest(corrupt=corrupt):
                self.path.write_bytes(valid_bytes + corrupt)
                with self.assertRaises(GraphIntegrityError):
                    make_log(self.path).replay()

    def test_append_failure_does_not_claim_success(self):
        log = make_log(self.path)
        event = log.build_event(
            "node_upserted",
            {"node": {"id": "host-1", "type": "Host"}},
            1,
            event_id="evt-1",
            timestamp=TS,
        )
        with mock.patch("graph_events.os.write", side_effect=OSError("disk full")):
            with self.assertRaises(GraphWriteError):
                log.append_event(event)
        self.assertEqual(log.last_graph_version, 0)
        self.assertEqual(make_log(self.path).replay(), [])
        appended = log.append_event(event)
        self.assertEqual(appended, event)
        self.assertEqual(make_log(self.path).replay(), [event])

    def test_truncate_failure_raises_write_error(self):
        log = make_log(self.path)
        first = append_node(log, "host-1", 1, event_id="evt-1", timestamp=TS)
        valid_bytes = self.path.read_bytes()
        self.path.write_bytes(valid_bytes + b"partial")
        reopened = make_log(self.path)
        self.assertEqual(reopened.replay(), [first])
        self.assertTrue(reopened.truncated_tail)
        with mock.patch("graph_events.os.ftruncate", side_effect=OSError("read-only")):
            with self.assertRaises(GraphWriteError):
                reopened.repair_truncated_tail()
        self.assertTrue(reopened.truncated_tail)

    def test_permissions_are_repaired_on_replay(self):
        log = make_log(self.path)
        append_node(log, "host-1", 1, event_id="evt-1", timestamp=TS)
        os.chmod(self.path, 0o600 | stat.S_IRGRP)
        os.chmod(log.lock_path, 0o600 | stat.S_IRGRP)
        reopened = make_log(self.path)
        reopened.replay()
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(log.lock_path).st_mode & 0o777, 0o600)

    def test_concurrent_writers_keep_one_valid_chain(self):
        def write(index):
            log = make_log(self.path)
            while True:
                try:
                    event = log.build_event(
                        "node_upserted",
                        {"node": {"id": f"host-{index}", "type": "Host"}},
                        log.last_graph_version + 1,
                        event_id=f"evt-{index}",
                        timestamp=TS,
                    )
                    return log.append_event(event)
                except (GraphValidationError, GraphIntegrityError):
                    continue

        with ThreadPoolExecutor(max_workers=8) as pool:
            written = list(pool.map(write, range(24)))
        events = make_log(self.path).replay()
        self.assertEqual(len(events), 24)
        self.assertEqual(len({event["event_id"] for event in events}), 24)
        self.assertEqual(
            {event["event_id"] for event in events},
            {event["event_id"] for event in written},
        )
        previous = GENESIS_PREV_HASH
        for index, event in enumerate(events, start=1):
            self.assertEqual(event["graph_version"], index)
            self.assertEqual(event["prev_hash"], previous)
            self.assertEqual(event["hash"], compute_event_hash(event))
            previous = event["hash"]
        self.assertEqual(make_log(self.path).last_hash, previous)

    def test_mission_mismatch_and_actor_validation(self):
        with self.assertRaises(GraphValidationError):
            make_log(self.path, mission_id="")
        with self.assertRaises(GraphValidationError):
            make_log(self.path, actor="")
        log = make_log(self.path)
        append_node(log, "host-1", 1, event_id="evt-1", timestamp=TS)
        other = make_log(self.path, mission_id="other-mission")
        with self.assertRaises(GraphIntegrityError):
            other.replay()
        with self.assertRaises(GraphValidationError):
            GraphEventLog(self.path, mission_id=MISSION, schema_version="2.0")


if __name__ == "__main__":
    unittest.main()
